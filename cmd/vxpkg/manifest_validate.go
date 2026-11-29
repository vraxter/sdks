package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strings"
)

// ValidateManifest enforces every vraxter-core v1.0.0 manifest invariant fail-closed.
func ValidateManifest(m SkillManifest, requireSigned bool) error {
	m.Normalize()
	if m.Name == "" || m.Version == "" {
		return errors.New("manifest name and version are required")
	}
	if err := validateScopeID("tenant_id", m.TenantID); err != nil {
		return err
	}
	if err := validateScopeID("vertical_id", m.VerticalID); err != nil {
		return err
	}
	if m.TrustTier != TrustTierCorporate && m.TrustTier != TrustTierEphemeral {
		return fmt.Errorf("invalid trust_tier %q: must be %q or %q", m.TrustTier, TrustTierCorporate, TrustTierEphemeral)
	}
	if requireSigned {
		if len(m.WasmSHA256) != 64 {
			return errors.New("wasm_sha256 must be 64 lowercase hex characters")
		}
		if strings.TrimSpace(m.Signature) == "" {
			return errors.New("manifest signature is required")
		}
	}
	if err := validateOfflineSchema("input_schema", m.InputSchema); err != nil {
		return err
	}
	if err := validateOfflineSchema("output_schema", m.OutputSchema); err != nil {
		return err
	}
	if err := validateResourceLimits(m.Limits); err != nil {
		return err
	}
	if err := validateNetworkPolicy(m.Network); err != nil {
		return err
	}
	for _, sb := range m.SecretRefs {
		if strings.TrimSpace(sb.Ref) == "" {
			return errors.New("empty secret_ref in manifest")
		}
	}
	return nil
}

func validateScopeID(field, val string) error {
	if val == "" || len(val) > 128 {
		return fmt.Errorf("%s must be 1..128 characters", field)
	}
	if strings.ContainsAny(val, "| \t\r\n/\\") {
		return fmt.Errorf("%s contains forbidden characters", field)
	}
	return nil
}

func validateResourceLimits(l ResourceLimits) error {
	if l.MaxFuel == 0 || l.MaxMemoryPages == 0 || l.Timeout <= 0 ||
		l.MaxDiskBytes <= 0 || l.MaxFiles <= 0 || l.MaxFileBytes <= 0 ||
		l.MaxStdoutBytes <= 0 || l.MaxStderrBytes <= 0 {
		return errors.New("all 8 resource_limits fields must be strictly positive")
	}
	if l.MaxMemoryPages > MaxWASMMemoryPages {
		return fmt.Errorf("max_memory_pages %d exceeds WASM32 ceiling %d", l.MaxMemoryPages, MaxWASMMemoryPages)
	}
	if l.MaxFuel > math.MaxInt64 {
		return errors.New("max_fuel exceeds int64 fuel ceiling")
	}
	if l.MaxFileBytes > l.MaxDiskBytes {
		return errors.New("max_file_bytes exceeds max_disk_bytes")
	}
	return nil
}

func validateNetworkPolicy(n NetworkPolicy) error {
	if n.Mode != NetworkModeNone && n.Mode != NetworkModeAllowlist {
		return fmt.Errorf("unsupported network.mode %q (allowed: none, allowlist)", n.Mode)
	}
	for _, d := range n.AllowedDomains {
		clean := strings.ToLower(strings.TrimSpace(d))
		if clean == "" || strings.Contains(clean, "*") {
			return fmt.Errorf("empty or wildcard domain forbidden: %q", d)
		}
		if clean == "metadata.google.internal" || clean == "169.254.169.254" || clean == "fd00:ec2::254" {
			return fmt.Errorf("cloud IMDS host forbidden: %q", d)
		}
	}
	for _, rawCIDR := range n.AllowedCIDRs {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(rawCIDR))
		if err != nil {
			return fmt.Errorf("invalid allowed_cidrs entry %q: %w", rawCIDR, err)
		}
		if pfx.Bits() == 0 {
			return fmt.Errorf("catch-all /0 CIDR forbidden: %q", rawCIDR)
		}
		if pfx.Addr().Is4In6() || pfx.Addr().Zone() != "" {
			return fmt.Errorf("IPv4-mapped or zoned CIDR forbidden: %q", rawCIDR)
		}
	}
	for _, p := range n.AllowedPorts {
		if p == 0 {
			return errors.New("network.allowed_ports cannot contain port 0")
		}
	}
	return nil
}

func validateOfflineSchema(field string, raw json.RawMessage) error {
	if len(raw) == 0 || !json.Valid(raw) {
		return fmt.Errorf("%s must be valid JSON", field)
	}
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("decode %s: %w", field, err)
	}
	return rejectExternalRefs(field, doc)
}

func rejectExternalRefs(field string, node any) error {
	switch val := node.(type) {
	case map[string]any:
		if refRaw, ok := val["$ref"]; ok {
			if refStr, ok := refRaw.(string); ok {
				if !strings.HasPrefix(strings.TrimSpace(refStr), "#") {
					return fmt.Errorf("%s contains forbidden external $ref %q", field, refStr)
				}
			}
		}
		for _, child := range val {
			if err := rejectExternalRefs(field, child); err != nil {
				return err
			}
		}
	case []any:
		for _, elem := range val {
			if err := rejectExternalRefs(field, elem); err != nil {
				return err
			}
		}
	}
	return nil
}
