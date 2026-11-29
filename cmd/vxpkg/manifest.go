package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

const (
	TrustTierCorporate = "corporate"
	TrustTierEphemeral = "ephemeral"

	NetworkModeNone      = "none"
	NetworkModeAllowlist = "allowlist"

	MaxWASMMemoryPages uint32 = 65536
)

// Duration decodes either Go duration strings ("10s") or integer nanoseconds
// in YAML/JSON and ALWAYS marshals as integer nanoseconds in JSON to match
// vraxter-core's kernel.ResourceLimits.Timeout (time.Duration).
type Duration time.Duration

func (d Duration) MarshalJSON() ([]byte, error) {
	return []byte(strconv.FormatInt(int64(d), 10)), nil
}

func (d *Duration) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		var str string
		if err := json.Unmarshal(b, &str); err != nil {
			return err
		}
		parsed, err := time.ParseDuration(strings.TrimSpace(str))
		if err != nil {
			return err
		}
		*d = Duration(parsed)
		return nil
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid timeout duration %q", s)
	}
	*d = Duration(n)
	return nil
}

func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.ScalarNode {
		return errors.New("timeout must be a scalar duration string or integer nanoseconds")
	}
	if n, err := strconv.ParseInt(strings.TrimSpace(value.Value), 10, 64); err == nil {
		*d = Duration(n)
		return nil
	}
	parsed, err := time.ParseDuration(strings.TrimSpace(value.Value))
	if err != nil {
		return fmt.Errorf("invalid timeout duration %q: %w", value.Value, err)
	}
	*d = Duration(parsed)
	return nil
}

// ResourceLimits matches vraxter-core's 8-dimensional kernel.ResourceLimits.
type ResourceLimits struct {
	MaxFuel        uint64   `json:"max_fuel" yaml:"max_fuel"`
	MaxMemoryPages uint32   `json:"max_memory_pages" yaml:"max_memory_pages"`
	Timeout        Duration `json:"timeout" yaml:"timeout"`
	MaxDiskBytes   int64    `json:"max_disk_bytes" yaml:"max_disk_bytes"`
	MaxFiles       int      `json:"max_files" yaml:"max_files"`
	MaxFileBytes   int64    `json:"max_file_bytes" yaml:"max_file_bytes"`
	MaxStdoutBytes int64    `json:"max_stdout_bytes" yaml:"max_stdout_bytes"`
	MaxStderrBytes int64    `json:"max_stderr_bytes" yaml:"max_stderr_bytes"`
}

// NetworkPolicy matches vraxter-core's kernel.NetworkPolicy.
type NetworkPolicy struct {
	Mode             string   `json:"mode" yaml:"mode"`
	AllowedDomains   []string `json:"allowed_domains,omitempty" yaml:"allowed_domains,omitempty"`
	AllowedCIDRs     []string `json:"allowed_cidrs,omitempty" yaml:"allowed_cidrs,omitempty"`
	AllowedPorts     []uint16 `json:"allowed_ports,omitempty" yaml:"allowed_ports,omitempty"`
	MaxRequestBytes  int64    `json:"max_request_bytes,omitempty" yaml:"max_request_bytes,omitempty"`
	MaxResponseBytes int64    `json:"max_response_bytes,omitempty" yaml:"max_response_bytes,omitempty"`
	AllowTCPProbe    bool     `json:"allow_tcp_probe,omitempty" yaml:"allow_tcp_probe,omitempty"`
}

// SecretBinding matches vraxter-core's kernel.SecretBinding.
type SecretBinding struct {
	Ref              string   `json:"ref" yaml:"ref"`
	AllowedDomains   []string `json:"allowed_domains,omitempty" yaml:"allowed_domains,omitempty"`
	AllowGuestMemory bool     `json:"allow_guest_memory,omitempty" yaml:"allow_guest_memory,omitempty"`
}

// SkillManifest matches vraxter-core/pkg/kernel.SkillManifest field-for-field.
type SkillManifest struct {
	Name           string          `json:"name" yaml:"name"`
	Version        string          `json:"version" yaml:"version"`
	Description    string          `json:"description,omitempty" yaml:"description,omitempty"`
	TenantID       string          `json:"tenant_id" yaml:"tenant_id"`
	VerticalID     string          `json:"vertical_id" yaml:"vertical_id"`
	TrustTier      string          `json:"trust_tier" yaml:"trust_tier"`
	WasmSHA256     string          `json:"wasm_sha256" yaml:"wasm_sha256"`
	Signature      string          `json:"signature" yaml:"signature"`
	SigningKeyID   string          `json:"signing_key_id,omitempty" yaml:"signing_key_id,omitempty"`
	InputSchema    json.RawMessage `json:"input_schema" yaml:"-"`
	OutputSchema   json.RawMessage `json:"output_schema" yaml:"-"`
	Limits         ResourceLimits  `json:"limits" yaml:"limits"`
	Network        NetworkPolicy   `json:"network" yaml:"network"`
	SecretRefs     []SecretBinding `json:"secret_refs,omitempty" yaml:"secret_refs,omitempty"`
	AllowedImports []string        `json:"allowed_imports,omitempty" yaml:"allowed_imports,omitempty"`
}

// Normalize matches vraxter-core's SkillManifest.Normalize().
func (m *SkillManifest) Normalize() {
	m.Name = strings.TrimSpace(m.Name)
	m.Version = strings.TrimSpace(m.Version)
	m.TenantID = strings.TrimSpace(m.TenantID)
	if m.TenantID == "" {
		m.TenantID = "default"
	}
	m.VerticalID = strings.TrimSpace(m.VerticalID)
	m.TrustTier = strings.TrimSpace(m.TrustTier)
	m.WasmSHA256 = strings.ToLower(strings.TrimSpace(m.WasmSHA256))
	if strings.TrimSpace(m.Network.Mode) == "" {
		m.Network.Mode = NetworkModeNone
	}
}

type yamlManifestEnvelope struct {
	Name           string          `yaml:"name"`
	Version        string          `yaml:"version"`
	Description    string          `yaml:"description"`
	TenantID       string          `yaml:"tenant_id"`
	VerticalID     string          `yaml:"vertical_id"`
	TrustTier      string          `yaml:"trust_tier"`
	WasmSHA256     string          `yaml:"wasm_sha256"`
	Signature      string          `yaml:"signature"`
	SigningKeyID   string          `yaml:"signing_key_id"`
	InputSchema    any             `yaml:"input_schema"`
	OutputSchema   any             `yaml:"output_schema"`
	Limits         ResourceLimits  `yaml:"limits"`
	Network        NetworkPolicy   `yaml:"network"`
	SecretRefs     []SecretBinding `yaml:"secret_refs"`
	AllowedImports []string        `yaml:"allowed_imports"`
}

// LoadManifestFile parses a .yaml/.yml or .json skill manifest file.
func LoadManifestFile(path string) (SkillManifest, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return SkillManifest{}, fmt.Errorf("read manifest %q: %w", path, err)
	}
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".json" {
		var m SkillManifest
		if err := json.Unmarshal(raw, &m); err != nil {
			return SkillManifest{}, fmt.Errorf("parse JSON manifest: %w", err)
		}
		m.Normalize()
		return m, nil
	}
	var env yamlManifestEnvelope
	if err := yaml.Unmarshal(raw, &env); err != nil {
		return SkillManifest{}, fmt.Errorf("parse YAML manifest: %w", err)
	}
	inSchema, err := marshalSchemaField("input_schema", env.InputSchema)
	if err != nil {
		return SkillManifest{}, err
	}
	outSchema, err := marshalSchemaField("output_schema", env.OutputSchema)
	if err != nil {
		return SkillManifest{}, err
	}
	m := SkillManifest{
		Name:           env.Name,
		Version:        env.Version,
		Description:    env.Description,
		TenantID:       env.TenantID,
		VerticalID:     env.VerticalID,
		TrustTier:      env.TrustTier,
		WasmSHA256:     env.WasmSHA256,
		Signature:      env.Signature,
		SigningKeyID:   env.SigningKeyID,
		InputSchema:    inSchema,
		OutputSchema:   outSchema,
		Limits:         env.Limits,
		Network:        env.Network,
		SecretRefs:     env.SecretRefs,
		AllowedImports: env.AllowedImports,
	}
	m.Normalize()
	return m, nil
}

func marshalSchemaField(field string, v any) (json.RawMessage, error) {
	if v == nil {
		return nil, fmt.Errorf("%s is required", field)
	}
	if s, ok := v.(string); ok {
		trimmed := strings.TrimSpace(s)
		if !json.Valid([]byte(trimmed)) {
			return nil, fmt.Errorf("%s string must be valid JSON", field)
		}
		return json.RawMessage(trimmed), nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("encode %s as JSON: %w", field, err)
	}
	return json.RawMessage(b), nil
}
