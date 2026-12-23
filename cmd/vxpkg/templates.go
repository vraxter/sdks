package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// NormalizeTrustTierFlag converts CLI --trust values into canonical vraxter-core
// TrustTier constants ("corporate" or "ephemeral"), accepting "verified" as an
// ergonomic alias for "corporate".
func NormalizeTrustTierFlag(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", TrustTierCorporate, "verified":
		return TrustTierCorporate, nil
	case TrustTierEphemeral:
		return TrustTierEphemeral, nil
	default:
		return "", fmt.Errorf("invalid --trust %q (allowed: corporate, verified, ephemeral)", raw)
	}
}

// InitOptions configures vxpkg init skill scaffolding.
type InitOptions struct {
	OutDir     string
	Name       string
	TrustFlag  string
	TenantID   string
	VerticalID string
	Lang       string
}

// InitSkill scaffolds a read-only Vraxter skill (skill.yaml, main.go, go.mod) in outDir
// using default tenant/vertical scope and Go implementation.
func InitSkill(outDir, name, trustFlag string) ([]string, error) {
	return InitSkillWithOptions(InitOptions{
		OutDir:     outDir,
		Name:       name,
		TrustFlag:  trustFlag,
		TenantID:   "default",
		VerticalID: "vraxter-sentinel",
		Lang:       "go",
	})
}

// InitSkillWithOptions scaffolds a read-only Vraxter WASM skill pre-wired to
// the canonical Executive Finding Schema (overall_severity, audited_at,
// findings with control_id/resource/redacted_preview, and signed artifacts).
func InitSkillWithOptions(opts InitOptions) ([]string, error) {
	cleanName := strings.TrimSpace(opts.Name)
	if err := validateScopeID("name", cleanName); err != nil {
		return nil, err
	}
	tier, err := NormalizeTrustTierFlag(opts.TrustFlag)
	if err != nil {
		return nil, err
	}
	tenantID := strings.TrimSpace(opts.TenantID)
	if tenantID == "" {
		tenantID = "default"
	}
	if err := validateScopeID("tenant_id", tenantID); err != nil {
		return nil, err
	}
	verticalID := strings.TrimSpace(opts.VerticalID)
	if verticalID == "" {
		verticalID = "vraxter-sentinel"
	}
	if err := validateScopeID("vertical_id", verticalID); err != nil {
		return nil, err
	}
	lang := strings.ToLower(strings.TrimSpace(opts.Lang))
	if lang == "" {
		lang = "go"
	}
	if lang != "go" {
		return nil, fmt.Errorf("unsupported --lang %q (supported: go)", opts.Lang)
	}
	outDir := strings.TrimSpace(opts.OutDir)
	if outDir == "" {
		outDir = "."
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, err
	}

	files := map[string]string{
		"skill.yaml": renderSkillYAMLWithScope(cleanName, tier, tenantID, verticalID),
		"main.go":    renderMainGo(cleanName),
		"go.mod":     renderGoMod(cleanName),
	}
	created := make([]string, 0, len(files))
	for _, rel := range []string{"skill.yaml", "main.go", "go.mod"} {
		full := filepath.Join(outDir, rel)
		if _, statErr := os.Stat(full); statErr == nil {
			return nil, fmt.Errorf("refusing to overwrite existing file %q", full)
		}
		if err := writeFileSynced(full, []byte(files[rel]), 0o644); err != nil {
			return nil, err
		}
		created = append(created, full)
	}
	if len(created) == 0 {
		return nil, errors.New("no files written")
	}
	return created, nil
}

func renderSkillYAML(name, trustTier string) string {
	return renderSkillYAMLWithScope(name, trustTier, "default", "vraxter-sentinel")
}

func renderSkillYAMLWithScope(name, trustTier, tenantID, verticalID string) string {
	return fmt.Sprintf(`name: %s
version: 0.1.0
description: Read-only Vraxter WASM skill scaffolded by vxpkg (Executive Finding Schema).
tenant_id: %s
vertical_id: %s
trust_tier: %s
limits:
  max_fuel: 20000000
  max_memory_pages: 256
  timeout: 10s
  max_disk_bytes: 1048576
  max_files: 16
  max_file_bytes: 262144
  max_stdout_bytes: 65536
  max_stderr_bytes: 16384
network:
  mode: none
  allow_tcp_probe: false
input_schema:
  type: object
  required: [target]
  properties:
    target:
      type: string
      minLength: 1
  additionalProperties: false
output_schema:
  type: object
  required: [skill, target, overall_severity, audited_at, summary, findings, artifacts]
  properties:
    skill:
      type: string
    target:
      type: string
    overall_severity:
      type: string
      enum: [PASS, WARN, FAIL]
    audited_at:
      type: string
    summary:
      type: object
      required: [total_findings, failed, warned]
      properties:
        total_findings:
          type: integer
        failed:
          type: integer
        warned:
          type: integer
      additionalProperties: false
    findings:
      type: array
      items:
        type: object
        required: [severity, control_id, resource, message]
        properties:
          severity:
            type: string
            enum: [PASS, INFO, WARN, FAIL, HIGH, CRITICAL]
          control_id:
            type: string
          resource:
            type: string
          redacted_preview:
            type: string
          message:
            type: string
          remediation:
            type: string
        additionalProperties: false
    artifacts:
      type: array
      items:
        type: object
        required: [filename, media_type, sha256, byte_size]
        properties:
          filename:
            type: string
          media_type:
            type: string
          sha256:
            type: string
          byte_size:
            type: integer
          path:
            type: string
          content:
            type: string
        additionalProperties: false
  additionalProperties: false
`, name, tenantID, verticalID, trustTier)
}

func renderMainGo(name string) string {
	return fmt.Sprintf(`// Command %s is a read-only Vraxter WASM skill emitting the canonical
// Vraxter Executive Finding Schema and a SHA-256-hashed Markdown report.
package main

import (
	"fmt"
	"time"

	vraxter "github.com/vraxter/sdks/go"
)

type Input struct {
	Target string `+"`json:\"target\"`"+`
}

func (in Input) Validate() error {
	return vraxter.RequireNonEmpty("target", in.Target)
}

type Finding struct {
	Severity        string `+"`json:\"severity\"`"+`
	ControlID       string `+"`json:\"control_id\"`"+`
	Resource        string `+"`json:\"resource\"`"+`
	RedactedPreview string `+"`json:\"redacted_preview,omitempty\"`"+`
	Message         string `+"`json:\"message\"`"+`
	Remediation     string `+"`json:\"remediation,omitempty\"`"+`
}

type Summary struct {
	TotalFindings int `+"`json:\"total_findings\"`"+`
	Failed        int `+"`json:\"failed\"`"+`
	Warned        int `+"`json:\"warned\"`"+`
}

type Output struct {
	Skill           string             `+"`json:\"skill\"`"+`
	Target          string             `+"`json:\"target\"`"+`
	OverallSeverity string             `+"`json:\"overall_severity\"`"+`
	AuditedAt       string             `+"`json:\"audited_at\"`"+`
	Summary         Summary            `+"`json:\"summary\"`"+`
	Findings        []Finding          `+"`json:\"findings\"`"+`
	Artifacts       []vraxter.Artifact `+"`json:\"artifacts\"`"+`
}

func handle(ctx vraxter.Context, in Input) (Output, error) {
	now := ctx.Now().UTC().Format(time.RFC3339)
	ctx.Log().Info("evaluating target", "skill", %q, "target", in.Target)

	findings := []Finding{}
	overall := "PASS"
	failed, warned := 0, 0

	// Replace this section with deterministic control checks for your domain.
	for _, f := range findings {
		switch f.Severity {
		case "FAIL", "HIGH", "CRITICAL":
			failed++
		case "WARN":
			warned++
		}
	}
	if failed > 0 {
		overall = "FAIL"
	} else if warned > 0 {
		overall = "WARN"
	}

	report := fmt.Sprintf("# %s Audit Report\n\n- **Target:** %%s\n- **Audited At:** %%s\n- **Overall Severity:** %%s\n- **Total Findings:** %%d (Failed: %%d, Warned: %%d)\n",
		in.Target, now, overall, len(findings), failed, warned)
	art, err := ctx.FS().EmitArtifact("%s-report.md", "text/markdown", []byte(report))
	if err != nil {
		return Output{}, err
	}

	return Output{
		Skill:           %q,
		Target:          in.Target,
		OverallSeverity: overall,
		AuditedAt:       now,
		Summary: Summary{
			TotalFindings: len(findings),
			Failed:        failed,
			Warned:        warned,
		},
		Findings:  findings,
		Artifacts: []vraxter.Artifact{art},
	}, nil
}

func main() {
	vraxter.Run(handle)
}
`, name, name, name, name, name)
}

func renderGoMod(name string) string {
	return fmt.Sprintf(`module example.com/vraxter-skills/%s

go 1.26.0

require github.com/vraxter/sdks/go v1.0.0
`, name)
}
