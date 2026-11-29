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

// InitSkill scaffolds a read-only Vraxter skill (skill.yaml, main.go, go.mod) in outDir.
func InitSkill(outDir, name, trustFlag string) ([]string, error) {
	cleanName := strings.TrimSpace(name)
	if err := validateScopeID("name", cleanName); err != nil {
		return nil, err
	}
	tier, err := NormalizeTrustTierFlag(trustFlag)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(outDir) == "" {
		outDir = "."
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, err
	}

	files := map[string]string{
		"skill.yaml": renderSkillYAML(cleanName, tier),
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
	return fmt.Sprintf(`name: %s
version: 0.1.0
description: Read-only Vraxter WASM skill scaffolded by vxpkg.
tenant_id: default
vertical_id: vraxter-sentinel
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
  required: [status, target]
  properties:
    status:
      type: string
      enum: [PASS, WARN, FAIL]
    target:
      type: string
  additionalProperties: false
`, name, trustTier)
}

func renderMainGo(name string) string {
	return fmt.Sprintf(`// Command %s is a read-only Vraxter WASM skill.
package main

import (
	vraxter "github.com/vraxter/sdks/go"
)

type Input struct {
	Target string `+"`json:\"target\"`"+`
}

func (in Input) Validate() error {
	return vraxter.RequireNonEmpty("target", in.Target)
}

type Output struct {
	Status string `+"`json:\"status\"`"+`
	Target string `+"`json:\"target\"`"+`
}

func handle(ctx vraxter.Context, in Input) (Output, error) {
	ctx.Log().Info("evaluating target", "target", in.Target)
	return Output{
		Status: "PASS",
		Target: in.Target,
	}, nil
}

func main() {
	vraxter.Run(handle)
}
`, name)
}

func renderGoMod(name string) string {
	return fmt.Sprintf(`module example.com/vraxter-skills/%s

go 1.26.0

require github.com/vraxter/sdks/go v1.0.0
`, name)
}
