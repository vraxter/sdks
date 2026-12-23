// Command vxpkg is the pure-Go (CGO_ENABLED=0) CLI for generating Ed25519 keys,
// scaffolding skills, validating manifests and WASM binaries, signing RFC 8785
// (JCS) SkillManifests, and packing/verifying/inspecting .vxpkg bundles 100%
// compatible with vraxter-core v1.0.0.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "vxpkg error: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: vxpkg <keygen | init | pack | verify | inspect | unpack> [flags]")
	}
	switch args[0] {
	case "keygen":
		return runKeygen(args[1:], stdout, stderr)
	case "init":
		return runInit(args[1:], stdout, stderr)
	case "pack":
		return runPack(args[1:], stdout, stderr)
	case "verify":
		return runVerify(args[1:], stdout, stderr)
	case "inspect":
		return runInspect(args[1:], stdout, stderr)
	case "unpack":
		return runUnpack(args[1:], stdout, stderr)
	default:
		return fmt.Errorf("unknown subcommand %q (expected: keygen, init, pack, verify, inspect, unpack)", args[0])
	}
}

func runKeygen(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("vxpkg keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outPriv := fs.String("out-priv", "author.key", "output path for Ed25519 private key (0600)")
	outPub := fs.String("out-pub", "author.pub", "output path for Ed25519 public key (64-char hex)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pubHex, fp, err := GenerateKeyPair(*outPriv, *outPub)
	if err != nil {
		return err
	}
	return writeJSON(stdout, map[string]any{
		"private_key_path": *outPriv,
		"public_key_path":  *outPub,
		"public_key_hex":   pubHex,
		"fingerprint":      fp,
	})
}

func runInit(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("vxpkg init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "", "skill identifier (e.g. tls-cert-audit)")
	trust := fs.String("trust", TrustTierCorporate, "trust tier: corporate (or verified) | ephemeral")
	tenant := fs.String("tenant", "default", "target tenant_id for skill.yaml")
	vertical := fs.String("vertical", "vraxter-sentinel", "target vertical_id for skill.yaml")
	lang := fs.String("lang", "go", "skill implementation language (supported: go)")
	outDir := fs.String("out-dir", ".", "target directory for scaffolded files")
	if err := fs.Parse(args); err != nil {
		return err
	}
	opts := InitOptions{
		OutDir:     *outDir,
		Name:       *name,
		TrustFlag:  *trust,
		TenantID:   *tenant,
		VerticalID: *vertical,
		Lang:       *lang,
	}
	created, err := InitSkillWithOptions(opts)
	if err != nil {
		return err
	}
	tier, _ := NormalizeTrustTierFlag(*trust)
	return writeJSON(stdout, map[string]any{
		"name":        strings.TrimSpace(*name),
		"trust_tier":  tier,
		"tenant_id":   strings.TrimSpace(*tenant),
		"vertical_id": strings.TrimSpace(*vertical),
		"lang":        strings.ToLower(strings.TrimSpace(*lang)),
		"files":       created,
	})
}

func runPack(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("vxpkg pack", flag.ContinueOnError)
	fs.SetOutput(stderr)
	wasmPath := fs.String("wasm", "", "path to compiled wasip1/wasm binary")
	manifestPath := fs.String("manifest", "", "path to skill.yaml or skill.json")
	keyPath := fs.String("key", "", "path to author Ed25519 private key")
	outPath := fs.String("o", "", "output .vxpkg path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*wasmPath) == "" || strings.TrimSpace(*manifestPath) == "" ||
		strings.TrimSpace(*keyPath) == "" || strings.TrimSpace(*outPath) == "" {
		return errors.New("usage: vxpkg pack --wasm FILE --manifest FILE --key FILE -o OUT.vxpkg")
	}

	manifest, err := LoadManifestFile(*manifestPath)
	if err != nil {
		return err
	}
	if err := ValidateManifest(manifest, false); err != nil {
		return fmt.Errorf("manifest validation failed: %w", err)
	}
	wasmBytes, err := os.ReadFile(*wasmPath)
	if err != nil {
		return fmt.Errorf("read wasm binary: %w", err)
	}
	if len(wasmBytes) == 0 || int64(len(wasmBytes)) > maxWasmBundleBytes {
		return fmt.Errorf("wasm binary size %d out of range (1..%d)", len(wasmBytes), maxWasmBundleBytes)
	}
	report, err := CheckWASM(wasmBytes, manifest)
	if err != nil {
		return fmt.Errorf("WASM static validation failed: %w", err)
	}

	priv, err := LoadPrivateKey(*keyPath)
	if err != nil {
		return err
	}
	defer zeroBytes(priv)

	if err := SignManifest(priv, &manifest, wasmBytes); err != nil {
		return fmt.Errorf("sign manifest: %w", err)
	}
	if err := ValidateManifest(manifest, true); err != nil {
		return err
	}
	if err := PackBundle(*outPath, manifest, wasmBytes); err != nil {
		return fmt.Errorf("pack bundle: %w", err)
	}

	return writeJSON(stdout, map[string]any{
		"bundle":         *outPath,
		"name":           manifest.Name,
		"version":        manifest.Version,
		"trust_tier":     manifest.TrustTier,
		"wasm_sha256":    manifest.WasmSHA256,
		"signing_key_id": manifest.SigningKeyID,
		"wasm_report":    report,
	})
}

func runVerify(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("vxpkg verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bundlePath := fs.String("bundle", "", "path to .vxpkg bundle")
	pubSpec := fs.String("pubkey", "", "author Ed25519 public key (file path or 64-char hex)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*bundlePath) == "" || strings.TrimSpace(*pubSpec) == "" {
		return errors.New("usage: vxpkg verify --bundle FILE.vxpkg --pubkey FILE|HEX")
	}

	pub, err := LoadPublicKey(*pubSpec)
	if err != nil {
		return err
	}
	manifest, _, wasmBytes, err := ReadBundle(*bundlePath)
	if err != nil {
		return err
	}
	if err := ValidateManifest(manifest, true); err != nil {
		return fmt.Errorf("manifest invalid: %w", err)
	}
	if err := VerifyManifestCrypto(pub, manifest, wasmBytes); err != nil {
		return err
	}
	report, err := CheckWASM(wasmBytes, manifest)
	if err != nil {
		return fmt.Errorf("WASM validation failed: %w", err)
	}

	return writeJSON(stdout, map[string]any{
		"valid":          true,
		"name":           manifest.Name,
		"version":        manifest.Version,
		"trust_tier":     manifest.TrustTier,
		"wasm_sha256":    manifest.WasmSHA256,
		"fingerprint":    KeyFingerprint(pub),
		"signing_key_id": manifest.SigningKeyID,
		"wasm_report":    report,
	})
}

func runInspect(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("vxpkg inspect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bundlePath := fs.String("bundle", "", "path to .vxpkg bundle")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*bundlePath) == "" {
		return errors.New("usage: vxpkg inspect --bundle FILE.vxpkg")
	}

	manifest, _, wasmBytes, err := ReadBundle(*bundlePath)
	if err != nil {
		return err
	}
	report, wasmErr := CheckWASM(wasmBytes, manifest)
	secretRefs := make([]string, 0, len(manifest.SecretRefs))
	for _, s := range manifest.SecretRefs {
		secretRefs = append(secretRefs, s.Ref)
	}
	res := map[string]any{
		"name":           manifest.Name,
		"version":        manifest.Version,
		"description":    manifest.Description,
		"tenant_id":      manifest.TenantID,
		"vertical_id":    manifest.VerticalID,
		"trust_tier":     manifest.TrustTier,
		"wasm_sha256":    manifest.WasmSHA256,
		"signing_key_id": manifest.SigningKeyID,
		"signed":         strings.TrimSpace(manifest.Signature) != "",
		"limits":         manifest.Limits,
		"network":        manifest.Network,
		"secret_refs":    secretRefs,
		"wasm_report":    report,
	}
	if wasmErr != nil {
		res["wasm_warning"] = wasmErr.Error()
	}
	return writeJSON(stdout, res)
}

func runUnpack(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("vxpkg unpack", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bundlePath := fs.String("bundle", "", "path to .vxpkg bundle")
	outDir := fs.String("out-dir", ".", "directory to write <name>.manifest.json and <name>.wasm")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*bundlePath) == "" {
		return errors.New("usage: vxpkg unpack --bundle FILE.vxpkg --out-dir DIR")
	}
	mfPath, wasmPath, err := UnpackBundle(*bundlePath, *outDir)
	if err != nil {
		return err
	}
	return writeJSON(stdout, map[string]any{
		"manifest_path": mfPath,
		"wasm_path":     wasmPath,
	})
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
