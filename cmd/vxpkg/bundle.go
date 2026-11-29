package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	bundleManifestEntry = "manifest.json"
	bundleWasmEntry     = "skill.wasm"
	maxManifestBytes    = 2 << 20  // 2 MiB
	maxWasmBundleBytes  = 64 << 20 // 64 MiB
)

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// KeyFingerprint returns the deterministic SHA-256 fingerprint of an Ed25519 public key.
func KeyFingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "sha256:" + hex.EncodeToString(sum[:16])
}

// GenerateKeyPair creates a fresh CSPRNG Ed25519 keypair written in lowercase hex
// compatible with vraxter-core (private key mode 0600, public key mode 0644).
func GenerateKeyPair(privPath, pubPath string) (pubHex, fingerprint string, err error) {
	if strings.TrimSpace(privPath) == "" || strings.TrimSpace(pubPath) == "" {
		return "", "", errors.New("--out-priv and --out-pub are required")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("generate Ed25519 keypair: %w", err)
	}
	defer zeroBytes(priv)

	privHex := []byte(hex.EncodeToString(priv) + "\n")
	defer zeroBytes(privHex)
	pubHex = hex.EncodeToString(pub)

	if err := writeFileSynced(privPath, privHex, 0o600); err != nil {
		return "", "", fmt.Errorf("write private key: %w", err)
	}
	if err := writeFileSynced(pubPath, []byte(pubHex+"\n"), 0o644); err != nil {
		return "", "", fmt.Errorf("write public key: %w", err)
	}
	return pubHex, KeyFingerprint(pub), nil
}

// LoadPrivateKey parses an Ed25519 private key in raw (32B/64B) or hex (64/128 char) format.
func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(strings.TrimSpace(path))
	if err != nil {
		return nil, fmt.Errorf("read private key: %w", err)
	}
	defer zeroBytes(raw)

	trimmed := strings.TrimSpace(string(raw))
	if len(trimmed) == ed25519.SeedSize*2 || len(trimmed) == ed25519.PrivateKeySize*2 {
		if dec, decErr := hex.DecodeString(trimmed); decErr == nil {
			defer zeroBytes(dec)
			return validateOrDerivePrivKey(dec)
		}
	}
	return validateOrDerivePrivKey(raw)
}

func validateOrDerivePrivKey(raw []byte) (ed25519.PrivateKey, error) {
	switch len(raw) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(raw), nil
	case ed25519.PrivateKeySize:
		derived := ed25519.NewKeyFromSeed(raw[:ed25519.SeedSize])
		if !bytes.Equal(derived[ed25519.SeedSize:], raw[ed25519.SeedSize:]) {
			zeroBytes(derived)
			return nil, errors.New("64-byte Ed25519 private key failed public-key consistency check")
		}
		return derived, nil
	default:
		return nil, fmt.Errorf("private key must be raw or hex Ed25519 seed (32B) or private key (64B), got %d bytes", len(raw))
	}
}

// LoadPublicKey parses a 64-char hex Ed25519 public key or file (32B raw or 64-char hex).
func LoadPublicKey(spec string) (ed25519.PublicKey, error) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return nil, errors.New("public key path or 64-char hex is required")
	}
	if len(trimmed) == ed25519.PublicKeySize*2 {
		if dec, err := hex.DecodeString(trimmed); err == nil && len(dec) == ed25519.PublicKeySize {
			return ed25519.PublicKey(dec), nil
		}
	}
	raw, err := os.ReadFile(trimmed)
	if err != nil {
		return nil, fmt.Errorf("read public key %q: %w", trimmed, err)
	}
	if len(raw) == ed25519.PublicKeySize {
		return ed25519.PublicKey(bytes.Clone(raw)), nil
	}
	dec, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(dec) != ed25519.PublicKeySize {
		return nil, errors.New("public key file must contain 32 raw bytes or 64 hex chars")
	}
	return ed25519.PublicKey(dec), nil
}

// PackBundle writes a deterministic .vxpkg tar.gz archive containing manifest.json
// (canonical signed JSON) and skill.wasm.
func PackBundle(outPath string, manifest SkillManifest, wasmBytes []byte) error {
	manifestJSON, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal manifest.json: %w", err)
	}
	manifestJSON = append(manifestJSON, '\n')

	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return err
	}
	gz.ModTime = time.Unix(0, 0).UTC()
	gz.OS = 255

	tw := tar.NewWriter(gz)
	entries := []struct {
		name string
		data []byte
	}{
		{name: bundleManifestEntry, data: manifestJSON},
		{name: bundleWasmEntry, data: wasmBytes},
	}
	for _, e := range entries {
		hdr := &tar.Header{
			Name:     e.name,
			Typeflag: tar.TypeReg,
			Mode:     0o644,
			Size:     int64(len(e.data)),
			ModTime:  time.Unix(0, 0).UTC(),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if _, err := tw.Write(e.data); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	return writeFileSynced(outPath, buf.Bytes(), 0o644)
}

// ReadBundle safely extracts and parses a .vxpkg archive with strict entry and size caps.
func ReadBundle(bundlePath string) (SkillManifest, []byte, []byte, error) {
	f, err := os.Open(bundlePath)
	if err != nil {
		return SkillManifest{}, nil, nil, fmt.Errorf("open bundle: %w", err)
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return SkillManifest{}, nil, nil, fmt.Errorf("invalid .vxpkg gzip stream: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	var manifestBytes, wasmBytes []byte
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return SkillManifest{}, nil, nil, fmt.Errorf("corrupt .vxpkg tar stream: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			return SkillManifest{}, nil, nil, fmt.Errorf("forbidden non-regular tar entry %q", hdr.Name)
		}
		switch hdr.Name {
		case bundleManifestEntry:
			if manifestBytes != nil {
				return SkillManifest{}, nil, nil, errors.New("duplicate manifest.json in bundle")
			}
			manifestBytes, err = readLimitedEntry(tr, maxManifestBytes, bundleManifestEntry)
			if err != nil {
				return SkillManifest{}, nil, nil, err
			}
		case bundleWasmEntry:
			if wasmBytes != nil {
				return SkillManifest{}, nil, nil, errors.New("duplicate skill.wasm in bundle")
			}
			wasmBytes, err = readLimitedEntry(tr, maxWasmBundleBytes, bundleWasmEntry)
			if err != nil {
				return SkillManifest{}, nil, nil, err
			}
		default:
			return SkillManifest{}, nil, nil, fmt.Errorf("unexpected entry %q in .vxpkg bundle", hdr.Name)
		}
	}
	if len(manifestBytes) == 0 || len(wasmBytes) == 0 {
		return SkillManifest{}, nil, nil, errors.New("incomplete .vxpkg bundle: requires manifest.json and skill.wasm")
	}
	var m SkillManifest
	if err := json.Unmarshal(manifestBytes, &m); err != nil {
		return SkillManifest{}, nil, nil, fmt.Errorf("parse bundle manifest.json: %w", err)
	}
	m.Normalize()
	return m, manifestBytes, wasmBytes, nil
}

// UnpackBundle extracts a .vxpkg into <name>.manifest.json and <name>.wasm
// ready for vraxterd --skills-dir.
func UnpackBundle(bundlePath, outDir string) (string, string, error) {
	m, rawManifest, wasmBytes, err := ReadBundle(bundlePath)
	if err != nil {
		return "", "", err
	}
	if err := ValidateManifest(m, true); err != nil {
		return "", "", err
	}
	if err := validateScopeID("name", m.Name); err != nil {
		return "", "", err
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return "", "", err
	}
	mfPath := filepath.Join(outDir, m.Name+".manifest.json")
	wasmPath := filepath.Join(outDir, m.Name+".wasm")
	if err := writeFileSynced(mfPath, rawManifest, 0o644); err != nil {
		return "", "", err
	}
	if err := writeFileSynced(wasmPath, wasmBytes, 0o644); err != nil {
		return "", "", err
	}
	return mfPath, wasmPath, nil
}

func readLimitedEntry(r io.Reader, limit int64, name string) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("bundle entry %s exceeds %d byte cap", name, limit)
	}
	return data, nil
}

func writeFileSynced(path string, data []byte, perm os.FileMode) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	_, wErr := f.Write(data)
	sErr := f.Sync()
	cErr := f.Close()
	if wErr != nil {
		return wErr
	}
	if sErr != nil {
		return sErr
	}
	return cErr
}
