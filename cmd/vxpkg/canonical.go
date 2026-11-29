package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

// CanonicalizeJSON transforms valid JSON into RFC 8785 (JCS) deterministic
// canonical JSON bytes identical to vraxter-core/internal/crypto/canonical.go.
func CanonicalizeJSON(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, fmt.Errorf("invalid JSON input: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("unexpected trailing JSON data")
	}

	var buf bytes.Buffer
	if err := writeCanonicalValue(&buf, value); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// CanonicalMarshal marshals v to JSON and canonicalizes it per RFC 8785 (JCS).
func CanonicalMarshal(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("json marshal failed: %w", err)
	}
	return CanonicalizeJSON(raw)
}

// CanonicalManifestSigningBytes serializes manifest with signature cleared
// using RFC 8785 (JCS), matching vraxter-core/internal/sandbox.CanonicalManifestSigningBytes.
func CanonicalManifestSigningBytes(m SkillManifest) ([]byte, error) {
	m.Normalize()
	m.Signature = ""
	return CanonicalMarshal(m)
}

// SignManifest computes the SHA-256 digest of wasmBytes and signs the JCS
// canonical manifest payload with priv, populating WasmSHA256 and Signature.
func SignManifest(priv ed25519.PrivateKey, m *SkillManifest, wasmBytes []byte) error {
	if m == nil || len(wasmBytes) == 0 {
		return errors.New("manifest and non-empty wasm bytes are required")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return errors.New("invalid Ed25519 private key size")
	}
	sum := sha256.Sum256(wasmBytes)
	m.WasmSHA256 = hex.EncodeToString(sum[:])
	if m.SigningKeyID == "" {
		pub := priv.Public().(ed25519.PublicKey)
		m.SigningKeyID = KeyFingerprint(pub)
	}
	m.Normalize()
	payload, err := CanonicalManifestSigningBytes(*m)
	if err != nil {
		return err
	}
	sig := ed25519.Sign(priv, payload)
	m.Signature = hex.EncodeToString(sig)
	return nil
}

// VerifyManifestCrypto checks Ed25519 signature over canonical JCS bytes and
// constant-time SHA-256 equality over raw wasmBytes.
func VerifyManifestCrypto(pub ed25519.PublicKey, m SkillManifest, wasmBytes []byte) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("invalid Ed25519 public key size")
	}
	m.Normalize()
	sigBytes, err := hex.DecodeString(strings.TrimSpace(m.Signature))
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return errors.New("malformed Ed25519 signature in manifest")
	}
	payload, err := CanonicalManifestSigningBytes(m)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, payload, sigBytes) {
		return errors.New("Ed25519 signature verification failed")
	}
	sum := sha256.Sum256(wasmBytes)
	actualHash := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(actualHash), []byte(m.WasmSHA256)) != 1 {
		return fmt.Errorf("WASM SHA-256 mismatch: manifest=%s actual=%s", m.WasmSHA256, actualHash)
	}
	return nil
}

func writeCanonicalValue(buf *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case nil:
		buf.WriteString("null")
		return nil
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
		return nil
	case string:
		writeJCSString(buf, val)
		return nil
	case json.Number:
		return writeJCSNumber(buf, val)
	case int64:
		buf.WriteString(strconv.FormatInt(val, 10))
		return nil
	case uint64:
		buf.WriteString(strconv.FormatUint(val, 10))
		return nil
	case float64:
		return writeJCSFloat(buf, val)
	case []any:
		buf.WriteByte('[')
		for i, elem := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalValue(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			return lessUTF16(keys[i], keys[j])
		})
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeJCSString(buf, k)
			buf.WriteByte(':')
			if err := writeCanonicalValue(buf, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
		return nil
	default:
		return fmt.Errorf("unsupported JSON value type %T", v)
	}
}

func writeJCSNumber(buf *bytes.Buffer, n json.Number) error {
	raw := string(n)
	if !strings.ContainsAny(raw, ".eE") && raw != "-0" {
		if i64, err := strconv.ParseInt(raw, 10, 64); err == nil {
			buf.WriteString(strconv.FormatInt(i64, 10))
			return nil
		}
		if u64, err := strconv.ParseUint(raw, 10, 64); err == nil {
			buf.WriteString(strconv.FormatUint(u64, 10))
			return nil
		}
	}
	f, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return errors.New("invalid JSON number")
	}
	return writeJCSFloat(buf, f)
}

func writeJCSFloat(buf *bytes.Buffer, f float64) error {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return errors.New("NaN and Infinity are forbidden in JCS")
	}
	if f == 0 {
		buf.WriteByte('0')
		return nil
	}
	abs := math.Abs(f)
	if abs >= 1e-6 && abs < 1e21 {
		buf.WriteString(strconv.FormatFloat(f, 'f', -1, 64))
		return nil
	}
	s := strconv.FormatFloat(f, 'e', -1, 64)
	idx := bytes.IndexByte([]byte(s), 'e')
	if idx > 0 && idx+2 < len(s) {
		mantissa := s[:idx]
		sign := s[idx+1]
		expDigits := s[idx+2:]
		for len(expDigits) > 1 && expDigits[0] == '0' {
			expDigits = expDigits[1:]
		}
		buf.WriteString(mantissa)
		buf.WriteByte('e')
		buf.WriteByte(sign)
		buf.WriteString(expDigits)
		return nil
	}
	buf.WriteString(s)
	return nil
}

func writeJCSString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
}

func lessUTF16(a, b string) bool {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	n := len(ua)
	if len(ub) < n {
		n = len(ub)
	}
	for i := 0; i < n; i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}
