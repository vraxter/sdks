package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"go/parser"
	"go/token"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// minimalValidWASM constructs a tiny valid WASM binary exporting _start
// with 1 memory page, 1 bounded table (size 4), and optional imports.
func minimalValidWASM(imports [][2]string, memPages uint32, tableCount, tableElems uint32, exportName string) []byte {
	var out bytes.Buffer
	out.Write([]byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00})

	// Type section: 1 type () -> ()
	writeSec(&out, 1, []byte{0x01, 0x60, 0x00, 0x00})

	// Import section (func imports)
	if len(imports) > 0 {
		var imp bytes.Buffer
		appendULEB(&imp, uint32(len(imports)))
		for _, pair := range imports {
			appendName(&imp, pair[0])
			appendName(&imp, pair[1])
			imp.WriteByte(0x00) // func
			imp.WriteByte(0x00) // type 0
		}
		writeSec(&out, 2, imp.Bytes())
	}

	// Function section: 1 function of type 0
	writeSec(&out, 3, []byte{0x01, 0x00})

	// Table section
	if tableCount > 0 {
		var tbl bytes.Buffer
		appendULEB(&tbl, tableCount)
		for i := uint32(0); i < tableCount; i++ {
			tbl.WriteByte(0x70) // funcref
			tbl.WriteByte(0x01) // has max
			appendULEB(&tbl, tableElems)
			appendULEB(&tbl, tableElems)
		}
		writeSec(&out, 4, tbl.Bytes())
	}

	// Memory section
	if memPages > 0 {
		var mem bytes.Buffer
		mem.WriteByte(0x01) // 1 memory
		mem.WriteByte(0x00) // min only
		appendULEB(&mem, memPages)
		writeSec(&out, 5, mem.Bytes())
	}

	// Export section
	if exportName != "" {
		var exp bytes.Buffer
		exp.WriteByte(0x01)
		appendName(&exp, exportName)
		exp.WriteByte(0x00) // func
		appendULEB(&exp, uint32(len(imports)))
		writeSec(&out, 7, exp.Bytes())
	}

	// Code section: 1 empty body (0 locals, end)
	writeSec(&out, 10, []byte{0x01, 0x02, 0x00, 0x0b})
	return out.Bytes()
}

func writeSec(buf *bytes.Buffer, id byte, payload []byte) {
	buf.WriteByte(id)
	appendULEB(buf, uint32(len(payload)))
	buf.Write(payload)
}

func appendName(buf *bytes.Buffer, s string) {
	appendULEB(buf, uint32(len(s)))
	buf.WriteString(s)
}

func appendULEB(buf *bytes.Buffer, v uint32) {
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			b |= 0x80
		}
		buf.WriteByte(b)
		if v == 0 {
			return
		}
	}
}

func TestEndToEndCLIWorkflow(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	privPath := filepath.Join(dir, "author.key")
	pubPath := filepath.Join(dir, "author.pub")
	skillDir := filepath.Join(dir, "my-skill")
	bundlePath := filepath.Join(dir, "my-skill.vxpkg")
	unpackDir := filepath.Join(dir, "unpacked")

	var stdout, stderr bytes.Buffer
	// 1. keygen
	if err := run([]string{"keygen", "--out-priv", privPath, "--out-pub", pubPath}, &stdout, &stderr); err != nil {
		t.Fatalf("keygen failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "fingerprint") {
		t.Fatalf("unexpected keygen output: %s", stdout.String())
	}

	// 2. init (--trust verified aliases cleanly to corporate)
	stdout.Reset()
	if err := run([]string{"init", "--name", "demo-audit", "--trust", "verified", "--out-dir", skillDir}, &stdout, &stderr); err != nil {
		t.Fatalf("init failed: %v", err)
	}
	if !strings.Contains(stdout.String(), `"corporate"`) {
		t.Fatalf("expected corporate tier in init output: %s", stdout.String())
	}
	// Duplicate init refuses to overwrite
	if err := run([]string{"init", "--name", "demo-audit", "--trust", "ephemeral", "--out-dir", skillDir}, &stdout, &stderr); err == nil {
		t.Fatal("expected init to refuse overwriting existing files")
	}

	// 3. pack
	wasmPath := filepath.Join(dir, "demo.wasm")
	wasmBytes := minimalValidWASM([][2]string{{"wasi_snapshot_preview1", "fd_write"}}, 2, 1, 8, "_start")
	if err := os.WriteFile(wasmPath, wasmBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	if err := run([]string{
		"pack", "--wasm", wasmPath, "--manifest", filepath.Join(skillDir, "skill.yaml"),
		"--key", privPath, "-o", bundlePath,
	}, &stdout, &stderr); err != nil {
		t.Fatalf("pack failed: %v", err)
	}

	// 4. verify (by pubkey file AND literal hex)
	stdout.Reset()
	if err := run([]string{"verify", "--bundle", bundlePath, "--pubkey", pubPath}, &stdout, &stderr); err != nil {
		t.Fatalf("verify failed: %v", err)
	}
	pubHexRaw, _ := os.ReadFile(pubPath)
	stdout.Reset()
	if err := run([]string{"verify", "--bundle", bundlePath, "--pubkey", strings.TrimSpace(string(pubHexRaw))}, &stdout, &stderr); err != nil {
		t.Fatalf("verify by literal hex failed: %v", err)
	}

	// Wrong public key fails verify
	wrongPriv := filepath.Join(dir, "wrong.key")
	wrongPub := filepath.Join(dir, "wrong.pub")
	if _, _, err := GenerateKeyPair(wrongPriv, wrongPub); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"verify", "--bundle", bundlePath, "--pubkey", wrongPub}, &stdout, &stderr); err == nil {
		t.Fatal("verify with wrong pubkey must fail")
	}

	// 5. inspect
	stdout.Reset()
	if err := run([]string{"inspect", "--bundle", bundlePath}, &stdout, &stderr); err != nil {
		t.Fatalf("inspect failed: %v", err)
	}
	if !strings.Contains(stdout.String(), `"demo-audit"`) {
		t.Fatalf("unexpected inspect output: %s", stdout.String())
	}

	// 6. unpack
	stdout.Reset()
	if err := run([]string{"unpack", "--bundle", bundlePath, "--out-dir", unpackDir}, &stdout, &stderr); err != nil {
		t.Fatalf("unpack failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(unpackDir, "demo-audit.manifest.json")); err != nil {
		t.Fatalf("unpacked manifest missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(unpackDir, "demo-audit.wasm")); err != nil {
		t.Fatalf("unpacked wasm missing: %v", err)
	}

	// Load JSON manifest directly via LoadManifestFile
	loadedJSON, err := LoadManifestFile(filepath.Join(unpackDir, "demo-audit.manifest.json"))
	if err != nil || loadedJSON.Name != "demo-audit" {
		t.Fatalf("LoadManifestFile JSON failed: %+v err=%v", loadedJSON, err)
	}
}

func TestConformanceInvalidManifests(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(filepath.Join("..", "..", "conformance", "invalid_manifests.json"))
	if err != nil {
		t.Fatalf("read invalid_manifests.json: %v", err)
	}
	var cases []struct {
		Case          string        `json:"case"`
		ExpectedError string        `json:"expected_error"`
		Manifest      SkillManifest `json:"manifest"`
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatalf("unmarshal invalid_manifests.json: %v", err)
	}
	for _, tc := range cases {
		err := ValidateManifest(tc.Manifest, false)
		if err == nil {
			t.Errorf("case %s: expected validation error containing %q, got nil", tc.Case, tc.ExpectedError)
			continue
		}
		if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.ExpectedError)) {
			t.Errorf("case %s: error %q does not mention %q", tc.Case, err.Error(), tc.ExpectedError)
		}
	}
}

func TestCheckWASMNegativeCases(t *testing.T) {
	t.Parallel()
	baseManifest := SkillManifest{
		Name: "test", Version: "1.0.0", TenantID: "default", VerticalID: "v", TrustTier: TrustTierCorporate,
		InputSchema: json.RawMessage(`{"type":"object"}`), OutputSchema: json.RawMessage(`{"type":"object"}`),
		Limits: ResourceLimits{
			MaxFuel: 1000, MaxMemoryPages: 4, Timeout: Duration(time.Second),
			MaxDiskBytes: 1024, MaxFiles: 4, MaxFileBytes: 512, MaxStdoutBytes: 1024, MaxStderrBytes: 1024,
		},
		Network: NetworkPolicy{Mode: NetworkModeNone},
	}

	// Forbidden raw socket WASI import
	if _, err := CheckWASM(minimalValidWASM([][2]string{{"wasi_snapshot_preview1", "sock_recv"}}, 1, 0, 0, "_start"), baseManifest); err == nil {
		t.Fatal("sock_recv must be rejected")
	}
	// Forbidden env.* import (vraxter-core only allows vraxter_host)
	if _, err := CheckWASM(minimalValidWASM([][2]string{{"env", "http_request"}}, 1, 0, 0, "_start"), baseManifest); err == nil {
		t.Fatal("env.http_request must be rejected")
	}
	// vraxter_host.http_request denied when network.mode == none, allowed when mode == allowlist
	httpWasm := minimalValidWASM([][2]string{{"vraxter_host", "http_request"}}, 1, 0, 0, "_start")
	if _, err := CheckWASM(httpWasm, baseManifest); err == nil {
		t.Fatal("http_request should be denied when mode=none")
	}
	allowNet := baseManifest
	allowNet.Network = NetworkPolicy{Mode: NetworkModeAllowlist, AllowTCPProbe: true}
	if _, err := CheckWASM(httpWasm, allowNet); err != nil {
		t.Fatalf("http_request should succeed when allowlist enabled: %v", err)
	}
	// vraxter_host.tls_probe allowed with AllowTCPProbe
	tlsWasm := minimalValidWASM([][2]string{{"vraxter_host", "tls_probe"}}, 1, 0, 0, "run")
	if _, err := CheckWASM(tlsWasm, allowNet); err != nil {
		t.Fatalf("tls_probe should succeed with AllowTCPProbe and run export: %v", err)
	}
	// Memory exceeds manifest limit
	if _, err := CheckWASM(minimalValidWASM(nil, 5, 0, 0, "_start"), baseManifest); err == nil {
		t.Fatal("initial memory pages > max_memory_pages must fail")
	}
	// Too many tables (>16) and too many elements (>10000)
	if _, err := CheckWASM(minimalValidWASM(nil, 1, 17, 1, "_start"), baseManifest); err == nil {
		t.Fatal(">16 tables must fail")
	}
	if _, err := CheckWASM(minimalValidWASM(nil, 1, 1, 10001, "_start"), baseManifest); err == nil {
		t.Fatal(">10000 table elements must fail")
	}
	// Reserved fuel export rejected
	if _, err := CheckWASM(minimalValidWASM(nil, 1, 0, 0, "__vraxter_fuel"), baseManifest); err == nil {
		t.Fatal("reserved __vraxter_fuel export must fail")
	}
	// Missing _start / run export rejected
	if _, err := CheckWASM(minimalValidWASM(nil, 1, 0, 0, "helper"), baseManifest); err == nil {
		t.Fatal("missing _start/run entrypoint must fail")
	}
	// Invalid WASM header
	if _, err := CheckWASM([]byte("not-wasm"), baseManifest); err == nil {
		t.Fatal("invalid WASM header must fail")
	}
}

func TestCanonicalJCSAndKeyFormatsAndBundleErrors(t *testing.T) {
	t.Parallel()
	// Exact JCS ordering, int64 precision, float formatting, string escapes
	in := `{"z":9223372036854775807,"a":"line\n\t\"\\","f":1e25,"zero":-0,"arr":[true,false,null,0.5]}`
	canon, err := CanonicalizeJSON([]byte(in))
	if err != nil {
		t.Fatalf("CanonicalizeJSON failed: %v", err)
	}
	want := `{"a":"line\n\t\"\\","arr":[true,false,null,0.5],"f":1e+25,"z":9223372036854775807,"zero":0}`
	if string(canon) != want {
		t.Fatalf("JCS mismatch:\n got: %s\nwant: %s", string(canon), want)
	}
	if _, err := CanonicalizeJSON([]byte(`{}{}`)); err == nil {
		t.Fatal("trailing JSON must fail")
	}
	if err := writeJCSFloat(&bytes.Buffer{}, math.NaN()); err == nil {
		t.Fatal("NaN must fail JCS")
	}

	// Key formats: raw 32B seed, raw 64B priv, 64-char hex seed, corrupted 64B priv, raw 32B pub
	dir := t.TempDir()
	seed := bytes.Repeat([]byte{0x42}, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)

	seedPath := filepath.Join(dir, "seed.bin")
	hexSeedPath := filepath.Join(dir, "seed.hex")
	rawPrivPath := filepath.Join(dir, "priv.bin")
	badPrivPath := filepath.Join(dir, "badpriv.bin")
	rawPubPath := filepath.Join(dir, "pub.bin")
	_ = os.WriteFile(seedPath, seed, 0o600)
	_ = os.WriteFile(hexSeedPath, []byte(hex.EncodeToString(seed)), 0o600)
	_ = os.WriteFile(rawPrivPath, priv, 0o600)
	corrupt := bytes.Clone(priv)
	corrupt[63] ^= 0xff
	_ = os.WriteFile(badPrivPath, corrupt, 0o600)
	_ = os.WriteFile(rawPubPath, pub, 0o644)

	for _, p := range []string{seedPath, hexSeedPath, rawPrivPath} {
		loaded, err := LoadPrivateKey(p)
		if err != nil || !bytes.Equal(loaded, priv) {
			t.Fatalf("LoadPrivateKey(%s) failed: %v", p, err)
		}
	}
	if _, err := LoadPrivateKey(badPrivPath); err == nil {
		t.Fatal("corrupted 64B private key must fail consistency check")
	}
	loadedPub, err := LoadPublicKey(rawPubPath)
	if err != nil || !bytes.Equal(loadedPub, pub) {
		t.Fatalf("LoadPublicKey(raw) failed: %v", err)
	}

	// Corrupt .vxpkg with unexpected entry & non-regular tar entry
	badBundle := filepath.Join(dir, "bad.vxpkg")
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: "../evil.txt", Typeflag: tar.TypeReg, Mode: 0o644, Size: 1})
	_, _ = tw.Write([]byte("x"))
	_ = tw.Close()
	_ = gz.Close()
	_ = os.WriteFile(badBundle, b.Bytes(), 0o644)
	if _, _, _, err := ReadBundle(badBundle); err == nil {
		t.Fatal("unexpected bundle entry must fail")
	}

	// CLI error paths
	var out, errBuf bytes.Buffer
	for _, args := range [][]string{
		{},
		{"unknown"},
		{"pack"},
		{"verify"},
		{"inspect"},
		{"unpack"},
		{"init", "--name", "ok", "--trust", "bogus"},
		{"keygen", "--out-priv", "", "--out-pub", ""},
	} {
		if err := run(args, &out, &errBuf); err == nil {
			t.Errorf("expected error for args %v", args)
		}
	}

	// Duration string JSON unmarshal & invalid duration
	var d Duration
	if err := json.Unmarshal([]byte(`"5s"`), &d); err != nil || time.Duration(d) != 5*time.Second {
		t.Fatalf("Duration string unmarshal failed: %v %v", d, err)
	}
	if err := json.Unmarshal([]byte(`"bad"`), &d); err == nil {
		t.Fatal("invalid duration string must fail")
	}
}

func TestVXPKGAdditionalNegativeCoverage(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	// 1. Tampered wasm inside signed bundle triggers SHA-256 mismatch
	privPath := filepath.Join(dir, "k.key")
	pubPath := filepath.Join(dir, "k.pub")
	if _, _, err := GenerateKeyPair(privPath, pubPath); err != nil {
		t.Fatal(err)
	}
	priv, err := LoadPrivateKey(privPath)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := LoadPublicKey(pubPath)
	if err != nil {
		t.Fatal(err)
	}
	wasmBytes := minimalValidWASM(nil, 1, 0, 0, "_start")
	m := SkillManifest{
		Name: "tamper", Version: "1.0.0", TenantID: "default", VerticalID: "v", TrustTier: TrustTierCorporate,
		InputSchema: json.RawMessage(`{"type":"object"}`), OutputSchema: json.RawMessage(`{"type":"object"}`),
		Limits: ResourceLimits{
			MaxFuel: 1000, MaxMemoryPages: 4, Timeout: Duration(time.Second),
			MaxDiskBytes: 1024, MaxFiles: 4, MaxFileBytes: 512, MaxStdoutBytes: 1024, MaxStderrBytes: 1024,
		},
		Network: NetworkPolicy{Mode: NetworkModeNone},
	}
	if err := SignManifest(priv, &m, wasmBytes); err != nil {
		t.Fatal(err)
	}
	alteredWasm := append(bytes.Clone(wasmBytes), 0x00)
	if err := VerifyManifestCrypto(pub, m, alteredWasm); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("expected SHA-256 mismatch, got %v", err)
	}
	// Malformed signature & invalid key size
	badSigM := m
	badSigM.Signature = "zz"
	if err := VerifyManifestCrypto(pub, badSigM, wasmBytes); err == nil {
		t.Fatal("malformed sig must fail")
	}
	if err := VerifyManifestCrypto(ed25519.PublicKey{1, 2}, m, wasmBytes); err == nil {
		t.Fatal("short pubkey must fail")
	}
	if err := SignManifest(ed25519.PrivateKey{1, 2}, &m, wasmBytes); err == nil {
		t.Fatal("short privkey must fail")
	}

	// 2. Bundle archive negative cases: symlink, duplicate entry, incomplete bundle, corrupt gzip
	writeTarGz := func(name string, entries []struct {
		hdr  tar.Header
		body []byte
	}) string {
		p := filepath.Join(dir, name)
		var b bytes.Buffer
		gz := gzip.NewWriter(&b)
		tw := tar.NewWriter(gz)
		for _, e := range entries {
			h := e.hdr
			if h.Typeflag == tar.TypeReg {
				h.Size = int64(len(e.body))
			}
			_ = tw.WriteHeader(&h)
			if len(e.body) > 0 {
				_, _ = tw.Write(e.body)
			}
		}
		_ = tw.Close()
		_ = gz.Close()
		_ = os.WriteFile(p, b.Bytes(), 0o644)
		return p
	}
	symBundle := writeTarGz("sym.vxpkg", []struct {
		hdr  tar.Header
		body []byte
	}{{hdr: tar.Header{Name: bundleManifestEntry, Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}}})
	if _, _, _, err := ReadBundle(symBundle); err == nil {
		t.Fatal("symlink bundle entry must fail")
	}
	dupBundle := writeTarGz("dup.vxpkg", []struct {
		hdr  tar.Header
		body []byte
	}{
		{hdr: tar.Header{Name: bundleManifestEntry, Typeflag: tar.TypeReg, Mode: 0o644}, body: []byte("{}")},
		{hdr: tar.Header{Name: bundleManifestEntry, Typeflag: tar.TypeReg, Mode: 0o644}, body: []byte("{}")},
	})
	if _, _, _, err := ReadBundle(dupBundle); err == nil {
		t.Fatal("duplicate manifest.json must fail")
	}
	incBundle := writeTarGz("inc.vxpkg", []struct {
		hdr  tar.Header
		body []byte
	}{{hdr: tar.Header{Name: bundleManifestEntry, Typeflag: tar.TypeReg, Mode: 0o644}, body: []byte("{}")}})
	if _, _, _, err := ReadBundle(incBundle); err == nil {
		t.Fatal("incomplete bundle missing skill.wasm must fail")
	}
	badGzip := filepath.Join(dir, "bad.gz")
	_ = os.WriteFile(badGzip, []byte("not-gzip"), 0o644)
	if _, _, _, err := ReadBundle(badGzip); err == nil {
		t.Fatal("non-gzip bundle must fail")
	}

	// 3. Manifest YAML & network negative cases
	badYAML := filepath.Join(dir, "bad.yaml")
	_ = os.WriteFile(badYAML, []byte("name: a\nlimits:\n  timeout: notaduration\n"), 0o644)
	if _, err := LoadManifestFile(badYAML); err == nil {
		t.Fatal("invalid YAML duration must fail")
	}
	strSchemaYAML := filepath.Join(dir, "strschema.yaml")
	_ = os.WriteFile(strSchemaYAML, []byte("name: a\nversion: 1.0.0\nvertical_id: v\ntrust_tier: corporate\ninput_schema: '{\"type\":\"object\"}'\noutput_schema: '{\"type\":\"object\"}'\nlimits:\n  max_fuel: 100\n  max_memory_pages: 4\n  timeout: 5000000000\n  max_disk_bytes: 1024\n  max_files: 2\n  max_file_bytes: 512\n  max_stdout_bytes: 512\n  max_stderr_bytes: 512\n"), 0o644)
	if parsed, err := LoadManifestFile(strSchemaYAML); err != nil || parsed.Name != "a" {
		t.Fatalf("string schema & numeric timeout YAML should succeed: %v", err)
	}
	netCases := []NetworkPolicy{
		{Mode: "bogus"},
		{Mode: NetworkModeAllowlist, AllowedDomains: []string{"169.254.169.254"}},
		{Mode: NetworkModeAllowlist, AllowedCIDRs: []string{"bad-cidr"}},
		{Mode: NetworkModeAllowlist, AllowedCIDRs: []string{"::ffff:10.0.0.0/104"}},
		{Mode: NetworkModeAllowlist, AllowedPorts: []uint16{0}},
	}
	for _, nc := range netCases {
		if err := validateNetworkPolicy(nc); err == nil {
			t.Errorf("expected invalid network policy error for %+v", nc)
		}
	}

	// 4. JCS edge cases: control chars, uint64, negative exponent, UTF-16 order
	jcsIn := `{"\u0001":18446744073709551615,"b":"\b\f\r","small":1e-8,"u":"é"}`
	if _, err := CanonicalizeJSON([]byte(jcsIn)); err != nil {
		t.Fatalf("JCS edge case failed: %v", err)
	}

	// 5. WASM parser edge cases: bad section id, truncated section, import descriptor kinds (table/mem/global)
	if _, err := parseWASMSections([]byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 99, 0}); err == nil {
		t.Fatal("unsupported section id must fail")
	}
	if _, err := parseWASMSections([]byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 1, 50, 0}); err == nil {
		t.Fatal("truncated section must fail")
	}
	if _, err := skipImportDescriptor([]byte{0x70, 0x00, 0x01}, 0, 0x01); err != nil {
		t.Fatalf("skip table import failed: %v", err)
	}
	if _, err := skipImportDescriptor([]byte{0x00, 0x01}, 0, 0x02); err != nil {
		t.Fatalf("skip memory import failed: %v", err)
	}
	if _, err := skipImportDescriptor([]byte{0x7f, 0x00}, 0, 0x03); err != nil {
		t.Fatalf("skip global import failed: %v", err)
	}
	if _, err := skipImportDescriptor([]byte{}, 0, 0x99); err == nil {
		t.Fatal("unknown import kind must fail")
	}

	// 6. Verify pack/verify/inspect/unpack with missing files
	var out, errBuf bytes.Buffer
	if err := run([]string{"verify", "--bundle", filepath.Join(dir, "nope.vxpkg"), "--pubkey", pubPath}, &out, &errBuf); err == nil {
		t.Fatal("verify missing bundle must fail")
	}
	if err := run([]string{"inspect", "--bundle", filepath.Join(dir, "nope.vxpkg")}, &out, &errBuf); err == nil {
		t.Fatal("inspect missing bundle must fail")
	}
	if err := run([]string{"unpack", "--bundle", filepath.Join(dir, "nope.vxpkg"), "--out-dir", dir}, &out, &errBuf); err == nil {
		t.Fatal("unpack missing bundle must fail")
	}
}

func TestVXPKGFineGrainedEdgeCases(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	// Unsupported JCS value type & invalid number
	if err := writeCanonicalValue(&bytes.Buffer{}, struct{}{}); err == nil {
		t.Fatal("unsupported JCS type must fail")
	}
	if err := writeJCSNumber(&bytes.Buffer{}, json.Number("not-a-num")); err == nil {
		t.Fatal("invalid JCS number must fail")
	}
	if _, err := CanonicalMarshal(make(chan int)); err == nil {
		t.Fatal("unmarshalable value must fail CanonicalMarshal")
	}

	// ValidateManifest requireSigned checks & scope ID checks
	m := SkillManifest{
		Name: "a", Version: "1.0.0", TenantID: "bad|tenant", VerticalID: "v", TrustTier: TrustTierCorporate,
		InputSchema: json.RawMessage(`{"type":"object"}`), OutputSchema: json.RawMessage(`{"type":"object"}`),
		Limits: ResourceLimits{MaxFuel: 1, MaxMemoryPages: 1, Timeout: Duration(1), MaxDiskBytes: 1, MaxFiles: 1, MaxFileBytes: 1, MaxStdoutBytes: 1, MaxStderrBytes: 1},
	}
	if err := ValidateManifest(m, false); err == nil {
		t.Fatal("pipe in tenant_id must fail")
	}
	m.TenantID = "default"
	m.VerticalID = ""
	if err := ValidateManifest(m, false); err == nil {
		t.Fatal("empty vertical_id must fail")
	}
	m.VerticalID = "v"
	if err := ValidateManifest(m, true); err == nil {
		t.Fatal("missing wasm_sha256 with requireSigned=true must fail")
	}
	m.WasmSHA256 = strings.Repeat("a", 64)
	if err := ValidateManifest(m, true); err == nil {
		t.Fatal("missing signature with requireSigned=true must fail")
	}
	m.Limits.MaxFuel = uint64(math.MaxInt64) + 1
	if err := ValidateManifest(m, false); err == nil {
		t.Fatal("max_fuel > MaxInt64 must fail")
	}

	// Key loader negative cases
	shortKey := filepath.Join(dir, "short.key")
	_ = os.WriteFile(shortKey, []byte("short"), 0o600)
	if _, err := LoadPrivateKey(shortKey); err == nil {
		t.Fatal("short private key must fail")
	}
	if _, err := LoadPrivateKey(filepath.Join(dir, "missing.key")); err == nil {
		t.Fatal("missing private key must fail")
	}
	if _, err := LoadPublicKey(""); err == nil {
		t.Fatal("empty public key spec must fail")
	}
	if _, err := LoadPublicKey(filepath.Join(dir, "missing.pub")); err == nil {
		t.Fatal("missing public key must fail")
	}
	if _, err := LoadPublicKey(shortKey); err == nil {
		t.Fatal("invalid public key file must fail")
	}

	// LEB128 overflow & truncated name/limits
	if _, _, err := readULEB128([]byte{0x80, 0x80, 0x80, 0x80, 0x80}, 0); err == nil {
		t.Fatal("LEB128 overflow must fail")
	}
	if _, _, err := readWASMName([]byte{0x05, 'a'}, 0); err == nil {
		t.Fatal("truncated WASM name must fail")
	}
	if _, _, _, _, err := readLimitsMinMax([]byte{}, 0); err == nil {
		t.Fatal("empty limits must fail")
	}

	// LoadManifestFile errors: missing file, bad JSON, missing schema
	if _, err := LoadManifestFile(filepath.Join(dir, "missing.yaml")); err == nil {
		t.Fatal("missing manifest must fail")
	}
	badJSON := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(badJSON, []byte("{bad"), 0o644)
	if _, err := LoadManifestFile(badJSON); err == nil {
		t.Fatal("malformed JSON manifest must fail")
	}
	noSchemaYAML := filepath.Join(dir, "noschema.yaml")
	_ = os.WriteFile(noSchemaYAML, []byte("name: a\nversion: 1.0.0\n"), 0o644)
	if _, err := LoadManifestFile(noSchemaYAML); err == nil {
		t.Fatal("missing input_schema must fail")
	}

	// runPack error paths: invalid manifest, bad wasm
	var out, errBuf bytes.Buffer
	badWasm := filepath.Join(dir, "empty.wasm")
	_ = os.WriteFile(badWasm, []byte{}, 0o644)
	goodYAML := filepath.Join(dir, "good.yaml")
	_ = os.WriteFile(goodYAML, []byte(renderSkillYAML("s1", TrustTierCorporate)), 0o644)
	privPath := filepath.Join(dir, "a.key")
	pubPath := filepath.Join(dir, "a.pub")
	_, _, _ = GenerateKeyPair(privPath, pubPath)
	if err := run([]string{"pack", "--wasm", badWasm, "--manifest", goodYAML, "--key", privPath, "-o", filepath.Join(dir, "o.vxpkg")}, &out, &errBuf); err == nil {
		t.Fatal("empty wasm pack must fail")
	}
}

func TestConformanceValidSignedVector(t *testing.T) {
	t.Parallel()
	pub, err := LoadPublicKey(filepath.Join("..", "..", "conformance", "test_author.pub"))
	if err != nil {
		t.Fatalf("load test_author.pub: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "conformance", "valid_manifest.json"))
	if err != nil {
		t.Fatalf("read valid_manifest.json: %v", err)
	}
	var doc struct {
		MinimalWasmHex string        `json:"minimal_wasm_hex"`
		Manifest       SkillManifest `json:"manifest"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal valid_manifest.json: %v", err)
	}
	wasmBytes, err := hex.DecodeString(doc.MinimalWasmHex)
	if err != nil {
		t.Fatalf("decode minimal_wasm_hex: %v", err)
	}
	if err := ValidateManifest(doc.Manifest, true); err != nil {
		t.Fatalf("ValidateManifest failed: %v", err)
	}
	if err := VerifyManifestCrypto(pub, doc.Manifest, wasmBytes); err != nil {
		t.Fatalf("VerifyManifestCrypto failed on golden conformance vector: %v", err)
	}
	if _, err := CheckWASM(wasmBytes, doc.Manifest); err != nil {
		t.Fatalf("CheckWASM failed on golden conformance vector: %v", err)
	}
}

func TestInitSkillCanonicalExecutiveSchemaAndFlags(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	skillDir := filepath.Join(dir, "pci-guard")

	var stdout, stderr bytes.Buffer
	if err := run([]string{
		"init",
		"--name", "pci-pan-guard",
		"--trust", "corporate",
		"--tenant", "pampapay-prod",
		"--vertical", "fintech-pci",
		"--lang", "go",
		"--out-dir", skillDir,
	}, &stdout, &stderr); err != nil {
		t.Fatalf("init with tenant/vertical/lang failed: %v", err)
	}
	if !strings.Contains(stdout.String(), `"pampapay-prod"`) || !strings.Contains(stdout.String(), `"fintech-pci"`) {
		t.Fatalf("expected tenant and vertical in init JSON output: %s", stdout.String())
	}

	// Verify skill.yaml loads cleanly, carries scoped tenant/vertical, and declares canonical Executive Finding Schema.
	mf, err := LoadManifestFile(filepath.Join(skillDir, "skill.yaml"))
	if err != nil {
		t.Fatalf("LoadManifestFile(scaffolded skill.yaml): %v", err)
	}
	if err := ValidateManifest(mf, false); err != nil {
		t.Fatalf("ValidateManifest(scaffolded skill.yaml): %v", err)
	}
	if mf.TenantID != "pampapay-prod" || mf.VerticalID != "fintech-pci" {
		t.Fatalf("unexpected scoped manifest: tenant=%q vertical=%q", mf.TenantID, mf.VerticalID)
	}
	outSchema := string(mf.OutputSchema)
	for _, field := range []string{"overall_severity", "audited_at", "findings", "control_id", "resource", "redacted_preview", "artifacts"} {
		if !strings.Contains(outSchema, field) {
			t.Fatalf("scaffolded output_schema missing canonical field %q: %s", field, outSchema)
		}
	}

	// Verify generated main.go parses as valid Go syntax and emits artifacts via ctx.FS().EmitArtifact.
	mainBytes, err := os.ReadFile(filepath.Join(skillDir, "main.go"))
	if err != nil {
		t.Fatalf("read scaffolded main.go: %v", err)
	}
	if _, err := parser.ParseFile(token.NewFileSet(), "main.go", mainBytes, parser.AllErrors); err != nil {
		t.Fatalf("scaffolded main.go has invalid Go syntax: %v\n%s", err, string(mainBytes))
	}
	mainSrc := string(mainBytes)
	for _, sym := range []string{"OverallSeverity", "AuditedAt", "ControlID", "RedactedPreview", "ctx.FS().EmitArtifact"} {
		if !strings.Contains(mainSrc, sym) {
			t.Fatalf("scaffolded main.go missing canonical symbol %q", sym)
		}
	}

	// Negative flag validation: unsupported language & invalid tenant_id.
	if err := run([]string{"init", "--name", "bad-lang", "--lang", "ruby", "--out-dir", filepath.Join(dir, "l")}, &stdout, &stderr); err == nil {
		t.Fatal("unsupported --lang must fail")
	}
	if err := run([]string{"init", "--name", "bad-tenant", "--tenant", "bad|tenant", "--out-dir", filepath.Join(dir, "t")}, &stdout, &stderr); err == nil {
		t.Fatal("invalid --tenant must fail")
	}
}
