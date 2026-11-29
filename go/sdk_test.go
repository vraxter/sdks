package vraxter_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	vraxter "github.com/vraxter/sdks/go"
	"github.com/vraxter/sdks/go/mock"
)

type sampleIn struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

func (s sampleIn) Validate() error {
	if err := vraxter.RequireNonEmpty("host", s.Host); err != nil {
		return err
	}
	return vraxter.RequirePort("port", s.Port)
}

type sampleOut struct {
	OK        bool               `json:"ok"`
	Artifacts []vraxter.Artifact `json:"artifacts,omitempty"`
}

func TestExecuteAndHTTPAndProbes(t *testing.T) {
	t.Parallel()
	h := mock.NewHost()
	exp := h.Now().Add(90 * 24 * time.Hour)

	h.OnHTTP("POST", "https://api.internal/", vraxter.HTTPResponse{
		StatusCode: 200,
		Headers:    map[string]string{"content-type": "application/json"},
		Body:       `{"accepted":true}`,
	}, nil)
	h.OnTCPProbe("10.0.0.10", 443, vraxter.ProbeResult{Reachable: true, RemoteAddr: "10.0.0.10:443", Latency: 5 * time.Millisecond}, nil)
	h.OnTLSProbe("10.0.0.10", 443, vraxter.ProbeResult{
		Reachable:   true,
		RemoteAddr:  "10.0.0.10:443",
		Latency:     9 * time.Millisecond,
		TLSVersion:  "TLS 1.3",
		PeerSubject: "gw.internal",
		NotAfter:    &exp,
	}, nil)

	var stdout, stderr bytes.Buffer
	code := vraxter.Execute(h.Context(), strings.NewReader(`{"host":"10.0.0.10","port":443}`), &stdout, &stderr,
		func(ctx vraxter.Context, in sampleIn) (sampleOut, error) {
			ctx.Log().Info("starting check", "target", in.Host, "api_key", "super-secret-value")

			httpResp, err := ctx.HTTP().Do(vraxter.HTTPRequest{
				Method:  "post",
				URL:     "https://api.internal/v1/audit",
				Headers: map[string]string{"Content-Type": "application/json"},
				SecretHeaders: map[string]vraxter.SecretHeaderInjection{
					"Authorization": {Ref: "AUDIT_TOKEN", Prefix: "Bearer "},
				},
				Body: `{"ok":true}`,
			})
			if err != nil || httpResp.StatusCode != 200 {
				return sampleOut{}, err
			}

			tcpRes, err := ctx.Net().TCPProbe("10.0.0.10:443", 2*time.Second)
			if err != nil || !tcpRes.Reachable {
				return sampleOut{}, err
			}
			tlsRes, err := ctx.Net().TLSProbe("10.0.0.10:443", "gw.internal", 2*time.Second)
			if err != nil || tlsRes.TLSVersion != "TLS 1.3" {
				return sampleOut{}, err
			}

			art, err := ctx.FS().EmitArtifact("audit-report.json", "application/json", []byte(`{"status":"PASS"}`))
			if err != nil {
				return sampleOut{}, err
			}
			return sampleOut{OK: true, Artifacts: []vraxter.Artifact{art}}, nil
		})
	if code != vraxter.ExitCodeOK {
		t.Fatalf("expected exit 0, got %d (stderr=%s)", code, h.RawStderr())
	}

	var out sampleOut
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil || !out.OK || len(out.Artifacts) != 1 {
		t.Fatalf("unexpected stdout: %s err=%v", stdout.String(), err)
	}
	if len(h.HTTPCalls()) != 1 || h.HTTPCalls()[0].SecretHeaders["authorization"].Ref != "AUDIT_TOKEN" {
		t.Fatalf("expected normalized secret header, got %+v", h.HTTPCalls())
	}
	if len(h.TCPProbes()) != 1 || len(h.TLSProbes()) != 1 || len(h.Artifacts()) != 1 {
		t.Fatalf("unexpected probe/artifact counts")
	}
	if strings.Contains(h.RawStderr(), "super-secret-value") {
		t.Fatalf("secret leaked into stderr logs: %s", h.RawStderr())
	}
	if len(h.Logs()) != 1 || h.Logs()[0].Fields["api_key"] != "[REDACTED]" {
		t.Fatalf("expected redacted structured log entry, got %+v", h.Logs())
	}
}

func TestExecuteNegativeAndExitCodes(t *testing.T) {
	t.Parallel()
	h := mock.NewHost()

	// Malformed JSON -> ExitCodeInvalidInput (2)
	var out, errBuf bytes.Buffer
	if code := vraxter.Execute(h.Context(), strings.NewReader("{bad"), &out, &errBuf, func(ctx vraxter.Context, in sampleIn) (sampleOut, error) {
		return sampleOut{}, nil
	}); code != vraxter.ExitCodeInvalidInput {
		t.Fatalf("expected ExitCodeInvalidInput, got %d", code)
	}

	// Failed Validator -> ExitCodeInvalidInput (2)
	if code := vraxter.Execute(h.Context(), strings.NewReader(`{"host":"","port":80}`), &out, &errBuf, func(ctx vraxter.Context, in sampleIn) (sampleOut, error) {
		return sampleOut{}, nil
	}); code != vraxter.ExitCodeInvalidInput {
		t.Fatalf("expected ExitCodeInvalidInput on validator failure, got %d", code)
	}

	// Nil handler -> ExitCodeExecutionFailed (1)
	if code := vraxter.Execute[sampleIn, sampleOut](h.Context(), strings.NewReader(`{"host":"a","port":80}`), &out, &errBuf, nil); code != vraxter.ExitCodeExecutionFailed {
		t.Fatalf("expected ExitCodeExecutionFailed on nil handler, got %d", code)
	}

	// Handler error mappings
	cases := []struct {
		err  error
		want int
	}{
		{nil, vraxter.ExitCodeOK},
		{vraxter.ErrInvalidInput, vraxter.ExitCodeInvalidInput},
		{vraxter.ErrInvalidArgs, vraxter.ExitCodeInvalidInput},
		{vraxter.ErrUnsafePath, vraxter.ExitCodeInvalidInput},
		{vraxter.ErrPolicyDenied, vraxter.ExitCodePolicyDenied},
		{vraxter.ErrNetworkFailed, vraxter.ExitCodeNetworkError},
		{vraxter.ErrBufferTooSmall, vraxter.ExitCodeNetworkError},
		{vraxter.ErrQuotaExceeded, vraxter.ExitCodeQuotaExceeded},
		{errors.New("boom"), vraxter.ExitCodeExecutionFailed},
	}
	for _, tc := range cases {
		if got := vraxter.ExitCodeForError(tc.err); got != tc.want {
			t.Errorf("ExitCodeForError(%v) = %d, want %d", tc.err, got, tc.want)
		}
	}

	// Host error codes -1..-5 + unknown
	codeTests := []struct {
		code int32
		want error
	}{
		{vraxter.HostErrInvalidArgs, vraxter.ErrInvalidArgs},
		{vraxter.HostErrMemoryBounds, vraxter.ErrMemoryBounds},
		{vraxter.HostErrPolicyDenied, vraxter.ErrPolicyDenied},
		{vraxter.HostErrBufferTooSmall, vraxter.ErrBufferTooSmall},
		{vraxter.HostErrNetworkFailed, vraxter.ErrNetworkFailed},
		{-99, vraxter.ErrNetworkFailed},
	}
	for _, ct := range codeTests {
		if got := vraxter.ErrorFromHostCode(ct.code); !errors.Is(got, ct.want) {
			t.Errorf("ErrorFromHostCode(%d) = %v, want %v", ct.code, got, ct.want)
		}
	}
}

func TestConformanceABIVectorsAndFS(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(filepath.Join("..", "conformance", "abi_vectors.json"))
	if err != nil {
		t.Fatalf("read abi_vectors.json: %v", err)
	}
	var vec struct {
		HostModule        string `json:"host_module"`
		ArtifactFilenames struct {
			Valid   []string `json:"valid"`
			Invalid []string `json:"invalid"`
		} `json:"artifact_filenames"`
	}
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatalf("unmarshal abi_vectors.json: %v", err)
	}
	if vec.HostModule != vraxter.HostModuleName {
		t.Fatalf("host module mismatch: %s vs %s", vec.HostModule, vraxter.HostModuleName)
	}
	for _, name := range vec.ArtifactFilenames.Valid {
		if _, err := vraxter.SanitizeArtifactFilename(name); err != nil {
			t.Errorf("valid filename %q rejected: %v", name, err)
		}
	}
	for _, name := range vec.ArtifactFilenames.Invalid {
		if _, err := vraxter.SanitizeArtifactFilename(name); !errors.Is(err, vraxter.ErrUnsafePath) {
			t.Errorf("invalid filename %q should fail with ErrUnsafePath, got %v", name, err)
		}
	}

	// QuotaFS read/write/mkdir/remove & unsafe paths
	h := mock.NewHost().SetQuotaLimits(128, 64, 3)
	ctx := h.Context()
	if err := ctx.FS().MkdirAll("work"); err != nil {
		t.Fatalf("mkdir failed: %v", err)
	}
	if err := ctx.FS().WriteFile("work/data.txt", []byte("hello")); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	got, err := ctx.FS().ReadFile("work/data.txt")
	if err != nil || string(got) != "hello" {
		t.Fatalf("read mismatch: %q err=%v", got, err)
	}
	// Exceed max_file_bytes
	if err := ctx.FS().WriteFile("work/big.txt", bytes.Repeat([]byte("A"), 65)); !errors.Is(err, vraxter.ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded on big file, got %v", err)
	}
	// Unsafe path traversal & Windows device
	for _, bad := range []string{"../etc/passwd", "a\\b", "CON", "dir/file.", ""} {
		if _, err := vraxter.ValidateQuotaPath(bad); !errors.Is(err, vraxter.ErrUnsafePath) {
			t.Errorf("ValidateQuotaPath(%q) expected ErrUnsafePath, got %v", bad, err)
		}
	}
	if err := ctx.FS().Remove("work/data.txt"); err != nil {
		t.Fatalf("remove failed: %v", err)
	}
}

func TestValidationRedactionAndBoundedLogger(t *testing.T) {
	t.Parallel()
	if err := vraxter.RequireRange("days", 5, 1, 10); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := vraxter.RequireRange("days", 0, 1, 10); !errors.Is(err, vraxter.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput, got %v", err)
	}
	if err := vraxter.ValidateHostPort("addr", "example.com:443"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := vraxter.ValidateHostPort("addr", "no-port"); !errors.Is(err, vraxter.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput, got %v", err)
	}

	raw := "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefgh12345678 password=hunter2 sk-1234567890abcdef1234"
	redacted := vraxter.RedactString(raw)
	for _, secret := range []string{"eyJhbGci", "hunter2", "sk-1234567890"} {
		if strings.Contains(redacted, secret) {
			t.Fatalf("secret %q survived redaction: %s", secret, redacted)
		}
	}

	// Bounded stderr budget truncation
	var buf bytes.Buffer
	ctx := vraxter.NewContext(nil, &buf).WithMaxStderrBytes(256)
	for i := 0; i < 20; i++ {
		ctx.Log().Warn("repeating diagnostic message", "iter", i)
	}
	if buf.Len() > 256 {
		t.Fatalf("logger exceeded byte cap: %d > 256", buf.Len())
	}
	if !strings.Contains(buf.String(), "budget reached") {
		t.Fatalf("expected truncation notice, got: %s", buf.String())
	}
}

func TestNetValidationAndNoHostErrors(t *testing.T) {
	// Sequential test exercising SetNativeHost(nil) -> ErrNoHost
	restore := vraxter.SetNativeHost(nil)
	defer restore()

	ctx := vraxter.NewContext(nil, nil)
	if _, err := ctx.HTTP().Do(vraxter.HTTPRequest{URL: "ftp://bad"}); !errors.Is(err, vraxter.ErrInvalidInput) {
		t.Fatalf("expected invalid scheme error, got %v", err)
	}
	if _, err := ctx.HTTP().Do(vraxter.HTTPRequest{URL: "https://ok.local", Headers: map[string]string{"": "v"}}); !errors.Is(err, vraxter.ErrInvalidInput) {
		t.Fatalf("expected empty header error, got %v", err)
	}
	if _, err := ctx.HTTP().Do(vraxter.HTTPRequest{URL: "https://ok.local", SecretHeaders: map[string]vraxter.SecretHeaderInjection{"auth": {Ref: ""}}}); !errors.Is(err, vraxter.ErrInvalidInput) {
		t.Fatalf("expected empty secret ref error, got %v", err)
	}
	if _, err := ctx.HTTP().Do(vraxter.HTTPRequest{URL: "https://ok.local"}); !errors.Is(err, vraxter.ErrNoHost) {
		t.Fatalf("expected ErrNoHost, got %v", err)
	}
	if _, err := ctx.Net().TCPProbe("10.0.0.1:443", time.Second); !errors.Is(err, vraxter.ErrNoHost) {
		t.Fatalf("expected ErrNoHost on TCPProbe, got %v", err)
	}
	if _, err := ctx.Net().TLSProbe("10.0.0.1:443", "host", time.Second); !errors.Is(err, vraxter.ErrNoHost) {
		t.Fatalf("expected ErrNoHost on TLSProbe, got %v", err)
	}
	if _, err := ctx.FS().ReadFile("a.txt"); !errors.Is(err, vraxter.ErrNoHost) {
		t.Fatalf("expected ErrNoHost on ReadFile, got %v", err)
	}
}

type errWriter struct{}

func (errWriter) Write([]byte) (int, error) { return 0, errors.New("write boom") }

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("read boom") }

type ptrValidIn struct {
	Name string `json:"name"`
}

func (p *ptrValidIn) Validate() error { return vraxter.RequireNonEmpty("name", p.Name) }

func TestSDKAdditionalCoveragePaths(t *testing.T) {
	t.Parallel()
	h := mock.NewHost()

	// Zero-value Context safety
	var zeroCtx vraxter.Context
	if zeroCtx.HTTP() == nil || zeroCtx.Net() == nil || zeroCtx.FS() == nil || zeroCtx.Log() == nil || zeroCtx.Now().IsZero() || zeroCtx.Artifacts() != nil {
		t.Fatalf("zero Context methods must be safe")
	}
	if zeroCtx.WithMaxStderrBytes(100).Log() == nil {
		t.Fatalf("zero Context WithMaxStderrBytes failed")
	}

	// Execute with zero ctx, read error, oversized stdin, ptr Validator, handler error, marshal error, stdout error
	var out, errBuf bytes.Buffer
	if code := vraxter.Execute(zeroCtx, errReader{}, &out, &errBuf, func(ctx vraxter.Context, in sampleIn) (sampleOut, error) {
		return sampleOut{}, nil
	}); code != vraxter.ExitCodeInvalidInput {
		t.Fatalf("expected ExitCodeInvalidInput on read error, got %d", code)
	}
	if code := vraxter.Execute(h.Context(), bytes.NewReader(bytes.Repeat([]byte(" "), vraxter.MaxStdinBytes+2)), &out, &errBuf,
		func(ctx vraxter.Context, in sampleIn) (sampleOut, error) { return sampleOut{}, nil }); code != vraxter.ExitCodeInvalidInput {
		t.Fatalf("expected ExitCodeInvalidInput on oversized stdin, got %d", code)
	}
	if code := vraxter.Execute(h.Context(), strings.NewReader(`{"name":""}`), &out, &errBuf,
		func(ctx vraxter.Context, in ptrValidIn) (sampleOut, error) { return sampleOut{}, nil }); code != vraxter.ExitCodeInvalidInput {
		t.Fatalf("expected ExitCodeInvalidInput on pointer Validator, got %d", code)
	}
	if code := vraxter.Execute(h.Context(), nil, &out, &errBuf,
		func(ctx vraxter.Context, in map[string]any) (sampleOut, error) { return sampleOut{}, vraxter.ErrPolicyDenied }); code != vraxter.ExitCodePolicyDenied {
		t.Fatalf("expected ExitCodePolicyDenied, got %d", code)
	}
	// Unmarshalable output (chan)
	if code := vraxter.Execute(h.Context(), strings.NewReader(`{}`), &out, &errBuf,
		func(ctx vraxter.Context, in map[string]any) (chan int, error) { return make(chan int), nil }); code != vraxter.ExitCodeExecutionFailed {
		t.Fatalf("expected ExitCodeExecutionFailed on marshal error, got %d", code)
	}
	// Stdout write failure
	if code := vraxter.Execute(h.Context(), strings.NewReader(`{}`), errWriter{}, &errBuf,
		func(ctx vraxter.Context, in map[string]any) (sampleOut, error) { return sampleOut{OK: true}, nil }); code != vraxter.ExitCodeExecutionFailed {
		t.Fatalf("expected ExitCodeExecutionFailed on stdout error, got %d", code)
	}

	// FS EmitArtifact negative paths: bad filename, oversized content, default media type, quota error
	ctx := h.Context()
	if _, err := ctx.FS().EmitArtifact("../evil.json", "application/json", []byte("{}")); !errors.Is(err, vraxter.ErrUnsafePath) {
		t.Fatalf("expected ErrUnsafePath, got %v", err)
	}
	if _, err := ctx.FS().EmitArtifact("huge.bin", "", make([]byte, vraxter.MaxArtifactBytes+1)); !errors.Is(err, vraxter.ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded on >2MiB artifact, got %v", err)
	}
	art, err := ctx.FS().EmitArtifact("plain.txt", "", []byte("ok"))
	if err != nil || art.MediaType != "text/plain; charset=utf-8" || len(ctx.Artifacts()) != 1 {
		t.Fatalf("unexpected default media type artifact: %+v err=%v", art, err)
	}
	if err := ctx.FS().WriteFile("../bad", []byte("x")); !errors.Is(err, vraxter.ErrUnsafePath) {
		t.Fatalf("expected ErrUnsafePath on WriteFile, got %v", err)
	}
	if err := ctx.FS().MkdirAll("../bad"); !errors.Is(err, vraxter.ErrUnsafePath) {
		t.Fatalf("expected ErrUnsafePath on MkdirAll, got %v", err)
	}
	if err := ctx.FS().Remove("../bad"); !errors.Is(err, vraxter.ErrUnsafePath) {
		t.Fatalf("expected ErrUnsafePath on Remove, got %v", err)
	}
	if _, err := ctx.FS().ReadFile("../bad"); !errors.Is(err, vraxter.ErrUnsafePath) {
		t.Fatalf("expected ErrUnsafePath on ReadFile, got %v", err)
	}

	// Net negative paths: oversized request, invalid host/port, sub-millisecond timeout
	if _, err := ctx.HTTP().Do(vraxter.HTTPRequest{URL: "https://a.local", Body: strings.Repeat("x", vraxter.MaxHostRequestBytes+10)}); !errors.Is(err, vraxter.ErrInvalidArgs) {
		t.Fatalf("expected ErrInvalidArgs on >1MiB request, got %v", err)
	}
	if _, err := ctx.Net().TCPProbe(":443", time.Microsecond); !errors.Is(err, vraxter.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput on empty host, got %v", err)
	}
	if _, err := ctx.Net().TCPProbe("a:99999", time.Microsecond); !errors.Is(err, vraxter.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput on bad port, got %v", err)
	}
	if _, err := ctx.Net().TLSProbe("bad-addr", "", time.Microsecond); !errors.Is(err, vraxter.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput on bad TLS addr, got %v", err)
	}

	// Logger redaction & edge cases (PEM, nil error, tiny cap)
	pem := "-----BEGIN PRIVATE KEY-----\nMIIBVQIBADAN\n-----END PRIVATE KEY-----"
	if !strings.Contains(vraxter.RedactString(pem), "[REDACTED_PRIVATE_KEY]") {
		t.Fatalf("PEM not redacted")
	}
	if vraxter.RedactString("") != "" {
		t.Fatalf("empty redact failed")
	}
	var tinyBuf bytes.Buffer
	tinyCtx := vraxter.NewContext(nil, &tinyBuf).WithMaxStderrBytes(10)
	tinyCtx.Log().Info("too long for tiny cap", 123, "ignored-non-string-key", "err", error(nil), "real_err", errors.New("Bearer secret123456789"))
	if tinyBuf.Len() > 10 {
		t.Fatalf("tiny cap exceeded: %d", tinyBuf.Len())
	}
	if err := vraxter.RequirePort("p", 0); !errors.Is(err, vraxter.ErrInvalidInput) {
		t.Fatalf("expected RequirePort error")
	}
}
