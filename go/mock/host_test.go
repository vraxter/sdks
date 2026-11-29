package mock_test

import (
	"bytes"
	"errors"
	"os"
	"testing"
	"time"

	vraxter "github.com/vraxter/sdks/go"
	"github.com/vraxter/sdks/go/mock"
)

func TestMockHostFullCapabilities(t *testing.T) {
	h := mock.NewHost()
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	h.SetClock(t0).AdvanceClock(2 * time.Hour)
	if !h.Now().Equal(t0.Add(2 * time.Hour)) {
		t.Fatalf("clock mismatch: %v", h.Now())
	}

	restore := h.Install()
	defer restore()

	h.OnHTTP("GET", "https://allowed.local/", vraxter.HTTPResponse{StatusCode: 204}, nil)
	h.OnDefaultTCPProbe(func(req vraxter.ProbeRequest) (vraxter.ProbeResult, error) {
		return vraxter.ProbeResult{Reachable: true, RemoteAddr: req.Host}, nil
	})
	h.OnDefaultTLSProbe(func(req vraxter.ProbeRequest) (vraxter.ProbeResult, error) {
		return vraxter.ProbeResult{Reachable: true, TLSVersion: "TLS 1.3"}, nil
	})

	ctx := h.Context()
	if resp, err := ctx.HTTP().Do(vraxter.HTTPRequest{URL: "https://allowed.local/ping"}); err != nil || resp.StatusCode != 204 {
		t.Fatalf("unexpected HTTP result: %+v err=%v", resp, err)
	}
	if _, err := ctx.HTTP().Do(vraxter.HTTPRequest{URL: "https://denied.local/ping"}); !errors.Is(err, vraxter.ErrPolicyDenied) {
		t.Fatalf("expected ErrPolicyDenied for unmatched URL, got %v", err)
	}
	if res, err := ctx.Net().TCPProbe("10.0.0.1:80", time.Millisecond); err != nil || !res.Reachable {
		t.Fatalf("default TCP probe failed: %+v err=%v", res, err)
	}
	if res, err := ctx.Net().TLSProbe("10.0.0.1:443", "", time.Millisecond); err != nil || res.TLSVersion != "TLS 1.3" {
		t.Fatalf("default TLS probe failed: %+v err=%v", res, err)
	}

	// QuotaFS accounting: max_files, max_disk_bytes, mkdir, remove
	h.SetQuotaLimits(32, 20, 2)
	if err := ctx.FS().MkdirAll("sub"); err != nil {
		t.Fatalf("mkdir failed: %v", err)
	}
	// Idempotent mkdir
	if err := ctx.FS().MkdirAll("sub"); err != nil {
		t.Fatalf("idempotent mkdir failed: %v", err)
	}
	if err := ctx.FS().WriteFile("sub/a.txt", bytes.Repeat([]byte("x"), 18)); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	if h.UsedBytes() != 18 || h.FileCount() != 2 {
		t.Fatalf("unexpected accounting: bytes=%d files=%d", h.UsedBytes(), h.FileCount())
	}
	// Exceed max_files
	if err := ctx.FS().WriteFile("sub/b.txt", []byte("y")); !errors.Is(err, vraxter.ErrQuotaExceeded) {
		t.Fatalf("expected max_files quota exceeded, got %v", err)
	}
	// Remove dir, then test max_disk_bytes
	if err := ctx.FS().Remove("sub"); err != nil {
		t.Fatalf("remove dir failed: %v", err)
	}
	if err := ctx.FS().WriteFile("b.txt", bytes.Repeat([]byte("z"), 15)); !errors.Is(err, vraxter.ErrQuotaExceeded) {
		t.Fatalf("expected max_disk_bytes quota exceeded, got %v", err)
	}
	// Missing file & remove missing
	if _, err := ctx.FS().ReadFile("missing.txt"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected ErrNotExist, got %v", err)
	}
	if err := ctx.FS().Remove("missing.txt"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected ErrNotExist on remove, got %v", err)
	}

	// Unmatched TCP/TLS without default fails cleanly
	h2 := mock.NewHost()
	if _, err := h2.Context().Net().TCPProbe("1.2.3.4:80", 0); !errors.Is(err, vraxter.ErrNetworkFailed) {
		t.Fatalf("expected ErrNetworkFailed, got %v", err)
	}
	if _, err := h2.Context().Net().TLSProbe("1.2.3.4:443", "", 0); !errors.Is(err, vraxter.ErrNetworkFailed) {
		t.Fatalf("expected ErrNetworkFailed, got %v", err)
	}
}

func TestMockHostInspectionAndOverrides(t *testing.T) {
	t.Parallel()
	h := mock.NewHost()
	h.OnTCPProbe("10.0.0.5", 22, vraxter.ProbeResult{Reachable: true}, nil)
	h.OnTLSProbe("10.0.0.5", 443, vraxter.ProbeResult{Reachable: true, TLSVersion: "TLS 1.3"}, nil)
	h.OnHTTP("POST", "https://api.local/", vraxter.HTTPResponse{StatusCode: 201}, nil)

	ctx := h.Context()
	if _, err := ctx.Net().TCPProbe("10.0.0.5:22", 500*time.Millisecond); err != nil {
		t.Fatalf("TCPProbe failed: %v", err)
	}
	if _, err := ctx.Net().TLSProbe("10.0.0.5:443", "svc.local", 500*time.Millisecond); err != nil {
		t.Fatalf("TLSProbe failed: %v", err)
	}
	if _, err := ctx.HTTP().Do(vraxter.HTTPRequest{Method: "POST", URL: "https://api.local/v1"}); err != nil {
		t.Fatalf("HTTP failed: %v", err)
	}
	if _, err := ctx.FS().EmitArtifact("out.md", "text/markdown", []byte("# Report\n")); err != nil {
		t.Fatalf("EmitArtifact failed: %v", err)
	}
	ctx.Log().Info("done", "count", 1)

	if len(h.HTTPCalls()) != 1 || len(h.TCPProbes()) != 1 || len(h.TLSProbes()) != 1 {
		t.Fatalf("expected 1 call each")
	}
	if len(h.Artifacts()) != 1 || h.Artifacts()[0].Filename != "out.md" {
		t.Fatalf("unexpected artifacts: %+v", h.Artifacts())
	}
	if len(h.Logs()) != 1 || h.RawStderr() == "" {
		t.Fatalf("expected captured logs")
	}

	// Overwrite file adjusts usedBytes cleanly + Remove file decrements usedBytes
	if err := ctx.FS().WriteFile("tmp.txt", []byte("12345")); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	if err := ctx.FS().WriteFile("tmp.txt", []byte("12")); err != nil {
		t.Fatalf("overwrite failed: %v", err)
	}
	data, err := ctx.FS().ReadFile("tmp.txt")
	if err != nil || string(data) != "12" {
		t.Fatalf("read mismatch: %q err=%v", data, err)
	}
	if err := ctx.FS().Remove("tmp.txt"); err != nil {
		t.Fatalf("remove failed: %v", err)
	}
	// MkdirAll when maxFiles reached
	h.SetQuotaLimits(1024, 1024, h.FileCount())
	if err := ctx.FS().MkdirAll("blocked-dir"); !errors.Is(err, vraxter.ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded on mkdir, got %v", err)
	}
}
