package main

import (
	"strings"
	"testing"
	"time"

	vraxter "github.com/vraxter/sdks/go"
)

func TestEvaluateEndpointSurfacesX509VerifyError(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	exp := now.Add(-24 * time.Hour)
	res := vraxter.ProbeResult{
		Reachable:   true,
		TLSVersion:  "TLS 1.2",
		PeerSubject: "*.badssl.com",
		NotAfter:    &exp,
		VerifyError: "x509: certificate expired or not yet valid",
	}
	f := evaluateEndpoint(EndpointTarget{Addr: "expired.badssl.com:443"}, "expired.badssl.com", res, nil, now)
	if f.Severity != SeverityFail {
		t.Fatalf("expected FAIL severity, got %s", f.Severity)
	}
	if f.VerifyError != "x509: certificate expired or not yet valid" {
		t.Fatalf("expected verify_error propagated, got %q", f.VerifyError)
	}
	joined := strings.Join(f.Findings, " | ")
	if !strings.Contains(joined, "x509 verification failed: x509: certificate expired") {
		t.Fatalf("expected explicit x509 finding, got: %s", joined)
	}
}

func TestEvaluateEndpointSuppressesMissingNotAfterWhenX509Failed(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	res := vraxter.ProbeResult{
		Reachable:   true,
		TLSVersion:  "TLS 1.2",
		NotAfter:    nil,
		VerifyError: "x509: certificate signed by unknown authority",
	}
	f := evaluateEndpoint(EndpointTarget{Addr: "self-signed.badssl.com:443"}, "self-signed.badssl.com", res, nil, now)
	if f.Severity != SeverityFail {
		t.Fatalf("expected FAIL severity, got %s", f.Severity)
	}
	if len(f.Findings) != 1 {
		t.Fatalf("expected exactly 1 clean x509 finding (no noisy missing-expiry warning), got %d: %v", len(f.Findings), f.Findings)
	}
	if !strings.Contains(f.Findings[0], "x509 verification failed") {
		t.Fatalf("unexpected finding: %q", f.Findings[0])
	}
}
