package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	vraxter "github.com/vraxter/sdks/go"
	"github.com/vraxter/sdks/go/mock"
)

func TestTLSCertAuditHealthyAndArtifacts(t *testing.T) {
	t.Parallel()
	h := mock.NewHost()
	now := h.Now()
	exp := now.Add(120 * 24 * time.Hour)

	h.OnTLSProbe("gw.internal", 443, vraxter.ProbeResult{
		Reachable:   true,
		RemoteAddr:  "10.0.0.10:443",
		Latency:     14 * time.Millisecond,
		TLSVersion:  "TLS 1.3",
		PeerSubject: "*.internal",
		Issuer:      "Corp Root CA",
		SANs:        []string{"*.internal"},
		ChainDepth:  3,
		NotAfter:    &exp,
	}, nil)

	var stdout, stderr bytes.Buffer
	payload := `{"endpoints":[{"addr":"gw.internal:443","min_days_valid":30,"require_tls13":true}],"timeout_ms":3000}`
	code := vraxter.Execute(h.Context(), strings.NewReader(payload), &stdout, &stderr, runAudit)
	if code != vraxter.ExitCodeOK {
		t.Fatalf("expected exit 0, got %d (stderr=%s)", code, h.RawStderr())
	}

	var out AuditOutput
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		t.Fatalf("decode output: %v", err)
	}
	if out.OverallSeverity != SeverityPass || out.Passed != 1 || out.Warned != 0 || out.Failed != 0 {
		t.Fatalf("unexpected summary: %+v", out)
	}
	if len(out.Artifacts) != 2 || len(h.Artifacts()) != 2 {
		t.Fatalf("expected JSON + Markdown artifacts, got %d", len(out.Artifacts))
	}
	if out.Artifacts[0].Filename != "tls-cert-audit-report.json" || len(out.Artifacts[0].SHA256) != 64 {
		t.Fatalf("unexpected JSON artifact: %+v", out.Artifacts[0])
	}
	if out.Artifacts[1].Filename != "tls-cert-audit-report.md" || !strings.Contains(out.Artifacts[1].Content, "gw.internal:443") {
		t.Fatalf("unexpected Markdown artifact: %+v", out.Artifacts[1])
	}
}

func TestTLSCertAuditExpiringObsoleteAndNetworkErrors(t *testing.T) {
	t.Parallel()
	h := mock.NewHost()
	now := h.Now()
	expWarn := now.Add(15 * 24 * time.Hour)
	expCrit := now.Add(4 * 24 * time.Hour)
	expPast := now.Add(-48 * time.Hour)
	expGood := now.Add(90 * 24 * time.Hour)

	// 1. Expiring soon (WARN) + self-signed issuer (WARN)
	h.OnTLSProbe("warn.internal", 443, vraxter.ProbeResult{
		Reachable: true, TLSVersion: "TLS 1.3", PeerSubject: "warn.internal",
		Issuer: "warn.internal", SANs: []string{"warn.internal"}, ChainDepth: 1, NotAfter: &expWarn,
	}, nil)
	// 2. Critically expiring (FAIL <= 7 days) + TLS 1.2 when TLS 1.3 required
	h.OnTLSProbe("crit.internal", 443, vraxter.ProbeResult{
		Reachable: true, TLSVersion: "TLS 1.2", PeerSubject: "crit.internal",
		Issuer: "Corp CA", SANs: []string{"other.internal"}, ChainDepth: 2, NotAfter: &expCrit,
	}, nil)
	// 3. Obsolete TLS 1.1 + expired cert
	h.OnTLSProbe("old.internal", 443, vraxter.ProbeResult{
		Reachable: true, TLSVersion: "TLS 1.1", PeerSubject: "old.internal", NotAfter: &expPast,
	}, nil)
	// 4. Network error (FAIL)
	h.OnTLSProbe("down.internal", 443, vraxter.ProbeResult{}, vraxter.ErrNetworkFailed)
	// 5. Missing expiration & unknown TLS version (WARN)
	h.OnTLSProbe("mystery.internal", 443, vraxter.ProbeResult{
		Reachable: true, TLSVersion: "", PeerSubject: "mystery.internal",
	}, nil)
	// 6. Valid TLS 1.2 without require_tls13 (PASS)
	h.OnTLSProbe("legacy-ok.internal", 443, vraxter.ProbeResult{
		Reachable: true, TLSVersion: "TLS 1.2", PeerSubject: "legacy-ok.internal", NotAfter: &expGood,
	}, nil)

	in := AuditInput{
		ReportFormat: "json",
		Endpoints: []EndpointTarget{
			{Addr: "warn.internal:443", MinDaysValid: 30, RequireTLS13: true},
			{Addr: "crit.internal:443", MinDaysValid: 30, RequireTLS13: true},
			{Addr: "old.internal:443", MinDaysValid: 30},
			{Addr: "down.internal:443"},
			{Addr: "mystery.internal:443"},
			{Addr: "legacy-ok.internal:443", RequireTLS13: false},
		},
	}
	out, err := runAudit(h.Context(), in)
	if err != nil {
		t.Fatalf("runAudit failed: %v", err)
	}
	if out.OverallSeverity != SeverityFail {
		t.Fatalf("expected overall FAIL, got %s", out.OverallSeverity)
	}
	if out.Passed != 1 || out.Warned != 2 || out.Failed != 3 {
		t.Fatalf("expected 1 PASS, 2 WARN, 3 FAIL; got passed=%d warned=%d failed=%d", out.Passed, out.Warned, out.Failed)
	}
	if len(out.Artifacts) != 1 || out.Artifacts[0].Filename != "tls-cert-audit-report.json" {
		t.Fatalf("expected only json artifact when report_format=json, got %+v", out.Artifacts)
	}
	// Confirm SAN mismatch & TLS 1.3 findings captured on crit.internal
	critNotes := strings.Join(out.Results[1].Findings, " | ")
	if !strings.Contains(critNotes, "TLS 1.3 required") || !strings.Contains(critNotes, "SANs") {
		t.Fatalf("expected TLS 1.3 and SAN findings on crit.internal, got: %s", critNotes)
	}
}

func TestTLSCertAuditWarnOverallAndInvalidInputs(t *testing.T) {
	t.Parallel()
	h := mock.NewHost()
	expWarn := h.Now().Add(20 * 24 * time.Hour)
	h.OnTLSProbe("expiring.internal", 8443, vraxter.ProbeResult{
		Reachable: true, TLSVersion: "TLS 1.3", PeerSubject: "expiring.internal", NotAfter: &expWarn,
	}, nil)

	out, err := runAudit(h.Context(), AuditInput{
		ReportFormat: "markdown",
		Endpoints:    []EndpointTarget{{Addr: "expiring.internal:8443", MinDaysValid: 30}},
	})
	if err != nil || out.OverallSeverity != SeverityWarn || len(out.Artifacts) != 1 {
		t.Fatalf("expected WARN with 1 markdown artifact, got %+v err=%v", out, err)
	}

	// Input validation error cases -> ExitCodeInvalidInput
	badPayloads := []string{
		`{"endpoints":[]}`,
		`{"endpoints":[{"addr":"no-port"}]}`,
		`{"endpoints":[{"addr":"a.local:443"}],"timeout_ms":10}`,
		`{"endpoints":[{"addr":"a.local:443"}],"report_format":"xml"}`,
		`{"endpoints":[{"addr":"a.local:443","min_days_valid":-1}]}`,
	}
	for _, raw := range badPayloads {
		var stdout, stderr bytes.Buffer
		code := vraxter.Execute(h.Context(), strings.NewReader(raw), &stdout, &stderr, runAudit)
		if code != vraxter.ExitCodeInvalidInput {
			t.Errorf("payload %s: expected exit %d, got %d", raw, vraxter.ExitCodeInvalidInput, code)
		}
	}

	// Unreachable with nil error & unknown TLS with require_tls13
	f1 := evaluateEndpoint(EndpointTarget{Addr: "x:443", RequireTLS13: true}, "x", vraxter.ProbeResult{Reachable: false}, nil, h.Now())
	if f1.Severity != SeverityFail {
		t.Fatalf("expected FAIL for unreachable endpoint")
	}
	f2 := evaluateEndpoint(EndpointTarget{Addr: "x:443", RequireTLS13: true}, "x", vraxter.ProbeResult{Reachable: true, TLSVersion: "unknown"}, nil, h.Now())
	if f2.Severity != SeverityFail {
		t.Fatalf("expected FAIL for unknown TLS when TLS 1.3 required")
	}
}
