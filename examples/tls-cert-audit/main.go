// Command tls-cert-audit is a read-only continuous compliance Vraxter WASM
// skill that audits TLS versions, certificate expiration, issuer chains, and
// SAN coverage via vraxter_host.tls_probe and emits SHA-256 report artifacts.
package main

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"

	vraxter "github.com/vraxter/sdks/go"
)

const (
	SeverityPass = "PASS"
	SeverityWarn = "WARN"
	SeverityFail = "FAIL"

	defaultMinDaysValid = 30
	criticalExpiryDays  = 7
	defaultTimeoutMS    = 5000
)

// EndpointTarget specifies a single TLS endpoint to audit in read-only mode.
type EndpointTarget struct {
	Addr         string `json:"addr"`
	ServerName   string `json:"server_name,omitempty"`
	MinDaysValid int    `json:"min_days_valid,omitempty"`
	RequireTLS13 bool   `json:"require_tls13,omitempty"`
}

// AuditInput is the schema-validated JSON input for tls-cert-audit.
type AuditInput struct {
	Endpoints    []EndpointTarget `json:"endpoints"`
	TimeoutMS    int              `json:"timeout_ms,omitempty"`
	ReportFormat string           `json:"report_format,omitempty"`
}

// Validate performs deterministic early validation before any probe runs.
func (in AuditInput) Validate() error {
	if len(in.Endpoints) == 0 || len(in.Endpoints) > 64 {
		return fmt.Errorf("%w: endpoints must contain 1..64 targets", vraxter.ErrInvalidInput)
	}
	if in.TimeoutMS != 0 {
		if err := vraxter.RequireRange("timeout_ms", in.TimeoutMS, 100, 30000); err != nil {
			return err
		}
	}
	switch strings.ToLower(strings.TrimSpace(in.ReportFormat)) {
	case "", "json", "markdown", "both":
	default:
		return fmt.Errorf("%w: report_format must be json, markdown, or both", vraxter.ErrInvalidInput)
	}
	for i, ep := range in.Endpoints {
		if err := vraxter.ValidateHostPort(fmt.Sprintf("endpoints[%d].addr", i), ep.Addr); err != nil {
			return err
		}
		if ep.MinDaysValid < 0 || ep.MinDaysValid > 3650 {
			return fmt.Errorf("%w: endpoints[%d].min_days_valid must be in 0..3650", vraxter.ErrInvalidInput, i)
		}
	}
	return nil
}

// EndpointFinding captures per-endpoint compliance results and diagnostics.
type EndpointFinding struct {
	Addr          string   `json:"addr"`
	ServerName    string   `json:"server_name,omitempty"`
	Severity      string   `json:"severity"`
	Reachable     bool     `json:"reachable"`
	TLSVersion    string   `json:"tls_version,omitempty"`
	PeerSubject   string   `json:"peer_subject,omitempty"`
	Issuer        string   `json:"issuer,omitempty"`
	SANs          []string `json:"sans,omitempty"`
	ChainDepth    int      `json:"chain_depth,omitempty"`
	NotAfter      string   `json:"not_after,omitempty"`
	DaysRemaining int      `json:"days_remaining,omitempty"`
	LatencyMS     int64    `json:"latency_ms,omitempty"`
	VerifyError   string   `json:"verify_error,omitempty"`
	Findings      []string `json:"findings,omitempty"`
}

// AuditOutput is the structured compliance summary sealed in Vraxter Core.
type AuditOutput struct {
	OverallSeverity string             `json:"overall_severity"`
	AuditedAt       string             `json:"audited_at"`
	TotalEndpoints  int                `json:"total_endpoints"`
	Passed          int                `json:"passed"`
	Warned          int                `json:"warned"`
	Failed          int                `json:"failed"`
	Results         []EndpointFinding  `json:"results"`
	Artifacts       []vraxter.Artifact `json:"artifacts"`
}

func runAudit(ctx vraxter.Context, in AuditInput) (AuditOutput, error) {
	now := ctx.Now().UTC()
	timeout := time.Duration(defaultTimeoutMS) * time.Millisecond
	if in.TimeoutMS > 0 {
		timeout = time.Duration(in.TimeoutMS) * time.Millisecond
	}

	out := AuditOutput{
		OverallSeverity: SeverityPass,
		AuditedAt:       now.Format(time.RFC3339),
		TotalEndpoints:  len(in.Endpoints),
		Results:         make([]EndpointFinding, 0, len(in.Endpoints)),
		Artifacts:       make([]vraxter.Artifact, 0, 2),
	}

	ctx.Log().Info("starting read-only TLS certificate audit", "endpoints", len(in.Endpoints))

	for _, ep := range in.Endpoints {
		host, _, _ := net.SplitHostPort(strings.TrimSpace(ep.Addr))
		serverName := strings.TrimSpace(ep.ServerName)
		if serverName == "" {
			serverName = host
		}
		res, err := ctx.Net().TLSProbe(ep.Addr, serverName, timeout)
		finding := evaluateEndpoint(ep, serverName, res, err, now)
		out.Results = append(out.Results, finding)

		switch finding.Severity {
		case SeverityFail:
			out.Failed++
			out.OverallSeverity = SeverityFail
		case SeverityWarn:
			out.Warned++
			if out.OverallSeverity == SeverityPass {
				out.OverallSeverity = SeverityWarn
			}
		default:
			out.Passed++
		}
	}

	format := strings.ToLower(strings.TrimSpace(in.ReportFormat))
	if format == "" {
		format = "both"
	}
	if format == "json" || format == "both" {
		rawReport, err := json.MarshalIndent(out, "", "  ")
		if err != nil {
			return AuditOutput{}, err
		}
		art, err := ctx.FS().EmitArtifact("tls-cert-audit-report.json", "application/json", append(rawReport, '\n'))
		if err != nil {
			return AuditOutput{}, err
		}
		out.Artifacts = append(out.Artifacts, art)
	}
	if format == "markdown" || format == "both" {
		md := renderMarkdownReport(out)
		art, err := ctx.FS().EmitArtifact("tls-cert-audit-report.md", "text/markdown; charset=utf-8", []byte(md))
		if err != nil {
			return AuditOutput{}, err
		}
		out.Artifacts = append(out.Artifacts, art)
	}

	ctx.Log().Info("completed TLS certificate audit", "overall", out.OverallSeverity, "passed", out.Passed, "warned", out.Warned, "failed", out.Failed)
	return out, nil
}

func evaluateEndpoint(ep EndpointTarget, serverName string, res vraxter.ProbeResult, probeErr error, now time.Time) EndpointFinding {
	f := EndpointFinding{
		Addr:        strings.TrimSpace(ep.Addr),
		ServerName:  serverName,
		Severity:    SeverityPass,
		Reachable:   res.Reachable,
		TLSVersion:  res.TLSVersion,
		PeerSubject: res.PeerSubject,
		Issuer:      res.Issuer,
		SANs:        res.SANs,
		ChainDepth:  res.ChainDepth,
		LatencyMS:   res.Latency.Milliseconds(),
		VerifyError: vraxter.RedactString(strings.TrimSpace(res.VerifyError)),
	}
	if probeErr != nil || !res.Reachable {
		f.Severity = SeverityFail
		msg := "endpoint unreachable"
		if probeErr != nil {
			msg = "TLS probe failed: " + vraxter.RedactString(probeErr.Error())
		}
		f.Findings = append(f.Findings, msg)
		return f
	}

	elevate := func(sev, note string) {
		f.Findings = append(f.Findings, note)
		if sev == SeverityFail || (sev == SeverityWarn && f.Severity == SeverityPass) {
			f.Severity = sev
		}
	}

	if f.VerifyError != "" {
		elevate(SeverityFail, fmt.Sprintf("x509 verification failed: %s", f.VerifyError))
	}

	// 1. Evaluate negotiated TLS version
	switch res.TLSVersion {
	case "SSL 3.0", "TLS 1.0", "TLS 1.1":
		elevate(SeverityFail, fmt.Sprintf("obsolete protocol negotiated: %s", res.TLSVersion))
	case "TLS 1.2":
		if ep.RequireTLS13 {
			elevate(SeverityFail, "TLS 1.3 required by policy, negotiated TLS 1.2")
		}
	case "TLS 1.3":
		// Compliant
	default:
		if ep.RequireTLS13 {
			elevate(SeverityFail, fmt.Sprintf("TLS 1.3 required by policy, negotiated %q", res.TLSVersion))
		} else {
			elevate(SeverityWarn, fmt.Sprintf("unrecognized TLS version %q", res.TLSVersion))
		}
	}

	// 2. Evaluate certificate validity window
	minDays := ep.MinDaysValid
	if minDays <= 0 {
		minDays = defaultMinDaysValid
	}
	if res.NotAfter == nil {
		if f.VerifyError == "" {
			elevate(SeverityWarn, "peer certificate expiration timestamp not reported")
		}
	} else {
		exp := res.NotAfter.UTC()
		f.NotAfter = exp.Format(time.RFC3339)
		days := int(exp.Sub(now).Hours() / 24)
		f.DaysRemaining = days
		switch {
		case exp.Before(now):
			elevate(SeverityFail, fmt.Sprintf("certificate expired on %s", f.NotAfter))
		case days <= criticalExpiryDays:
			elevate(SeverityFail, fmt.Sprintf("certificate expires critically soon (%d days remaining, threshold %d)", days, minDays))
		case days < minDays:
			elevate(SeverityWarn, fmt.Sprintf("certificate expires in %d days (below %d-day policy threshold)", days, minDays))
		}
	}

	// 3. Evaluate issuer & chain hygiene (when provided by host)
	if res.Issuer != "" && res.PeerSubject != "" && strings.EqualFold(strings.TrimSpace(res.Issuer), strings.TrimSpace(res.PeerSubject)) {
		elevate(SeverityWarn, "self-signed certificate detected (issuer matches subject)")
	}
	if res.ChainDepth == 1 && res.Issuer != "" {
		elevate(SeverityWarn, "incomplete certificate chain (depth=1 without intermediate)")
	}

	// 4. Evaluate SAN hostname coverage (when SANs reported)
	if len(res.SANs) > 0 && !matchesAnySAN(serverName, res.SANs) {
		elevate(SeverityFail, fmt.Sprintf("certificate SANs %v do not match expected host %q", res.SANs, serverName))
	}

	return f
}

func matchesAnySAN(host string, sans []string) bool {
	target := strings.ToLower(strings.TrimSpace(host))
	for _, san := range sans {
		pattern := strings.ToLower(strings.TrimSpace(san))
		if pattern == target {
			return true
		}
		if strings.HasPrefix(pattern, "*.") {
			suffix := pattern[1:] // ".example.com"
			if strings.HasSuffix(target, suffix) {
				prefix := strings.TrimSuffix(target, suffix)
				if prefix != "" && !strings.Contains(prefix, ".") {
					return true
				}
			}
		}
	}
	return false
}

func renderMarkdownReport(out AuditOutput) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# TLS Certificate Compliance Audit Report\n\n")
	fmt.Fprintf(&b, "- **Audited At (UTC):** `%s`\n", out.AuditedAt)
	fmt.Fprintf(&b, "- **Overall Severity:** `%s`\n", out.OverallSeverity)
	fmt.Fprintf(&b, "- **Summary:** %d total | %d PASS | %d WARN | %d FAIL\n\n", out.TotalEndpoints, out.Passed, out.Warned, out.Failed)
	fmt.Fprintf(&b, "| Endpoint | Severity | TLS Version | Subject | Days Remaining | Findings |\n")
	fmt.Fprintf(&b, "| :--- | :---: | :--- | :--- | :---: | :--- |\n")
	for _, r := range out.Results {
		notes := "OK"
		if len(r.Findings) > 0 {
			notes = strings.Join(r.Findings, "; ")
		}
		fmt.Fprintf(&b, "| `%s` | **%s** | %s | %s | %d | %s |\n",
			r.Addr, r.Severity, r.TLSVersion, r.PeerSubject, r.DaysRemaining, notes)
	}
	return b.String()
}

func main() {
	vraxter.Run(runAudit)
}
