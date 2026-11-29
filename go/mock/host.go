// Package mock provides an in-memory native testing harness for Vraxter WASM
// skills without requiring a running vraxterd daemon.
package mock

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	vraxter "github.com/vraxter/sdks/go"
)

const (
	defaultMaxDiskBytes int64 = 1 << 20
	defaultMaxFileBytes int64 = 256 << 10
	defaultMaxFiles     int   = 16
)

type httpRoute struct {
	method    string
	urlPrefix string
	handler   func(req vraxter.HTTPRequest) (vraxter.HTTPResponse, error)
}

type probeKey struct {
	host string
	port uint16
}

// Host implements vraxter.Host in memory with configurable HTTP/TCP/TLS
// expectations, QuotaFS byte/file-count enforcement, deterministic clock, and
// captured logs and emitted artifacts.
type Host struct {
	mu sync.Mutex

	now time.Time

	httpRoutes  []httpRoute
	tcpHandlers map[probeKey]func(req vraxter.ProbeRequest) (vraxter.ProbeResult, error)
	tlsHandlers map[probeKey]func(req vraxter.ProbeRequest) (vraxter.ProbeResult, error)
	defaultTCP  func(req vraxter.ProbeRequest) (vraxter.ProbeResult, error)
	defaultTLS  func(req vraxter.ProbeRequest) (vraxter.ProbeResult, error)

	maxDiskBytes int64
	maxFileBytes int64
	maxFiles     int
	usedBytes    int64
	files        map[string][]byte
	dirs         map[string]struct{}

	httpCalls []vraxter.HTTPRequest
	tcpProbes []vraxter.ProbeRequest
	tlsProbes []vraxter.ProbeRequest
	artifacts []vraxter.Artifact
	stderrBuf bytes.Buffer
}

// NewHost constructs a deterministic in-memory mock Host with default QuotaFS
// ceilings (1 MiB disk, 256 KiB per file, 16 entries) and fixed UTC clock.
func NewHost() *Host {
	return &Host{
		now:          time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC),
		tcpHandlers:  make(map[probeKey]func(vraxter.ProbeRequest) (vraxter.ProbeResult, error)),
		tlsHandlers:  make(map[probeKey]func(vraxter.ProbeRequest) (vraxter.ProbeResult, error)),
		maxDiskBytes: defaultMaxDiskBytes,
		maxFileBytes: defaultMaxFileBytes,
		maxFiles:     defaultMaxFiles,
		files:        make(map[string][]byte),
		dirs:         make(map[string]struct{}),
	}
}

// Install registers this Host as the global native host for vraxter.Run and
// returns a cleanup closure suitable for defer.
func (h *Host) Install() func() {
	return vraxter.SetNativeHost(h)
}

// Context returns a vraxter.Context directly bound to this mock Host and its
// captured stderr log buffer (safe for t.Parallel()).
func (h *Host) Context() vraxter.Context {
	return vraxter.NewContext(h, &lockedWriter{mu: &h.mu, buf: &h.stderrBuf})
}

// SetClock sets the deterministic UTC timestamp returned by ctx.Now().
func (h *Host) SetClock(t time.Time) *Host {
	h.mu.Lock()
	h.now = t.UTC()
	h.mu.Unlock()
	return h
}

// AdvanceClock moves the mock clock forward by d.
func (h *Host) AdvanceClock(d time.Duration) *Host {
	h.mu.Lock()
	h.now = h.now.Add(d)
	h.mu.Unlock()
	return h
}

// Now implements vraxter.Host.
func (h *Host) Now() time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.now
}

// OnHTTP registers a static HTTP expectation matching method ("" = any) and urlPrefix.
func (h *Host) OnHTTP(method, urlPrefix string, resp vraxter.HTTPResponse, err error) *Host {
	return h.OnHTTPFunc(method, urlPrefix, func(vraxter.HTTPRequest) (vraxter.HTTPResponse, error) {
		return resp, err
	})
}

// OnHTTPFunc registers a dynamic HTTP handler matching method and urlPrefix.
func (h *Host) OnHTTPFunc(method, urlPrefix string, fn func(vraxter.HTTPRequest) (vraxter.HTTPResponse, error)) *Host {
	h.mu.Lock()
	h.httpRoutes = append(h.httpRoutes, httpRoute{
		method:    strings.ToUpper(strings.TrimSpace(method)),
		urlPrefix: urlPrefix,
		handler:   fn,
	})
	h.mu.Unlock()
	return h
}

// OnTCPProbe registers a static TCP probe result for (host, port).
func (h *Host) OnTCPProbe(host string, port uint16, res vraxter.ProbeResult, err error) *Host {
	return h.OnTCPProbeFunc(host, port, func(vraxter.ProbeRequest) (vraxter.ProbeResult, error) {
		return res, err
	})
}

// OnTCPProbeFunc registers a dynamic TCP probe handler for (host, port).
func (h *Host) OnTCPProbeFunc(host string, port uint16, fn func(vraxter.ProbeRequest) (vraxter.ProbeResult, error)) *Host {
	h.mu.Lock()
	h.tcpHandlers[probeKey{host: strings.ToLower(strings.TrimSpace(host)), port: port}] = fn
	h.mu.Unlock()
	return h
}

// OnDefaultTCPProbe sets a fallback handler when no (host, port) matches.
func (h *Host) OnDefaultTCPProbe(fn func(vraxter.ProbeRequest) (vraxter.ProbeResult, error)) *Host {
	h.mu.Lock()
	h.defaultTCP = fn
	h.mu.Unlock()
	return h
}

// OnTLSProbe registers a static TLS probe result for (host, port).
func (h *Host) OnTLSProbe(host string, port uint16, res vraxter.ProbeResult, err error) *Host {
	return h.OnTLSProbeFunc(host, port, func(vraxter.ProbeRequest) (vraxter.ProbeResult, error) {
		return res, err
	})
}

// OnTLSProbeFunc registers a dynamic TLS probe handler for (host, port).
func (h *Host) OnTLSProbeFunc(host string, port uint16, fn func(vraxter.ProbeRequest) (vraxter.ProbeResult, error)) *Host {
	h.mu.Lock()
	h.tlsHandlers[probeKey{host: strings.ToLower(strings.TrimSpace(host)), port: port}] = fn
	h.mu.Unlock()
	return h
}

// OnDefaultTLSProbe sets a fallback handler when no (host, port) matches.
func (h *Host) OnDefaultTLSProbe(fn func(vraxter.ProbeRequest) (vraxter.ProbeResult, error)) *Host {
	h.mu.Lock()
	h.defaultTLS = fn
	h.mu.Unlock()
	return h
}

// HTTPRequest implements vraxter.Host.
func (h *Host) HTTPRequest(req vraxter.HTTPRequest) (vraxter.HTTPResponse, error) {
	h.mu.Lock()
	h.httpCalls = append(h.httpCalls, req)
	routes := append([]httpRoute(nil), h.httpRoutes...)
	h.mu.Unlock()

	for _, r := range routes {
		if (r.method == "" || r.method == strings.ToUpper(req.Method)) && strings.HasPrefix(req.URL, r.urlPrefix) {
			return r.handler(req)
		}
	}
	return vraxter.HTTPResponse{}, fmt.Errorf("%w: unexpected HTTP %s %s", vraxter.ErrPolicyDenied, req.Method, req.URL)
}

// TCPProbe implements vraxter.Host.
func (h *Host) TCPProbe(req vraxter.ProbeRequest) (vraxter.ProbeResult, error) {
	h.mu.Lock()
	h.tcpProbes = append(h.tcpProbes, req)
	fn := h.tcpHandlers[probeKey{host: strings.ToLower(strings.TrimSpace(req.Host)), port: req.Port}]
	if fn == nil {
		fn = h.defaultTCP
	}
	h.mu.Unlock()
	if fn == nil {
		return vraxter.ProbeResult{}, fmt.Errorf("%w: no mock TCPProbe for %s:%d", vraxter.ErrNetworkFailed, req.Host, req.Port)
	}
	return fn(req)
}

// TLSProbe implements vraxter.Host.
func (h *Host) TLSProbe(req vraxter.ProbeRequest) (vraxter.ProbeResult, error) {
	h.mu.Lock()
	h.tlsProbes = append(h.tlsProbes, req)
	fn := h.tlsHandlers[probeKey{host: strings.ToLower(strings.TrimSpace(req.Host)), port: req.Port}]
	if fn == nil {
		fn = h.defaultTLS
	}
	h.mu.Unlock()
	if fn == nil {
		return vraxter.ProbeResult{}, fmt.Errorf("%w: no mock TLSProbe for %s:%d", vraxter.ErrNetworkFailed, req.Host, req.Port)
	}
	return fn(req)
}

// RecordArtifact implements vraxter.Host.
func (h *Host) RecordArtifact(art vraxter.Artifact) {
	h.mu.Lock()
	h.artifacts = append(h.artifacts, art)
	h.mu.Unlock()
}

// HTTPCalls returns a copy of all HTTP requests invoked during the test.
func (h *Host) HTTPCalls() []vraxter.HTTPRequest {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]vraxter.HTTPRequest(nil), h.httpCalls...)
}

// TCPProbes returns a copy of all TCP probe requests invoked during the test.
func (h *Host) TCPProbes() []vraxter.ProbeRequest {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]vraxter.ProbeRequest(nil), h.tcpProbes...)
}

// TLSProbes returns a copy of all TLS probe requests invoked during the test.
func (h *Host) TLSProbes() []vraxter.ProbeRequest {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]vraxter.ProbeRequest(nil), h.tlsProbes...)
}

// Artifacts returns a copy of all artifacts emitted via ctx.FS().EmitArtifact.
func (h *Host) Artifacts() []vraxter.Artifact {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]vraxter.Artifact(nil), h.artifacts...)
}

// Logs parses all structured JSON log entries written to the mock stderr buffer.
func (h *Host) Logs() []vraxter.LogEntry {
	h.mu.Lock()
	raw := h.stderrBuf.String()
	h.mu.Unlock()
	var out []vraxter.LogEntry
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var e vraxter.LogEntry
		if err := json.Unmarshal([]byte(line), &e); err == nil {
			out = append(out, e)
		}
	}
	return out
}

// RawStderr returns the raw stderr log output captured by the mock Host.
func (h *Host) RawStderr() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.stderrBuf.String()
}

type lockedWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w *lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}
