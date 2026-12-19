package vraxter

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// SecretHeaderInjection binds an outbound HTTP header to a declared secret_ref
// in SkillManifest.SecretRefs. The host injects the raw credential on the wire
// without ever exposing plaintext secret bytes to WASM guest memory.
type SecretHeaderInjection struct {
	Ref    string `json:"ref"`
	Prefix string `json:"prefix,omitempty"`
}

// HTTPRequest matches vraxter-core's HostHTTPRequest JSON ABI contract.
type HTTPRequest struct {
	Method        string                           `json:"method"`
	URL           string                           `json:"url"`
	Headers       map[string]string                `json:"headers,omitempty"`
	SecretHeaders map[string]SecretHeaderInjection `json:"secret_headers,omitempty"`
	Body          string                           `json:"body,omitempty"`
}

// HTTPResponse matches vraxter-core's HostHTTPResponse JSON ABI contract.
type HTTPResponse struct {
	StatusCode int               `json:"status_code"`
	Headers    map[string]string `json:"headers,omitempty"`
	Body       string            `json:"body,omitempty"`
}

// ProbeRequest matches vraxter-core's HostProbeRequest JSON ABI contract.
type ProbeRequest struct {
	Host       string `json:"host"`
	Port       uint16 `json:"port"`
	TimeoutMS  int    `json:"timeout_ms,omitempty"`
	ServerName string `json:"server_name,omitempty"`
}

// ProbeResult matches vraxter-core's netshield.ProbeResult JSON contract, with
// optional extended certificate fields populated when supported by the host.
type ProbeResult struct {
	Reachable   bool          `json:"reachable"`
	RemoteAddr  string        `json:"remote_addr,omitempty"`
	Latency     time.Duration `json:"latency"`
	TLSVersion  string        `json:"tls_version,omitempty"`
	PeerSubject string        `json:"peer_subject,omitempty"`
	NotAfter    *time.Time    `json:"not_after,omitempty"`
	Issuer      string        `json:"issuer,omitempty"`
	SANs        []string      `json:"sans,omitempty"`
	ChainDepth  int           `json:"chain_depth,omitempty"`
	VerifyError string        `json:"verify_error,omitempty"`
}

// HTTPClient invokes vraxter_host.http_request through netshield and SecretBroker.
type HTTPClient struct {
	host Host
}

// Do validates the request, normalizes header keys, invokes vraxter_host.http_request,
// and decodes the sanitized HTTPResponse.
func (c *HTTPClient) Do(req HTTPRequest) (HTTPResponse, error) {
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = "GET"
	}
	rawURL := strings.TrimSpace(req.URL)
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme == "" || parsed.Hostname() == "" {
		return HTTPResponse{}, fmt.Errorf("%w: invalid HTTP request URL", ErrInvalidInput)
	}
	if !strings.EqualFold(parsed.Scheme, "http") && !strings.EqualFold(parsed.Scheme, "https") {
		return HTTPResponse{}, fmt.Errorf("%w: HTTP URL scheme must be http or https", ErrInvalidInput)
	}

	wireReq := HTTPRequest{
		Method: method,
		URL:    rawURL,
		Body:   req.Body,
	}
	if len(req.Headers) > 0 {
		wireReq.Headers = make(map[string]string, len(req.Headers))
		for k, v := range req.Headers {
			norm := strings.ToLower(strings.TrimSpace(k))
			if norm == "" {
				return HTTPResponse{}, fmt.Errorf("%w: empty HTTP header name", ErrInvalidInput)
			}
			wireReq.Headers[norm] = v
		}
	}
	if len(req.SecretHeaders) > 0 {
		wireReq.SecretHeaders = make(map[string]SecretHeaderInjection, len(req.SecretHeaders))
		for k, v := range req.SecretHeaders {
			norm := strings.ToLower(strings.TrimSpace(k))
			ref := strings.TrimSpace(v.Ref)
			if norm == "" || ref == "" {
				return HTTPResponse{}, fmt.Errorf("%w: secret header name and ref are required", ErrInvalidInput)
			}
			wireReq.SecretHeaders[norm] = SecretHeaderInjection{Ref: ref, Prefix: v.Prefix}
		}
	}

	reqJSON, err := json.Marshal(wireReq)
	if err != nil {
		return HTTPResponse{}, fmt.Errorf("%w: marshal http request: %v", ErrInvalidArgs, err)
	}
	respJSON, err := invokeHTTPABI(c.host, reqJSON)
	if err != nil {
		return HTTPResponse{}, err
	}
	var resp HTTPResponse
	if err := json.Unmarshal(respJSON, &resp); err != nil {
		return HTTPResponse{}, fmt.Errorf("%w: decode http response: %v", ErrNetworkFailed, err)
	}
	return resp, nil
}

// NetClient invokes vraxter_host.tcp_probe and vraxter_host.tls_probe through netshield.
type NetClient struct {
	host Host
}

// TCPProbe tests TCP reachability to addr ("host:port") within timeout.
func (c *NetClient) TCPProbe(addr string, timeout time.Duration) (ProbeResult, error) {
	host, port, err := parseHostPort(addr)
	if err != nil {
		return ProbeResult{}, err
	}
	req := ProbeRequest{
		Host:      host,
		Port:      port,
		TimeoutMS: durationToTimeoutMS(timeout),
	}
	reqJSON, err := json.Marshal(req)
	if err != nil {
		return ProbeResult{}, fmt.Errorf("%w: marshal tcp probe: %v", ErrInvalidArgs, err)
	}
	respJSON, err := invokeTCPProbeABI(c.host, reqJSON)
	if err != nil {
		return ProbeResult{}, err
	}
	var res ProbeResult
	if err := json.Unmarshal(respJSON, &res); err != nil {
		return ProbeResult{}, fmt.Errorf("%w: decode tcp probe response: %v", ErrNetworkFailed, err)
	}
	return res, nil
}

// TLSProbe performs a bounded TCP dial + TLS handshake to addr ("host:port"),
// returning sanitized TLS version and peer certificate metadata.
func (c *NetClient) TLSProbe(addr, serverName string, timeout time.Duration) (ProbeResult, error) {
	host, port, err := parseHostPort(addr)
	if err != nil {
		return ProbeResult{}, err
	}
	sn := strings.TrimSpace(serverName)
	req := ProbeRequest{
		Host:       host,
		Port:       port,
		TimeoutMS:  durationToTimeoutMS(timeout),
		ServerName: sn,
	}
	reqJSON, err := json.Marshal(req)
	if err != nil {
		return ProbeResult{}, fmt.Errorf("%w: marshal tls probe: %v", ErrInvalidArgs, err)
	}
	respJSON, err := invokeTLSProbeABI(c.host, reqJSON)
	if err != nil {
		return ProbeResult{}, err
	}
	var res ProbeResult
	if err := json.Unmarshal(respJSON, &res); err != nil {
		return ProbeResult{}, fmt.Errorf("%w: decode tls probe response: %v", ErrNetworkFailed, err)
	}
	return res, nil
}

func parseHostPort(addr string) (string, uint16, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return "", 0, fmt.Errorf("%w: expected host:port address %q", ErrInvalidInput, addr)
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return "", 0, fmt.Errorf("%w: empty host in %q", ErrInvalidInput, addr)
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return "", 0, fmt.Errorf("%w: invalid port in %q", ErrInvalidInput, addr)
	}
	return host, uint16(p), nil
}

func durationToTimeoutMS(d time.Duration) int {
	if d <= 0 {
		return 0
	}
	ms := int(d / time.Millisecond)
	if ms == 0 {
		return 1
	}
	return ms
}
