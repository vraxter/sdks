//go:build !wasip1

package vraxter

import (
	"encoding/json"
	"sync"
)

type nativeHostRegistry struct {
	mu   sync.RWMutex
	host Host
}

var defaultNativeHost nativeHostRegistry

// SetNativeHost registers an in-memory Host for native (non-wasip1) execution
// via Run and returns a restore function suitable for defer in tests.
func SetNativeHost(h Host) func() {
	defaultNativeHost.mu.Lock()
	prev := defaultNativeHost.host
	defaultNativeHost.host = h
	defaultNativeHost.mu.Unlock()
	return func() {
		defaultNativeHost.mu.Lock()
		defaultNativeHost.host = prev
		defaultNativeHost.mu.Unlock()
	}
}

func resolveHostOverride(override Host) Host {
	if override != nil {
		return override
	}
	defaultNativeHost.mu.RLock()
	h := defaultNativeHost.host
	defaultNativeHost.mu.RUnlock()
	return h
}

func invokeHTTPABI(override Host, reqJSON []byte) ([]byte, error) {
	if len(reqJSON) == 0 || len(reqJSON) > MaxHostRequestBytes {
		return nil, ErrInvalidArgs
	}
	h := resolveHostOverride(override)
	if h == nil {
		return nil, ErrNoHost
	}
	var req HTTPRequest
	if err := json.Unmarshal(reqJSON, &req); err != nil {
		return nil, ErrInvalidArgs
	}
	resp, err := h.HTTPRequest(req)
	if err != nil {
		return nil, err
	}
	return marshalBoundedResponse(resp)
}

func invokeTCPProbeABI(override Host, reqJSON []byte) ([]byte, error) {
	if len(reqJSON) == 0 || len(reqJSON) > MaxHostRequestBytes {
		return nil, ErrInvalidArgs
	}
	h := resolveHostOverride(override)
	if h == nil {
		return nil, ErrNoHost
	}
	var req ProbeRequest
	if err := json.Unmarshal(reqJSON, &req); err != nil {
		return nil, ErrInvalidArgs
	}
	res, err := h.TCPProbe(req)
	if err != nil {
		return nil, err
	}
	return marshalBoundedResponse(res)
}

func invokeTLSProbeABI(override Host, reqJSON []byte) ([]byte, error) {
	if len(reqJSON) == 0 || len(reqJSON) > MaxHostRequestBytes {
		return nil, ErrInvalidArgs
	}
	h := resolveHostOverride(override)
	if h == nil {
		return nil, ErrNoHost
	}
	var req ProbeRequest
	if err := json.Unmarshal(reqJSON, &req); err != nil {
		return nil, ErrInvalidArgs
	}
	res, err := h.TLSProbe(req)
	if err != nil {
		return nil, err
	}
	return marshalBoundedResponse(res)
}

func marshalBoundedResponse(v any) ([]byte, error) {
	out, err := json.Marshal(v)
	if err != nil {
		return nil, ErrNetworkFailed
	}
	if len(out) > MaxHostResponseBytes {
		return nil, ErrBufferTooSmall
	}
	return out, nil
}

func fsReadABI(override Host, cleanRel string) ([]byte, error) {
	h := resolveHostOverride(override)
	if h == nil {
		return nil, ErrNoHost
	}
	return h.ReadFile(cleanRel)
}

func fsWriteABI(override Host, cleanRel string, data []byte) error {
	h := resolveHostOverride(override)
	if h == nil {
		return ErrNoHost
	}
	return h.WriteFile(cleanRel, data)
}

func fsMkdirAllABI(override Host, cleanRel string) error {
	h := resolveHostOverride(override)
	if h == nil {
		return ErrNoHost
	}
	return h.MkdirAll(cleanRel)
}

func fsRemoveABI(override Host, cleanRel string) error {
	h := resolveHostOverride(override)
	if h == nil {
		return ErrNoHost
	}
	return h.Remove(cleanRel)
}
