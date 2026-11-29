//go:build wasip1

package vraxter

import (
	"os"
	"path"
	"runtime"
	"unsafe"
)

//go:wasmimport vraxter_host http_request
func wasmHTTPRequest(reqPtr, reqLen, respPtr, respCap uint32) int32

//go:wasmimport vraxter_host tcp_probe
func wasmTCPProbe(reqPtr, reqLen, respPtr, respCap uint32) int32

//go:wasmimport vraxter_host tls_probe
func wasmTLSProbe(reqPtr, reqLen, respPtr, respCap uint32) int32

// Separate entrypoints allow the Go linker to dead-code eliminate unused
// vraxter_host imports when a skill only invokes a subset of hostcalls.
func invokeHTTPABI(_ Host, reqJSON []byte) ([]byte, error) {
	return callWASMHost(reqJSON, wasmHTTPRequest)
}

func invokeTCPProbeABI(_ Host, reqJSON []byte) ([]byte, error) {
	return callWASMHost(reqJSON, wasmTCPProbe)
}

func invokeTLSProbeABI(_ Host, reqJSON []byte) ([]byte, error) {
	return callWASMHost(reqJSON, wasmTLSProbe)
}

func callWASMHost(req []byte, fn func(reqPtr, reqLen, respPtr, respCap uint32) int32) ([]byte, error) {
	if len(req) == 0 || len(req) > MaxHostRequestBytes {
		return nil, ErrInvalidArgs
	}
	reqPtr := uint32(uintptr(unsafe.Pointer(&req[0])))
	reqLen := uint32(len(req))

	capSize := InitialHostRespCap
	for {
		resp := make([]byte, capSize)
		respPtr := uint32(uintptr(unsafe.Pointer(&resp[0])))
		n := fn(reqPtr, reqLen, respPtr, uint32(capSize))
		runtime.KeepAlive(req)
		runtime.KeepAlive(resp)

		if n >= 0 {
			if int(n) > len(resp) {
				return nil, ErrMemoryBounds
			}
			return resp[:n], nil
		}
		if n == HostErrBufferTooSmall && capSize < MaxHostResponseBytes {
			capSize *= 2
			if capSize > MaxHostResponseBytes {
				capSize = MaxHostResponseBytes
			}
			continue
		}
		return nil, ErrorFromHostCode(n)
	}
}

func fsReadABI(_ Host, cleanRel string) ([]byte, error) {
	return os.ReadFile("/" + cleanRel)
}

func fsWriteABI(_ Host, cleanRel string, data []byte) error {
	dir := path.Dir("/" + cleanRel)
	if dir != "/" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	return os.WriteFile("/"+cleanRel, data, 0o600)
}

func fsMkdirAllABI(_ Host, cleanRel string) error {
	return os.MkdirAll("/"+cleanRel, 0o700)
}

func fsRemoveABI(_ Host, cleanRel string) error {
	return os.Remove("/" + cleanRel)
}

func resolveHostOverride(override Host) Host {
	return override
}

// SetNativeHost is a no-op under wasip1/wasm where real vraxter_host imports are active.
func SetNativeHost(Host) func() { return func() {} }
