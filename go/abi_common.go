// Package vraxter provides the zero-dependency Go SDK for authoring
// deterministic WebAssembly (wasip1/wasm) skills targeting Vraxter Core v1.0.0.
package vraxter

import (
	"errors"
	"fmt"
	"time"
)

const (
	// HostModuleName is the frozen WASM host module imported by Vraxter skills.
	HostModuleName = "vraxter_host"

	// Host error codes matching vraxter-core/internal/sandbox/hostcalls.go.
	HostErrInvalidArgs    int32 = -1
	HostErrMemoryBounds   int32 = -2
	HostErrPolicyDenied   int32 = -3
	HostErrBufferTooSmall int32 = -4
	HostErrNetworkFailed  int32 = -5

	// MaxHostRequestBytes is the hard 1 MiB ceiling on hostcall JSON requests.
	MaxHostRequestBytes = 1 << 20
	// MaxHostResponseBytes caps guest-side retry buffers for hostcall responses.
	MaxHostResponseBytes = 8 << 20
	// InitialHostRespCap is the starting buffer size for hostcall responses.
	InitialHostRespCap = 16 << 10
	// MaxStdinBytes caps incoming skill JSON payloads read from stdin.
	MaxStdinBytes = 4 << 20
)

// Deterministic process exit codes recognized by Vraxter Core.
const (
	ExitCodeOK              = 0
	ExitCodeExecutionFailed = 1
	ExitCodeInvalidInput    = 2
	ExitCodePolicyDenied    = 3
	ExitCodeNetworkError    = 4
	ExitCodeQuotaExceeded   = 5
)

// Typed SDK sentinel errors aligned with vraxter-core hostcall and sandbox semantics.
var (
	ErrInvalidArgs    = errors.New("vraxter: invalid hostcall arguments")
	ErrMemoryBounds   = errors.New("vraxter: linear memory bounds violation")
	ErrPolicyDenied   = errors.New("vraxter: denied by host policy or network shield")
	ErrBufferTooSmall = errors.New("vraxter: response exceeds maximum buffer capacity")
	ErrNetworkFailed  = errors.New("vraxter: network or probe failure")
	ErrInvalidInput   = errors.New("vraxter: invalid input")
	ErrQuotaExceeded  = errors.New("vraxter: QuotaFS or artifact quota exceeded")
	ErrUnsafePath     = errors.New("vraxter: unsafe path or filename rejected")
	ErrNoHost         = errors.New("vraxter: no native test host configured (install mock.NewHost())")
)

// ErrorFromHostCode translates a negative vraxter_host return code into a typed error.
func ErrorFromHostCode(code int32) error {
	switch code {
	case HostErrInvalidArgs:
		return ErrInvalidArgs
	case HostErrMemoryBounds:
		return ErrMemoryBounds
	case HostErrPolicyDenied:
		return ErrPolicyDenied
	case HostErrBufferTooSmall:
		return ErrBufferTooSmall
	case HostErrNetworkFailed:
		return ErrNetworkFailed
	default:
		return fmt.Errorf("%w: unexpected host return code %d", ErrNetworkFailed, code)
	}
}

// ExitCodeForError maps a skill error to a deterministic WASI exit code.
func ExitCodeForError(err error) int {
	if err == nil {
		return ExitCodeOK
	}
	switch {
	case errors.Is(err, ErrInvalidInput), errors.Is(err, ErrInvalidArgs), errors.Is(err, ErrUnsafePath):
		return ExitCodeInvalidInput
	case errors.Is(err, ErrPolicyDenied):
		return ExitCodePolicyDenied
	case errors.Is(err, ErrNetworkFailed), errors.Is(err, ErrBufferTooSmall):
		return ExitCodeNetworkError
	case errors.Is(err, ErrQuotaExceeded):
		return ExitCodeQuotaExceeded
	default:
		return ExitCodeExecutionFailed
	}
}

// Host abstracts hostcalls and QuotaFS for native (non-wasip1) unit tests
// without requiring a running vraxterd daemon.
type Host interface {
	HTTPRequest(req HTTPRequest) (HTTPResponse, error)
	TCPProbe(req ProbeRequest) (ProbeResult, error)
	TLSProbe(req ProbeRequest) (ProbeResult, error)
	ReadFile(relPath string) ([]byte, error)
	WriteFile(relPath string, data []byte) error
	MkdirAll(relPath string) error
	Remove(relPath string) error
	RecordArtifact(art Artifact)
	Now() time.Time
}
