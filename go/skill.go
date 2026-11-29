package vraxter

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// Validator may be implemented by skill Input structs for automatic early
// validation inside Run / Execute before the handler runs.
type Validator interface {
	Validate() error
}

type contextState struct {
	host      Host
	logger    *Logger
	clock     func() time.Time
	mu        sync.Mutex
	artifacts []Artifact
}

func (s *contextState) recordArtifact(art Artifact) {
	s.mu.Lock()
	s.artifacts = append(s.artifacts, art)
	s.mu.Unlock()
	if h := resolveHostOverride(s.host); h != nil {
		h.RecordArtifact(art)
	}
}

// Context provides bounded, deterministic access to Vraxter Core hostcalls,
// QuotaFS, artifact emission, structured stderr logging, and clock time.
type Context struct {
	state *contextState
}

// NewContext constructs a Context bound to host (nil uses WASM hostcalls under
// wasip1 or the globally installed native test host under !wasip1) and stderr.
func NewContext(host Host, stderr io.Writer) Context {
	if stderr == nil {
		stderr = io.Discard
	}
	clock := time.Now
	if host != nil {
		clock = host.Now
	}
	st := &contextState{
		host:   host,
		logger: newLogger(stderr, DefaultMaxStderrBytes, clock),
		clock:  clock,
	}
	return Context{state: st}
}

// WithMaxStderrBytes returns a shallow Context clone whose logger enforces capBytes.
func (c Context) WithMaxStderrBytes(capBytes int) Context {
	if c.state == nil {
		return NewContext(nil, io.Discard)
	}
	c.state.logger = newLogger(c.state.logger.w, capBytes, c.state.clock)
	return c
}

// HTTP returns the concrete HTTP client targeting vraxter_host.http_request.
func (c Context) HTTP() *HTTPClient {
	if c.state == nil {
		return &HTTPClient{}
	}
	return &HTTPClient{host: c.state.host}
}

// Net returns the concrete network probe client targeting tcp_probe / tls_probe.
func (c Context) Net() *NetClient {
	if c.state == nil {
		return &NetClient{}
	}
	return &NetClient{host: c.state.host}
}

// FS returns the concrete QuotaFS and artifact emission client.
func (c Context) FS() *FSClient {
	if c.state == nil {
		c = NewContext(nil, io.Discard)
	}
	return &FSClient{state: c.state}
}

// Log returns the bounded, redacted structured stderr logger.
func (c Context) Log() *Logger {
	if c.state == nil {
		return newLogger(io.Discard, DefaultMaxStderrBytes, time.Now)
	}
	return c.state.logger
}

// Now returns the current UTC timestamp (injectable via mock.Host in unit tests).
func (c Context) Now() time.Time {
	if c.state == nil || c.state.clock == nil {
		return time.Now().UTC()
	}
	return c.state.clock().UTC()
}

// Artifacts returns a copy of all artifacts emitted during this invocation.
func (c Context) Artifacts() []Artifact {
	if c.state == nil {
		return nil
	}
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	out := make([]Artifact, len(c.state.artifacts))
	copy(out, c.state.artifacts)
	return out
}

// Run is the standard entrypoint for Vraxter WASM skills. It reads JSON input
// from stdin, runs fn, writes compact JSON output to stdout, and exits with a
// deterministic WASI exit code on error.
func Run[In any, Out any](fn func(ctx Context, input In) (Out, error)) {
	ctx := NewContext(resolveHostOverride(nil), os.Stderr)
	code := Execute(ctx, os.Stdin, os.Stdout, os.Stderr, fn)
	if code != ExitCodeOK {
		os.Exit(code)
	}
}

// Execute runs the full typed skill lifecycle against caller-supplied streams
// and returns the deterministic WASI exit code without invoking os.Exit.
func Execute[In any, Out any](
	ctx Context,
	stdin io.Reader,
	stdout, stderr io.Writer,
	fn func(ctx Context, input In) (Out, error),
) int {
	if ctx.state == nil {
		ctx = NewContext(resolveHostOverride(nil), stderr)
	}
	if fn == nil {
		ctx.Log().Error("skill handler is nil", "error_code", ExitCodeExecutionFailed)
		return ExitCodeExecutionFailed
	}

	rawIn, err := readBoundedStdin(stdin, MaxStdinBytes)
	if err != nil {
		ctx.Log().Error("failed reading stdin", "error_code", ExitCodeInvalidInput, "err", err)
		return ExitCodeInvalidInput
	}

	var input In
	if len(rawIn) > 0 {
		dec := json.NewDecoder(bytes.NewReader(rawIn))
		if err := dec.Decode(&input); err != nil {
			ctx.Log().Error("invalid JSON input", "error_code", ExitCodeInvalidInput, "err", err)
			return ExitCodeInvalidInput
		}
	}
	if v, ok := any(&input).(Validator); ok {
		if err := v.Validate(); err != nil {
			ctx.Log().Error("input validation failed", "error_code", ExitCodeInvalidInput, "err", err)
			return ExitCodeInvalidInput
		}
	} else if v, ok := any(input).(Validator); ok {
		if err := v.Validate(); err != nil {
			ctx.Log().Error("input validation failed", "error_code", ExitCodeInvalidInput, "err", err)
			return ExitCodeInvalidInput
		}
	}

	output, err := fn(ctx, input)
	if err != nil {
		code := ExitCodeForError(err)
		ctx.Log().Error("skill execution failed", "error_code", code, "err", err)
		return code
	}

	encoded, err := json.Marshal(output)
	if err != nil {
		ctx.Log().Error("failed marshaling output JSON", "error_code", ExitCodeExecutionFailed, "err", err)
		return ExitCodeExecutionFailed
	}
	encoded = append(encoded, '\n')
	if _, err := stdout.Write(encoded); err != nil {
		ctx.Log().Error("failed writing stdout", "error_code", ExitCodeExecutionFailed, "err", err)
		return ExitCodeExecutionFailed
	}
	return ExitCodeOK
}

func readBoundedStdin(r io.Reader, maxBytes int64) ([]byte, error) {
	if r == nil {
		return nil, nil
	}
	limited := io.LimitReader(r, maxBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("%w: stdin payload exceeds %d bytes", ErrInvalidInput, maxBytes)
	}
	return bytes.TrimSpace(raw), nil
}

// RequireNonEmpty validates that a named input string is non-empty after trimming.
func RequireNonEmpty(field, value string) error {
	if strings.TrimSpace(value) == "" {
		return fmt.Errorf("%w: %s is required", ErrInvalidInput, field)
	}
	return nil
}

// RequirePort validates that port is within 1..65535.
func RequirePort(field string, port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("%w: %s must be between 1 and 65535", ErrInvalidInput, field)
	}
	return nil
}

// RequireRange validates that an integer field lies within [minVal, maxVal].
func RequireRange(field string, val, minVal, maxVal int) error {
	if val < minVal || val > maxVal {
		return fmt.Errorf("%w: %s must be between %d and %d", ErrInvalidInput, field, minVal, maxVal)
	}
	return nil
}

// ValidateHostPort verifies that addr is a well-formed "host:port" target.
func ValidateHostPort(field, addr string) error {
	if _, _, err := parseHostPort(addr); err != nil {
		return fmt.Errorf("%w: %s: %v", ErrInvalidInput, field, err)
	}
	return nil
}
