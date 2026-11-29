package vraxter

import (
	"encoding/json"
	"io"
	"regexp"
	"strings"
	"sync"
	"time"
)

// DefaultMaxStderrBytes matches vraxter-core's default 16 KiB stderr ceiling.
const DefaultMaxStderrBytes = 16 << 10

var (
	rePEMBlock    = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	reBearer      = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}`)
	reJWT         = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	reKnownToken  = regexp.MustCompile(`\b(sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{16,})\b`)
	reKVSecret    = regexp.MustCompile(`(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token|private[_-]?key)\s*[:=]\s*["']?[^\s"',;}{]+["']?`)
	truncationMsg = "{\"level\":\"warn\",\"msg\":\"stderr log budget reached; further logs suppressed\"}\n"
)

// RedactString defensively masks common credential formats (PEM keys, Bearer/Basic
// headers, JWTs, cloud/API tokens, key=value secrets) before emitting logs or errors.
func RedactString(s string) string {
	if s == "" {
		return s
	}
	out := rePEMBlock.ReplaceAllString(s, "[REDACTED_PRIVATE_KEY]")
	out = reBearer.ReplaceAllString(out, "$1 [REDACTED]")
	out = reJWT.ReplaceAllString(out, "[REDACTED_JWT]")
	out = reKnownToken.ReplaceAllString(out, "[REDACTED_TOKEN]")
	out = reKVSecret.ReplaceAllString(out, "$1=[REDACTED]")
	return out
}

// LogEntry represents a single structured JSON log record emitted to stderr.
type LogEntry struct {
	Level     string         `json:"level"`
	Timestamp string         `json:"ts"`
	Message   string         `json:"msg"`
	Fields    map[string]any `json:"fields,omitempty"`
}

// Logger writes bounded, redacted JSON log records exclusively to stderr so
// stdout remains clean for schema-validated JSON output.
type Logger struct {
	mu          sync.Mutex
	w           io.Writer
	maxBytes    int
	written     int
	truncated   bool
	clock       func() time.Time
	baseFields  map[string]any
}

func newLogger(w io.Writer, maxBytes int, clock func() time.Time) *Logger {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxStderrBytes
	}
	if clock == nil {
		clock = time.Now
	}
	return &Logger{
		w:        w,
		maxBytes: maxBytes,
		clock:    clock,
	}
}

// Info logs an informational structured message to stderr.
func (l *Logger) Info(msg string, kv ...any) { l.emit("info", msg, kv...) }

// Warn logs a warning structured message to stderr.
func (l *Logger) Warn(msg string, kv ...any) { l.emit("warn", msg, kv...) }

// Error logs an error structured message to stderr.
func (l *Logger) Error(msg string, kv ...any) { l.emit("error", msg, kv...) }

func (l *Logger) emit(level, msg string, kv ...any) {
	if l == nil || l.w == nil {
		return
	}
	fields := collectRedactedFields(l.baseFields, kv...)
	entry := LogEntry{
		Level:     level,
		Timestamp: l.clock().UTC().Format(time.RFC3339Nano),
		Message:   RedactString(msg),
		Fields:    fields,
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return
	}
	line = append(line, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.truncated {
		return
	}
	reserve := len(truncationMsg)
	if l.written+len(line) > l.maxBytes-reserve && l.maxBytes > reserve {
		l.truncated = true
		n, _ := l.w.Write([]byte(truncationMsg))
		l.written += n
		return
	}
	if l.written+len(line) > l.maxBytes {
		l.truncated = true
		return
	}
	n, _ := l.w.Write(line)
	l.written += n
}

func collectRedactedFields(base map[string]any, kv ...any) map[string]any {
	if len(base) == 0 && len(kv) == 0 {
		return nil
	}
	out := make(map[string]any, len(base)+len(kv)/2)
	for k, v := range base {
		out[k] = redactValue(k, v)
	}
	for i := 0; i+1 < len(kv); i += 2 {
		k, ok := kv[i].(string)
		if !ok || strings.TrimSpace(k) == "" {
			continue
		}
		out[k] = redactValue(k, kv[i+1])
	}
	return out
}

func redactValue(key string, v any) any {
	lk := strings.ToLower(key)
	if strings.Contains(lk, "secret") || strings.Contains(lk, "token") ||
		strings.Contains(lk, "password") || strings.Contains(lk, "authorization") ||
		strings.Contains(lk, "api_key") || strings.Contains(lk, "private_key") {
		return "[REDACTED]"
	}
	switch val := v.(type) {
	case string:
		return RedactString(val)
	case error:
		if val == nil {
			return nil
		}
		return RedactString(val.Error())
	default:
		return val
	}
}
