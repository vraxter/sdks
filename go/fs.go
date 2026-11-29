package vraxter

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"strings"
)

const (
	// MaxArtifactBytes matches vraxter-core's default 2 MiB single-artifact cap.
	MaxArtifactBytes int64 = 2 << 20
	// ArtifactsDir is the confined QuotaFS directory used for emitted artifacts.
	ArtifactsDir = "artifacts"
)

// Artifact describes a sanitized, SHA-256-hashed deliverable written inside
// QuotaFS and returned for sealing in Vraxter Core's AuditLedger.
type Artifact struct {
	Filename  string `json:"filename"`
	MediaType string `json:"media_type"`
	SHA256    string `json:"sha256"`
	ByteSize  int64  `json:"byte_size"`
	Path      string `json:"path,omitempty"`
	Content   string `json:"content,omitempty"`
}

// SanitizeArtifactFilename enforces the exact single-segment filename rules of
// vraxter-core's ArtifactWriter and QuotaFS: 1..128 chars, strictly [A-Za-z0-9._-],
// no path separators, no "..", no leading ".", no trailing dots/spaces, and no
// Windows reserved device names.
func SanitizeArtifactFilename(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" || len(name) > 128 {
		return "", fmt.Errorf("%w: filename must be 1..128 chars", ErrUnsafePath)
	}
	if strings.Contains(name, "..") || strings.ContainsAny(name, `/\:`+"\x00") || strings.HasPrefix(name, ".") {
		return "", fmt.Errorf("%w: path traversal or forbidden filename character rejected", ErrUnsafePath)
	}
	if strings.TrimRight(name, ". ") != name {
		return "", fmt.Errorf("%w: trailing dot or space in filename rejected", ErrUnsafePath)
	}
	for _, r := range name {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-'
		if !ok {
			return "", fmt.Errorf("%w: filename contains disallowed character %q", ErrUnsafePath, r)
		}
	}
	if isWindowsReservedDevice(name) {
		return "", fmt.Errorf("%w: reserved device name %q rejected", ErrUnsafePath, name)
	}
	if path.Base(name) != name {
		return "", fmt.Errorf("%w: filename must be a single path segment", ErrUnsafePath)
	}
	return name, nil
}

// ValidateQuotaPath mirrors vraxter-core's QuotaFS.resolveSafePath rules so
// skills catch unsafe paths deterministically before invoking WASI syscalls.
func ValidateQuotaPath(relPath string) (string, error) {
	if strings.ContainsRune(relPath, '\x00') || strings.ContainsRune(relPath, '\\') {
		return "", fmt.Errorf("%w: forbidden path characters", ErrUnsafePath)
	}
	trimmed := strings.TrimPrefix(strings.TrimSpace(relPath), "/")
	if trimmed == "" || trimmed == "." {
		return "", fmt.Errorf("%w: relative file path is required", ErrUnsafePath)
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." || strings.ContainsRune(seg, ':') || isWindowsReservedDevice(seg) {
			return "", fmt.Errorf("%w: path traversal or reserved name blocked", ErrUnsafePath)
		}
		if strings.TrimRight(seg, ". ") != seg {
			return "", fmt.Errorf("%w: trailing dot or space in path segment blocked", ErrUnsafePath)
		}
	}
	cleaned := path.Clean(trimmed)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("%w: path escapes sandbox root", ErrUnsafePath)
	}
	return cleaned, nil
}

func isWindowsReservedDevice(seg string) bool {
	trimmed := strings.TrimRight(seg, ". ")
	base := strings.ToUpper(strings.Split(trimmed, ".")[0])
	switch base {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return true
	default:
		return false
	}
}

// FSClient provides confined QuotaFS operations and structured artifact emission.
type FSClient struct {
	state *contextState
}

// ReadFile reads a file strictly inside the ephemeral QuotaFS root.
func (f *FSClient) ReadFile(relPath string) ([]byte, error) {
	clean, err := ValidateQuotaPath(relPath)
	if err != nil {
		return nil, err
	}
	return fsReadABI(f.state.host, clean)
}

// WriteFile writes data strictly inside the ephemeral QuotaFS root.
func (f *FSClient) WriteFile(relPath string, data []byte) error {
	clean, err := ValidateQuotaPath(relPath)
	if err != nil {
		return err
	}
	return fsWriteABI(f.state.host, clean, data)
}

// MkdirAll creates directories strictly inside the ephemeral QuotaFS root.
func (f *FSClient) MkdirAll(relPath string) error {
	clean, err := ValidateQuotaPath(relPath)
	if err != nil {
		return err
	}
	return fsMkdirAllABI(f.state.host, clean)
}

// Remove deletes a file strictly inside the ephemeral QuotaFS root.
func (f *FSClient) Remove(relPath string) error {
	clean, err := ValidateQuotaPath(relPath)
	if err != nil {
		return err
	}
	return fsRemoveABI(f.state.host, clean)
}

// EmitArtifact validates filename and size against ArtifactWriter rules, writes
// the content to /artifacts/<filename> inside QuotaFS, computes its SHA-256
// digest, and registers the deliverable on the invocation context.
func (f *FSClient) EmitArtifact(filename, mediaType string, content []byte) (Artifact, error) {
	safeName, err := SanitizeArtifactFilename(filename)
	if err != nil {
		return Artifact{}, err
	}
	if int64(len(content)) > MaxArtifactBytes {
		return Artifact{}, fmt.Errorf("%w: artifact %q exceeds %d bytes", ErrQuotaExceeded, safeName, MaxArtifactBytes)
	}
	mt := strings.TrimSpace(mediaType)
	if mt == "" {
		mt = "text/plain; charset=utf-8"
	}

	relPath := ArtifactsDir + "/" + safeName
	if err := fsWriteABI(f.state.host, relPath, content); err != nil {
		return Artifact{}, err
	}

	sum := sha256.Sum256(content)
	art := Artifact{
		Filename:  safeName,
		MediaType: mt,
		SHA256:    hex.EncodeToString(sum[:]),
		ByteSize:  int64(len(content)),
		Path:      "/" + relPath,
		Content:   string(content),
	}
	f.state.recordArtifact(art)
	return art, nil
}
