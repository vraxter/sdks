package mock

import (
	"fmt"
	"os"

	vraxter "github.com/vraxter/sdks/go"
)

// SetQuotaLimits configures simulated QuotaFS disk, file-size, and entry caps.
func (h *Host) SetQuotaLimits(maxDiskBytes, maxFileBytes int64, maxFiles int) *Host {
	h.mu.Lock()
	h.maxDiskBytes = maxDiskBytes
	h.maxFileBytes = maxFileBytes
	h.maxFiles = maxFiles
	h.mu.Unlock()
	return h
}

// ReadFile implements vraxter.Host against the simulated QuotaFS.
func (h *Host) ReadFile(relPath string) ([]byte, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	data, ok := h.files[relPath]
	if !ok {
		return nil, os.ErrNotExist
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	return cp, nil
}

// WriteFile implements vraxter.Host enforcing simulated MaxDiskBytes, MaxFileBytes, and MaxFiles.
func (h *Host) WriteFile(relPath string, data []byte) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	size := int64(len(data))
	if h.maxFileBytes > 0 && size > h.maxFileBytes {
		return fmt.Errorf("%w: file %q exceeds max_file_bytes (%d > %d)", vraxter.ErrQuotaExceeded, relPath, size, h.maxFileBytes)
	}
	prev, existed := h.files[relPath]
	if !existed && h.maxFiles > 0 && len(h.files)+len(h.dirs) >= h.maxFiles {
		return fmt.Errorf("%w: max_files quota (%d) exceeded", vraxter.ErrQuotaExceeded, h.maxFiles)
	}
	projected := h.usedBytes - int64(len(prev)) + size
	if h.maxDiskBytes > 0 && projected > h.maxDiskBytes {
		return fmt.Errorf("%w: max_disk_bytes quota (%d) exceeded", vraxter.ErrQuotaExceeded, h.maxDiskBytes)
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	h.files[relPath] = cp
	h.usedBytes = projected
	return nil
}

// MkdirAll implements vraxter.Host enforcing simulated MaxFiles.
func (h *Host) MkdirAll(relPath string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, exists := h.dirs[relPath]; exists {
		return nil
	}
	if h.maxFiles > 0 && len(h.files)+len(h.dirs) >= h.maxFiles {
		return fmt.Errorf("%w: max_files quota (%d) exceeded by mkdir", vraxter.ErrQuotaExceeded, h.maxFiles)
	}
	h.dirs[relPath] = struct{}{}
	return nil
}

// Remove implements vraxter.Host against the simulated QuotaFS.
func (h *Host) Remove(relPath string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if data, ok := h.files[relPath]; ok {
		delete(h.files, relPath)
		h.usedBytes -= int64(len(data))
		if h.usedBytes < 0 {
			h.usedBytes = 0
		}
		return nil
	}
	if _, ok := h.dirs[relPath]; ok {
		delete(h.dirs, relPath)
		return nil
	}
	return os.ErrNotExist
}

// UsedBytes returns the current simulated QuotaFS byte usage.
func (h *Host) UsedBytes() int64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.usedBytes
}

// FileCount returns the total count of files and directories in simulated QuotaFS.
func (h *Host) FileCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.files) + len(h.dirs)
}
