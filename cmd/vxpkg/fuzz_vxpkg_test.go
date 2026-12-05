package main

import (
	"os"
	"path/filepath"
	"testing"
)

func FuzzVXPKGVerify(f *testing.F) {
	f.Add([]byte{0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00})
	f.Add([]byte("not a tar.gz archive"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		p := filepath.Join(t.TempDir(), "fuzz.vxpkg")
		if err := os.WriteFile(p, data, 0o600); err != nil {
			return
		}
		_, _, _, _ = ReadBundle(p)
	})
}
