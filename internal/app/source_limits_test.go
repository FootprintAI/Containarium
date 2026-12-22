package app

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"strings"
	"testing"
)

func tarballOf(t *testing.T, entries map[string]int) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, size := range entries {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(size), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(make([]byte, size)); err != nil {
			t.Fatal(err)
		}
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

func TestExtractSourceFiles_Limits(t *testing.T) {
	m := &Manager{}
	if files, err := m.extractSourceFiles(tarballOf(t, map[string]int{"main.go": 10, "go.mod": 5})); err != nil || len(files) != 2 {
		t.Fatalf("normal tarball: %v %v", files, err)
	}
	if _, err := m.extractSourceFiles(tarballOf(t, map[string]int{strings.Repeat("a", maxSourceNameBytes+1): 1})); err == nil {
		t.Error("an over-long entry name must be rejected")
	}
	many := map[string]int{}
	for i := 0; i <= maxSourceEntries; i++ {
		many[fmt.Sprintf("f%d", i)] = 0
	}
	if _, err := m.extractSourceFiles(tarballOf(t, many)); err == nil {
		t.Error("too many entries must be rejected")
	}
}
