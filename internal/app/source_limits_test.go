package app

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

type tarEntry struct {
	name string
	size int
	dir  bool
}

// tarballOf builds a gzipped tarball of entries in order and returns it with
// the length of its uncompressed tar stream.
func tarballOf(t *testing.T, entries ...tarEntry) ([]byte, int64) {
	t.Helper()
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Mode: 0o644, Size: int64(e.size), Typeflag: tar.TypeReg}
		if e.dir {
			h = &tar.Header{Name: e.name, Mode: 0o755, Typeflag: tar.TypeDir}
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if e.size > 0 {
			if _, err := tw.Write(make([]byte, e.size)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	if _, err := zw.Write(raw.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return gz.Bytes(), int64(raw.Len())
}

func entriesNamed(n int) []tarEntry {
	out := make([]tarEntry, n)
	for i := range out {
		out[i] = tarEntry{name: fmt.Sprintf("f%d", i)}
	}
	return out
}

func TestExtractSourceFiles_NormalTarball(t *testing.T) {
	tb, _ := tarballOf(t, tarEntry{name: "src", dir: true}, tarEntry{name: "src/main.go", size: 10}, tarEntry{name: "go.mod", size: 5})
	files, err := (&Manager{}).extractSourceFiles(tb)
	if err != nil || !reflect.DeepEqual(files, []string{"src/main.go", "go.mod"}) {
		t.Fatalf("files = %v, err = %v", files, err)
	}
}

// The entry limit counts every tar entry, directories included, and a tarball
// of exactly the limit is accepted.
func TestExtractSourceFiles_EntryLimit(t *testing.T) {
	m := &Manager{}
	limit := defaultSourceLimits.entries
	atLimit, _ := tarballOf(t, append([]tarEntry{{name: "d", dir: true}}, entriesNamed(limit-1)...)...)
	if _, err := m.extractSourceFiles(atLimit); err != nil {
		t.Fatalf("exactly %d entries (one a directory) must be accepted: %v", limit, err)
	}
	over, _ := tarballOf(t, append([]tarEntry{{name: "d", dir: true}}, entriesNamed(limit)...)...)
	if _, err := m.extractSourceFiles(over); !errors.Is(err, errSourceTooManyEntries) {
		t.Fatalf("%d entries: err = %v, want errSourceTooManyEntries", limit+1, err)
	}
	// Non-regular entries count too: the limit is not only on files.
	dirs := make([]tarEntry, 0, 4)
	for i := 0; i < 4; i++ {
		dirs = append(dirs, tarEntry{name: fmt.Sprintf("d%d", i), dir: true})
	}
	tb, _ := tarballOf(t, dirs...)
	if _, err := extractSourceFilesWithin(tb, sourceLimits{entries: 3, nameBytes: 100, expandedBytes: 1 << 20}); !errors.Is(err, errSourceTooManyEntries) {
		t.Fatalf("four directories under a limit of three: err = %v, want errSourceTooManyEntries", err)
	}
}

func TestExtractSourceFiles_NameLimit(t *testing.T) {
	m := &Manager{}
	n := defaultSourceLimits.nameBytes
	ok, _ := tarballOf(t, tarEntry{name: strings.Repeat("a", n), size: 1})
	if _, err := m.extractSourceFiles(ok); err != nil {
		t.Fatalf("a %d-byte name must be accepted: %v", n, err)
	}
	long, _ := tarballOf(t, tarEntry{name: strings.Repeat("a", n+1), size: 1})
	if _, err := m.extractSourceFiles(long); !errors.Is(err, errSourceNameTooLong) {
		t.Fatalf("a %d-byte name: err = %v, want errSourceNameTooLong", n+1, err)
	}
}

// The expanded limit is on the whole tar stream, and running into it is
// always an error, never a silently shortened file list (#4547 review B1).
func TestExtractSourceFiles_ExpandedLimit(t *testing.T) {
	lim := func(n int64) sourceLimits {
		return sourceLimits{entries: 100, nameBytes: 100, expandedBytes: n}
	}
	two := []tarEntry{{name: "a", size: 700}, {name: "Dockerfile", size: 10}}
	tb, streamLen := tarballOf(t, two...)

	if files, err := extractSourceFilesWithin(tb, lim(streamLen)); err != nil || len(files) != 2 {
		t.Fatalf("a stream of exactly the limit: files = %v, err = %v", files, err)
	}
	if _, err := extractSourceFilesWithin(tb, lim(streamLen-1)); !errors.Is(err, errSourceTooLarge) {
		t.Fatalf("one byte over: err = %v, want errSourceTooLarge", err)
	}

	big, _ := tarballOf(t, tarEntry{name: "a", size: 4096})
	if _, err := extractSourceFilesWithin(big, lim(4000)); !errors.Is(err, errSourceTooLarge) {
		t.Fatalf("an entry declaring more than the limit: err = %v, want errSourceTooLarge", err)
	}

	// The limit reader ends inside the padding after an entry: archive/tar
	// reports that as a clean io.EOF. With a limit of 2048 the reader stops
	// at 2049 bytes: 512 header + 1537 data, leaving 511 bytes of padding.
	cutPad, _ := tarballOf(t, tarEntry{name: "a", size: 1537}, tarEntry{name: "Dockerfile", size: 10})
	if files, err := extractSourceFilesWithin(cutPad, lim(2048)); !errors.Is(err, errSourceTooLarge) {
		t.Fatalf("stream cut in padding: files = %v, err = %v, want errSourceTooLarge", files, err)
	}

	// The limit reader ends exactly on a header boundary: also a clean EOF.
	// With a limit of 2047 the reader stops at 2048 = 512 header + 1536 data.
	cutHeader, _ := tarballOf(t, tarEntry{name: "a", size: 1536}, tarEntry{name: "Dockerfile", size: 10})
	if files, err := extractSourceFilesWithin(cutHeader, lim(2047)); !errors.Is(err, errSourceTooLarge) {
		t.Fatalf("stream cut at a header boundary: files = %v, err = %v, want errSourceTooLarge", files, err)
	}
}
