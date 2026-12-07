package guardraildropin

import (
	"errors"
	"io/fs"
	"net"
	"os"
	"path"
	"strings"
	"testing"
	"time"
)

// fakeFile is a path on a fake host.
type fakeFile struct {
	mode  fs.FileMode // type bits and permissions, as os.Lstat reports them
	owner uint32      // unknownOwner: the platform does not say
}

// unknownOwner is what a fake file reports when its platform cannot say who owns it.
const unknownOwner = ^uint32(0)

type fakeInfo struct {
	name string
	f    fakeFile
}

func (i fakeInfo) Name() string       { return path.Base(i.name) }
func (i fakeInfo) Size() int64        { return 0 }
func (i fakeInfo) Mode() fs.FileMode  { return i.f.mode }
func (i fakeInfo) ModTime() time.Time { return time.Time{} }
func (i fakeInfo) IsDir() bool        { return i.f.mode.IsDir() }
func (i fakeInfo) Sys() any           { return i.f }

const sockPath = "/run/containarium-engines/acme.sock"

// goodHost is a host where sockPath is fine: root-owned 0755 directories all
// the way down, a root-owned socket, and an engine that accepts connections.
func goodHost() (map[string]fakeFile, hostFS) {
	files := map[string]fakeFile{
		"/":                         {fs.ModeDir | 0o755, 0},
		"/run":                      {fs.ModeDir | 0o755, 0},
		"/run/containarium-engines": {fs.ModeDir | 0o755, 0},
		sockPath:                    {fs.ModeSocket | 0o755, 0},
	}
	h := hostFS{
		owner: func(fi fs.FileInfo) (uint32, bool) {
			o := fi.Sys().(fakeFile).owner
			return o, o != unknownOwner
		},
		dial: func(string) error { return nil },
	}
	h.lstat = func(p string) (fs.FileInfo, error) {
		f, ok := files[p]
		if !ok {
			return nil, &fs.PathError{Op: "lstat", Path: p, Err: fs.ErrNotExist}
		}
		return fakeInfo{p, f}, nil
	}
	return files, h
}

func TestHostSocketCheck(t *testing.T) {
	if _, h := goodHost(); h.check(sockPath) != nil {
		t.Fatalf("a good host was refused: %v", h.check(sockPath))
	}
	cases := []struct {
		name   string
		mutate func(files map[string]fakeFile, h *hostFS)
		want   string
		// soft: the socket is merely missing or not answering. The box keeps its
		// device (a restart of the same tenant's engine recovers at once); a
		// trust failure is the opposite and detaches the box.
		soft bool
	}{
		{"socket missing", func(f map[string]fakeFile, _ *hostFS) { delete(f, sockPath) }, "not exist", true},
		{"socket directory missing", func(f map[string]fakeFile, _ *hostFS) { delete(f, sockPath); delete(f, "/run/containarium-engines") }, "not exist", true},
		{"socket is a link", func(f map[string]fakeFile, _ *hostFS) { f[sockPath] = fakeFile{fs.ModeSymlink | 0o777, 0} }, "link", false},
		{"not a socket", func(f map[string]fakeFile, _ *hostFS) { f[sockPath] = fakeFile{0o644, 0} }, "not a unix socket", false},
		{"socket owned by someone else", func(f map[string]fakeFile, _ *hostFS) { f[sockPath] = fakeFile{fs.ModeSocket | 0o755, 1000} }, "not owned by root", false},
		{"owner unknown fails closed", func(f map[string]fakeFile, _ *hostFS) { f[sockPath] = fakeFile{fs.ModeSocket | 0o755, unknownOwner} }, "cannot tell who owns", false},
		{"a parent is a link", func(f map[string]fakeFile, _ *hostFS) {
			f["/run/containarium-engines"] = fakeFile{fs.ModeSymlink | 0o777, 0}
		}, "link", false},
		{"a parent is writable by others", func(f map[string]fakeFile, _ *hostFS) { f["/run"] = fakeFile{fs.ModeDir | 0o777, 0} }, "writable", false},
		{"a parent is writable by its group", func(f map[string]fakeFile, _ *hostFS) {
			f["/run/containarium-engines"] = fakeFile{fs.ModeDir | 0o775, 0}
		}, "writable", false},
		{"a parent is a sticky world-writable directory", func(f map[string]fakeFile, _ *hostFS) { f["/run"] = fakeFile{fs.ModeDir | fs.ModeSticky | 0o777, 0} }, "writable", false},
		{"a parent is owned by someone else", func(f map[string]fakeFile, _ *hostFS) {
			f["/run/containarium-engines"] = fakeFile{fs.ModeDir | 0o755, 1000}
		}, "not owned by root", false},
		{"a parent's owner unknown fails closed", func(f map[string]fakeFile, _ *hostFS) { f["/run"] = fakeFile{fs.ModeDir | 0o755, unknownOwner} }, "cannot tell who owns", false},
		{"the engine is not accepting connections", func(_ map[string]fakeFile, h *hostFS) {
			h.dial = func(string) error { return errors.New("connection refused") }
		}, "nothing accepts connections", true},
	}
	for _, c := range cases {
		files, h := goodHost()
		c.mutate(files, &h)
		err := h.check(sockPath)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want one containing %q", c.name, err, c.want)
			continue
		}
		if untrusted := errors.Is(err, errUntrustedSocket); untrusted == c.soft {
			t.Errorf("%s: untrusted = %v, want %v (a trust failure detaches the box, a missing or silent engine must not)", c.name, untrusted, !c.soft)
		}
	}
	for _, bad := range []string{"relative.sock", "/run//x.sock", "/run/../etc/x.sock"} {
		if _, h := goodHost(); h.check(bad) == nil {
			t.Errorf("path %q accepted", bad)
		}
	}
}

// B3: a socket file proves nothing about a process. A killed engine leaves its
// file behind and the check must see that nobody answers.
func TestDialUnix(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "gd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := dir + "/e.sock"

	if err := dialUnix(sock); err == nil {
		t.Fatal("a missing socket accepted a connection")
	}
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	if err := dialUnix(sock); err != nil {
		t.Fatalf("a live engine was refused: %v", err)
	}
	// Close without unlinking: what a SIGKILLed engine leaves behind.
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = l.Close()
	if _, err := os.Lstat(sock); err != nil {
		t.Fatalf("setup: the socket file is gone: %v", err)
	}
	if err := dialUnix(sock); err == nil {
		t.Fatal("a dead engine's leftover socket file read as live")
	}
}

func TestTenantNameRules(t *testing.T) {
	for _, ok := range []string{"a", "acme", "A-b_c.d", "0", "-x", "_x", strings.Repeat("x", 64)} {
		if !validTenantName(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"", ".", ".x", "a..b", "a/b", "a b", "a\n", "a\x00", "é", "a:b", strings.Repeat("x", 65)} {
		if validTenantName(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}
