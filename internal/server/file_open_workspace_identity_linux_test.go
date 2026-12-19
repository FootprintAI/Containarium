//go:build linux

package server

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/footprintai/containarium/internal/netbpf"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// The real check (#4377 Q6) agrees with the file policy's identity check for a
// regular file seen through a process's root, and makes no claim when the
// file is not the one the kernel named or is a directory.
func TestWorkspaceFileIdentity_RealFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.go")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path) // #nosec G304 -- test temp file
	if err != nil {
		t.Fatal(err)
	}
	pid := os.Getpid()
	id, err := netbpf.FileIdentityOf(int(f.Fd()), filepath.Join("/proc", strconv.Itoa(pid), "mountinfo")) // #nosec G115 -- an open descriptor
	_ = f.Close()
	if err != nil || id.MountErr != nil {
		t.Skipf("file identity not available here: %v / %v", err, id.MountErr)
	}
	want := pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_COVERED
	if id.Match() == netbpf.FileNotMatchable {
		want = pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_NOT_COVERED
	}
	upid := uint32(pid) // #nosec G115 -- a pid
	if got := workspaceFileIdentity("/proc", upid, path, id.MountDev, id.Ino); got != want {
		t.Errorf("check = %v, want %v (identity %+v)", got, want, id)
	}
	notChecked := pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_NOT_CHECKED
	if got := workspaceFileIdentity("/proc", upid, path, id.MountDev, id.Ino+1); got != notChecked {
		t.Errorf("another inode = %v, want not checked", got)
	}
	if got := workspaceFileIdentity("/proc", upid, path, id.MountDev+1, id.Ino); got != notChecked {
		t.Errorf("another mount device = %v, want not checked", got)
	}
	if got := workspaceFileIdentity("/proc", upid, dir, id.MountDev, id.Ino); got != notChecked {
		t.Errorf("a directory = %v, want not checked", got)
	}
	if got := workspaceFileIdentity("/proc", upid, filepath.Join(dir, "gone"), id.MountDev, id.Ino); got != notChecked {
		t.Errorf("a missing file = %v, want not checked", got)
	}
}
