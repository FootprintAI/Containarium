package server

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func TestReasonForFilesystem(t *testing.T) {
	for magic, want := range map[int64]pb.FilePolicyBoxUnavailableReason{
		unix.BTRFS_SUPER_MAGIC:     onBtrfs,
		unix.EXT4_SUPER_MAGIC:      boxAvailable,
		unix.OVERLAYFS_SUPER_MAGIC: boxAvailable,
		0x2fc12fc1:                 boxAvailable, // zfs
	} {
		if got := reasonForFilesystem(magic); got != want {
			t.Errorf("magic %#x: %v, want %v", magic, got, want)
		}
	}
}

// The file system asked about is the box's root, not the daemon's /proc.
func TestBoxUnavailableReason_ReadsTheBoxRoot(t *testing.T) {
	procRoot, root := t.TempDir(), t.TempDir()
	if err := os.Mkdir(filepath.Join(procRoot, "7"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(root, filepath.Join(procRoot, "7", "root")); err != nil {
		t.Fatal(err)
	}
	var st unix.Statfs_t
	if err := unix.Statfs(root, &st); err != nil {
		t.Fatal(err)
	}
	got, err := boxUnavailableReason(procRoot, 7)
	if want := reasonForFilesystem(int64(st.Type)); err != nil || got != want {
		t.Errorf("reason = %v, %v; want %v", got, err, want)
	}
	if _, err := boxUnavailableReason(procRoot, 8); err == nil {
		t.Error("a box whose root cannot be read must be an error, not available")
	}
}
