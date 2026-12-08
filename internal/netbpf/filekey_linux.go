//go:build linux

package netbpf

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// FileIdentityOf reads the identity of the open file fd with statx and looks up
// the device of the mount it lives on in mountinfo, the /proc/<pid>/mountinfo
// of a process that sees that mount (a box's init). Mount ids are global, so
// any process's mountinfo listing the mount will do.
//
// It fails only when the file cannot be stat'ed at all. Not establishing the
// mount's device is not a failure: the identity still carries what stat
// reports, with MountErr set, so a caller keeps the key it had before.
func FileIdentityOf(fd int, mountinfo string) (FileIdentity, error) {
	var stx unix.Statx_t
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_STATX_SYNC_AS_STAT, unix.STATX_INO|unix.STATX_MNT_ID, &stx); err != nil {
		return FileIdentity{}, fmt.Errorf("statx: %w", err)
	}
	if stx.Mask&unix.STATX_INO == 0 {
		return FileIdentity{}, errors.New("statx: the kernel did not report the inode")
	}
	id := FileIdentity{Dev: kernelDev(stx.Dev_major, stx.Dev_minor), Ino: stx.Ino}
	if stx.Mask&unix.STATX_MNT_ID == 0 {
		id.MountErr = errors.New("statx: the kernel did not report the mount id")
		return id, nil
	}
	f, err := os.Open(mountinfo) // #nosec G304 -- /proc/<pid>/mountinfo built by the daemon
	if err != nil {
		id.MountErr = err
		return id, nil
	}
	defer func() { _ = f.Close() }()
	id.MountDev, id.MountErr = mountDevOf(f, stx.Mnt_id)
	return id, nil
}
