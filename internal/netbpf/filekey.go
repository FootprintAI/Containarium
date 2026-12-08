package netbpf

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// ErrMountNotListed is returned when the mount a file was reached through is not
// in the mountinfo read for it (for example it was mounted after the read).
var ErrMountNotListed = errors.New("the file's mount is not in mountinfo")

// FileIdentity is a file as stat reports it, plus the device of the mount it was
// reached through, both in the kernel's s_dev encoding (major<<20|minor).
//
// The file-policy hooks key a file by (inode->i_sb->s_dev, inode->i_ino) of the
// file the caller opened, and i_sb is the superblock of that mount, which is
// the device mountinfo reports. stat usually reports the same device, but a
// file system may report another one (#4055): an overlay whose layers are on
// different file systems gives each layer its own st_dev, because its inode
// numbers are not unique under the overlay's own device. Such a file cannot be
// keyed so that the hooks match it, and its inode number alone, under the
// mount's device, could name another layer's file.
type FileIdentity struct {
	Dev      uint32 // what stat reports
	Ino      uint64
	MountDev uint32 // the mount's superblock device: what the hooks see
}

// Matchable reports whether the hooks see the device stat reports, so a key
// built from (Dev, Ino) can match the file.
func (id FileIdentity) Matchable() bool { return id.Dev == id.MountDev }

// kernelDev is the kernel's s_dev encoding of a device number.
func kernelDev(major, minor uint32) uint32 { return major<<20 | minor }

// mountDevOf returns the device of mount id from a /proc/<pid>/mountinfo stream.
func mountDevOf(r io.Reader, id uint64) (uint32, error) {
	want := strconv.FormatUint(id, 10)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 3 || f[0] != want {
			continue
		}
		maj, min, ok := strings.Cut(f[2], ":")
		if !ok {
			return 0, fmt.Errorf("mountinfo: device %q of mount %d", f[2], id)
		}
		ma, err1 := strconv.ParseUint(maj, 10, 12)
		mi, err2 := strconv.ParseUint(min, 10, 20)
		if err1 != nil || err2 != nil {
			return 0, fmt.Errorf("mountinfo: device %q of mount %d", f[2], id)
		}
		return kernelDev(uint32(ma), uint32(mi)), nil // #nosec G115 -- parsed with bitSize 12 and 20
	}
	if err := sc.Err(); err != nil {
		return 0, fmt.Errorf("mountinfo: %w", err)
	}
	return 0, fmt.Errorf("%w (mount %d)", ErrMountNotListed, id)
}
