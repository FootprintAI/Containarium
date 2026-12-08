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
// MountErr is non-nil when the mount's device could not be established (the
// mount left mountinfo, mountinfo was unreadable, the kernel reports no mount
// id): Dev and Ino are still what stat reports, and Match is FileMatchUnknown.
//
// The file-policy hooks key a file by (inode->i_sb->s_dev, inode->i_ino) of the
// file the caller opened, and i_sb is the superblock of that mount, which is
// the device mountinfo reports. stat usually reports the same device, but a
// file system may report another one (#4055): an overlay whose layers are on
// different file systems gives each layer its own st_dev, because its inode
// numbers are not unique under the overlay's own device; a btrfs subvolume
// reports its own st_dev too. Such a file cannot be keyed so that the hooks
// reliably match it, and its inode number alone, under the mount's device,
// could name another file.
type FileIdentity struct {
	Dev      uint32 // what stat reports
	Ino      uint64
	MountDev uint32 // the mount's superblock device: what the hooks see
	MountErr error  // why MountDev is unknown; nil when it is known
}

// FileMatch is whether a key built from what stat reports can match the file in
// the hooks.
type FileMatch uint8

const (
	// FileMatchUnknown: the mount's device could not be established.
	FileMatchUnknown FileMatch = iota
	// FileMatchable: the hooks see the device stat reports.
	FileMatchable
	// FileNotMatchable: the file system reports a device other than its
	// mount's, so the hooks see another identity.
	FileNotMatchable
)

// Match compares the device stat reports with the mount's.
func (id FileIdentity) Match() FileMatch {
	switch {
	case id.MountErr != nil:
		return FileMatchUnknown
	case id.Dev == id.MountDev:
		return FileMatchable
	default:
		return FileNotMatchable
	}
}

// maxMountinfoHead is how much of a mountinfo line is kept: the mount id and
// device are its first and third fields. The rest of a longer line (mount
// points and options are tenant-controlled) is skipped, never an error.
const maxMountinfoHead = 4096

// kernelDev is the kernel's s_dev encoding of a device number.
func kernelDev(major, minor uint32) uint32 { return major<<20 | minor }

// mountDevOf returns the device of mount id from a /proc/<pid>/mountinfo stream.
func mountDevOf(r io.Reader, id uint64) (uint32, error) {
	want := strconv.FormatUint(id, 10)
	br := bufio.NewReaderSize(r, maxMountinfoHead)
	for {
		head, err := readLineHead(br)
		if err != nil && err != io.EOF {
			return 0, fmt.Errorf("mountinfo: %w", err)
		}
		f := strings.Fields(head)
		if len(f) < 3 || f[0] != want {
			if err == io.EOF {
				break
			}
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
	return 0, fmt.Errorf("%w (mount %d)", ErrMountNotListed, id)
}

// readLineHead returns the first maxMountinfoHead bytes of the next line and
// discards the rest of it. io.EOF comes with the last line's head (possibly
// empty).
func readLineHead(br *bufio.Reader) (string, error) {
	line, err := br.ReadSlice('\n')
	head := strings.TrimSuffix(string(line), "\n")
	for err == bufio.ErrBufferFull {
		_, err = br.ReadSlice('\n')
	}
	return head, err
}
