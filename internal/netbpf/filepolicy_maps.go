package netbpf

import "fmt"

// Layouts and limits of experimental/ebpf-fmodret/fmodret.bpf.c, kept in one
// place so userspace and the kernel hash the same bytes (#4013, design #4002).

// fileMaxLevels must match CGROUP_LEVELS in fmodret.bpf.c: the kernel only
// looks at cgroup depths 0..11, so a box deeper than that can never match.
const fileMaxLevels = 12

// fileInodeKey is struct inode_key: a listed file in one cgroup. No padding
// holes; Pad is the kernel's explicit one.
type fileInodeKey struct {
	Cgroup uint64
	Dev    uint32
	Pad    uint32
	Ino    uint64
}

// fileAllowKey is struct allow_key: an executable allowed to touch a listed
// file in one cgroup.
type fileAllowKey struct {
	Cgroup uint64
	Dev    uint32 // of the listed file
	ExeDev uint32 // of the caller's executable
	Ino    uint64 // of the listed file
	ExeIno uint64 // of the caller's executable
}

// fileLevels counts the watched boxes at each cgroup depth. The kernel's
// watch_levels mask has a bit per depth with at least one box; removing a box
// clears its bit only when it was the last one at that depth.
type fileLevels [fileMaxLevels]uint32

func (l *fileLevels) add(level uint32) error {
	if level >= fileMaxLevels {
		return fmt.Errorf("cgroup depth %d is beyond the %d levels the kernel examines", level, fileMaxLevels)
	}
	l[level]++
	return nil
}

func (l *fileLevels) remove(level uint32) {
	if level < fileMaxLevels && l[level] > 0 {
		l[level]--
	}
}

func (l *fileLevels) mask() uint64 {
	var m uint64
	for i, n := range l {
		if n > 0 {
			m |= 1 << uint(i)
		}
	}
	return m
}
