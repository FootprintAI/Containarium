//go:build linux

package server

import (
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

// openInBox opens path as the box sees it. RESOLVE_IN_ROOT makes the kernel
// resolve every symlink, absolute ones included, inside the box's own tree, so
// nothing the tenant plants can point the daemon at a host file. O_NONBLOCK
// keeps a FIFO from parking the daemon.
func openInBox(procRoot string, pid int64, path string) (*os.File, error) {
	return openInBoxFlags(procRoot, pid, path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC)
}

// openPathInBox opens path as the box sees it with O_PATH: enough to stat it,
// without opening a device or FIFO the policy lists.
func openPathInBox(procRoot string, pid int64, path string) (*os.File, error) {
	return openInBoxFlags(procRoot, pid, path, unix.O_PATH|unix.O_CLOEXEC)
}

func openInBoxFlags(procRoot string, pid int64, path string, flags int) (*os.File, error) {
	root := filepath.Join(procRoot, strconv.FormatInt(pid, 10), "root")
	dir, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: root, Err: err}
	}
	defer func() { _ = unix.Close(dir) }()
	fd, err := unix.Openat2(dir, path, &unix.OpenHow{
		Flags:   uint64(flags), // #nosec G115 -- open flags are non-negative
		Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil // #nosec G115 -- a valid descriptor is non-negative
}
