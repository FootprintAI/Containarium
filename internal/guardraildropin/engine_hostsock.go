package guardraildropin

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path"
	"strings"
	"time"
)

// What the daemon checks about a tenant's engine socket on the host, every
// pass (#4065). Incus dials the socket by path for every connection from a
// box, so the path is a trust boundary: whoever can write any directory on it
// can swap the engine a tenant's boxes talk to. The check is therefore of the
// whole path, not of the last name, and it ends with a connection, because a
// socket file proves nothing about a process: an engine that was killed
// leaves its file behind.

// errUntrustedSocket marks a socket path the daemon must not send a box to:
// a link, a directory or socket someone else could swap, an unknown owner. It
// is the opposite of a socket that is merely missing or silent: that is the
// same tenant's engine being down, and its boxes keep their device and recover
// the moment the engine is back (#4066 N1). A box is detached only for the
// first kind.
var errUntrustedSocket = errors.New("untrusted engine socket")

// hostFS is the host the check reads, so tests can supply one.
type hostFS struct {
	lstat func(string) (fs.FileInfo, error)
	// owner is the owner's uid, and false when the platform does not say.
	owner func(fs.FileInfo) (uint32, bool)
	dial  func(string) error
}

var realHostFS = hostFS{lstat: os.Lstat, owner: fileOwner, dial: dialUnix}

// hostSocketOK reports why p is not a usable tenant engine socket, or nil.
func hostSocketOK(p string) error { return realHostFS.check(p) }

// check requires every directory on the path to be a real directory (not a
// link) owned by root and not writable by its group or others; the socket to
// be a socket (not a link) owned by root; and a connection to it to succeed.
// A platform that cannot say who owns a file fails closed.
func (h hostFS) check(p string) error {
	if !path.IsAbs(p) || path.Clean(p) != p {
		return fmt.Errorf("%q is not an absolute clean path", p)
	}
	dir := "/"
	for _, part := range append([]string{""}, strings.Split(strings.Trim(path.Dir(p), "/"), "/")...) {
		if part != "" {
			dir = path.Join(dir, part)
		}
		if err := h.trustedDir(dir); err != nil {
			return err
		}
	}
	fi, err := h.lstat(p)
	if err != nil {
		return err
	}
	switch {
	case fi.Mode()&fs.ModeSymlink != 0:
		return fmt.Errorf("%w: %s is a link", errUntrustedSocket, p)
	case fi.Mode()&fs.ModeSocket == 0:
		return fmt.Errorf("%w: %s is not a unix socket", errUntrustedSocket, p)
	}
	if uid, ok := h.owner(fi); !ok {
		return fmt.Errorf("%w: cannot tell who owns %s", errUntrustedSocket, p)
	} else if uid != 0 {
		return fmt.Errorf("%w: %s is not owned by root", errUntrustedSocket, p)
	}
	if err := h.dial(p); err != nil {
		return fmt.Errorf("nothing accepts connections on %s: %w", p, err)
	}
	return nil
}

// trustedDir refuses a directory that could be used to swap the socket.
func (h hostFS) trustedDir(d string) error {
	fi, err := h.lstat(d)
	if err != nil {
		return err
	}
	switch {
	case fi.Mode()&fs.ModeSymlink != 0:
		return fmt.Errorf("%w: %s is a link", errUntrustedSocket, d)
	case !fi.IsDir():
		return fmt.Errorf("%w: %s is not a directory", errUntrustedSocket, d)
	case fi.Mode().Perm()&0o022 != 0:
		return fmt.Errorf("%w: %s is writable by its group or others, so the socket under it could be swapped", errUntrustedSocket, d)
	}
	if uid, ok := h.owner(fi); !ok {
		return fmt.Errorf("%w: cannot tell who owns %s", errUntrustedSocket, d)
	} else if uid != 0 {
		return fmt.Errorf("%w: %s is not owned by root, so the socket under it could be swapped", errUntrustedSocket, d)
	}
	return nil
}

// dialUnix connects to the socket and hangs up.
func dialUnix(p string) error {
	c, err := net.DialTimeout("unix", p, 2*time.Second)
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return errors.New("timed out")
		}
		return err
	}
	return c.Close()
}
