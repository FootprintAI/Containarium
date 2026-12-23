//go:build linux

package boxwake

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// fakeWaker records the owners it was asked to wake.
type fakeWaker struct {
	mu      sync.Mutex
	owners  []string
	running bool
	err     error
	hold    chan struct{} // when set, a wake blocks until it is closed
}

func (f *fakeWaker) WakeForSSH(_ context.Context, owner string) (bool, error) {
	f.mu.Lock()
	f.owners = append(f.owners, owner)
	f.mu.Unlock()
	if f.hold != nil {
		<-f.hold
	}
	return f.running, f.err
}

func (f *fakeWaker) calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.owners...)
}

// serve listens on a temp socket and resolves every caller to login. The uid
// the kernel reported is stored in gotUID.
func serve(t *testing.T, w Waker, login string, lookupErr error) (path string, gotUID *atomic.Int64) {
	t.Helper()
	return serveWithLimits(t, w, login, lookupErr, defaultLimits)
}

func serveWithLimits(t *testing.T, w Waker, login string, lookupErr error, lim limits) (path string, gotUID *atomic.Int64) {
	t.Helper()
	gotUID = &atomic.Int64{}
	gotUID.Store(-1)
	path = filepath.Join(t.TempDir(), "wake", "wake.sock")
	stop, err := listen(path, w, func(uid uint32) (string, error) {
		gotUID.Store(int64(uid))
		return login, lookupErr
	}, lim)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(stop)
	return path, gotUID
}

// The box is derived from the uid the kernel reports for the caller; the
// request carries nothing that could name another box.
func TestWake_BoxFollowsFromPeerCredentials(t *testing.T) {
	for _, tc := range []struct{ login, wantOwner string }{
		{"alice", "alice"},
		{"alice-container-bob", "alice"},
	} {
		t.Run(tc.login, func(t *testing.T) {
			w := &fakeWaker{}
			path, uid := serve(t, w, tc.login, nil)
			resp, err := Wake(context.Background(), path)
			if err != nil {
				t.Fatalf("Wake: %v", err)
			}
			if got := uid.Load(); got != int64(os.Getuid()) {
				t.Errorf("caller uid = %d, want this process's %d", got, os.Getuid())
			}
			if got := w.calls(); len(got) != 1 || got[0] != tc.wantOwner {
				t.Errorf("woken owners = %v, want [%s]", got, tc.wantOwner)
			}
			if resp.GetContainerName() != tc.wantOwner+"-container" || resp.GetAlreadyRunning() {
				t.Errorf("response = %v", resp)
			}
		})
	}
}

func TestWake_UnknownCallerIsRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		login string
		err   error
	}{
		"no such uid":  {err: errors.New("unknown userid")},
		"empty owner":  {login: "-container-bob"},
		"empty string": {},
	} {
		t.Run(name, func(t *testing.T) {
			w := &fakeWaker{}
			path, _ := serve(t, w, tc.login, tc.err)
			if _, err := Wake(context.Background(), path); status.Code(err) != codes.PermissionDenied {
				t.Errorf("err = %v, want PermissionDenied", err)
			}
			if got := w.calls(); len(got) != 0 {
				t.Errorf("woken owners = %v, want none", got)
			}
		})
	}
}

// The waker's refusal reaches the caller with its code and text.
func TestWake_RefusalIsPassedThrough(t *testing.T) {
	w := &fakeWaker{err: status.Error(codes.FailedPrecondition, "box is held")}
	path, _ := serve(t, w, "alice", nil)
	_, err := Wake(context.Background(), path)
	if status.Code(err) != codes.FailedPrecondition || Explain(err) != "box is held" {
		t.Errorf("err = %v, Explain = %q", err, Explain(err))
	}
}

// Several sessions opening at once on one stopped box share one start.
func TestWake_ConcurrentCallsShareOneStart(t *testing.T) {
	w := &fakeWaker{hold: make(chan struct{})}
	path, _ := serve(t, w, "alice", nil)
	const n = 5
	errs := make(chan error, n)
	for range n {
		go func() { _, err := Wake(context.Background(), path); errs <- err }()
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(w.calls()) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond) // let the others join
	close(w.hold)
	for range n {
		if err := <-errs; err != nil {
			t.Errorf("Wake: %v", err)
		}
	}
	if got := len(w.calls()); got != 1 {
		t.Errorf("starts = %d, want 1", got)
	}
}

// With no daemon behind the socket the call fails at once and says so.
func TestWake_DaemonDown(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "wake.sock")

	stale := filepath.Join(t.TempDir(), "wake.sock")
	leaveStaleSocket(t, stale)

	for name, path := range map[string]string{"no socket": missing, "stale socket": stale} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			_, err := Wake(context.Background(), path)
			if status.Code(err) != codes.Unavailable {
				t.Fatalf("err = %v, want Unavailable", err)
			}
			if d := time.Since(start); d > 5*time.Second {
				t.Errorf("took %s, want an immediate failure", d)
			}
			if msg := Explain(err); !strings.Contains(msg, "daemon") || strings.Contains(msg, path) {
				t.Errorf("Explain = %q, want it to name the daemon and not the socket path", msg)
			}
		})
	}
}

func leaveStaleSocket(t *testing.T, path string) {
	t.Helper()
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	l.SetUnlinkOnClose(false)
	_ = l.Close()
}

func TestListen_SocketIsReachableByEveryLogin(t *testing.T) {
	path, _ := serve(t, &fakeWaker{}, "alice", nil)
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o666 {
		t.Errorf("socket mode = %o, want 666", fi.Mode().Perm())
	}
	dir, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if dir.Mode().Perm() != 0o755 {
		t.Errorf("directory mode = %o, want 755", dir.Mode().Perm())
	}
}

// privateDir is a directory listen accepts whatever the test's umask is.
func privateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { // #nosec G302 -- directory
		t.Fatal(err)
	}
	return dir
}

func TestListen_ReplacesStaleSocketOnly(t *testing.T) {
	lookup := func(uint32) (string, error) { return "alice", nil }

	t.Run("stale socket", func(t *testing.T) {
		path := filepath.Join(privateDir(t), "wake.sock")
		leaveStaleSocket(t, path)
		stop, err := listen(path, &fakeWaker{}, lookup, defaultLimits)
		if err != nil {
			t.Fatalf("listen over a stale socket: %v", err)
		}
		defer stop()
		if _, err := Wake(context.Background(), path); err != nil {
			t.Errorf("Wake: %v", err)
		}
	})
	t.Run("live socket", func(t *testing.T) {
		path, _ := serve(t, &fakeWaker{}, "alice", nil)
		if stop, err := listen(path, &fakeWaker{}, lookup, defaultLimits); err == nil {
			stop()
			t.Error("took over a socket another process is serving")
		}
	})
	t.Run("regular file", func(t *testing.T) {
		path := filepath.Join(privateDir(t), "wake.sock")
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if stop, err := listen(path, &fakeWaker{}, lookup, defaultLimits); err == nil {
			stop()
			t.Error("replaced a file that is not a socket")
		} else if !strings.Contains(err.Error(), "non-socket") {
			t.Errorf("refused for another reason: %v", err)
		}
	})
	t.Run("directory others can write", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0o777); err != nil { // #nosec G302 -- the unsafe mode is the case under test
			t.Fatal(err)
		}
		if stop, err := listen(filepath.Join(dir, "wake.sock"), &fakeWaker{}, lookup, defaultLimits); err == nil {
			stop()
			t.Error("listened in a directory another login could replace the socket in")
		}
	})
}

// idleClient completes the HTTP/2 preface and then does nothing.
func idleClient(t *testing.T, path string) net.Conn {
	t.Helper()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	emptySettings := "\x00\x00\x00\x04\x00\x00\x00\x00\x00"
	if _, err := c.Write([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + emptySettings)); err != nil {
		t.Fatal(err)
	}
	return c
}

// closedByServer reports whether the server closes c within the wait.
func closedByServer(t *testing.T, c net.Conn, wait time.Duration) bool {
	t.Helper()
	if err := c.SetReadDeadline(time.Now().Add(wait)); err != nil {
		t.Fatal(err)
	}
	_, err := io.Copy(io.Discard, c)
	return !errors.Is(err, os.ErrDeadlineExceeded)
}

func TestLimits_IdleConnectionIsClosed(t *testing.T) {
	path, _ := serveWithLimits(t, &fakeWaker{}, "alice", nil, limits{idle: 50 * time.Millisecond, perLogin: 4})
	if !closedByServer(t, idleClient(t, path), 20*time.Second) {
		t.Error("an idle connection was left open")
	}
}

// The idle limit does not cut off a caller waiting for a slow start.
func TestLimits_SlowWakeIsNotIdle(t *testing.T) {
	w := &fakeWaker{hold: make(chan struct{})}
	path, _ := serveWithLimits(t, w, "alice", nil, limits{idle: 50 * time.Millisecond, perLogin: 4})
	time.AfterFunc(500*time.Millisecond, func() { close(w.hold) })
	if _, err := Wake(context.Background(), path); err != nil {
		t.Errorf("Wake: %v", err)
	}
}

// A login at its cap is refused until one of its connections closes.
func TestLimits_ConnectionsPerLoginAreCapped(t *testing.T) {
	w := &fakeWaker{}
	path, _ := serveWithLimits(t, w, "alice", nil, limits{idle: time.Minute, perLogin: 2})
	first := idleClient(t, path)
	idleClient(t, path)

	if _, err := Wake(context.Background(), path); status.Code(err) != codes.Unavailable {
		t.Fatalf("err = %v over the cap, want Unavailable", err)
	}
	if got := w.calls(); len(got) != 0 {
		t.Errorf("woken owners = %v over the cap, want none", got)
	}

	_ = first.Close()
	var err error
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if _, err = Wake(context.Background(), path); err == nil {
			return
		}
	}
	t.Errorf("still refused after a connection closed: %v", err)
}

// One login at its cap does not take slots from another.
func TestConnSlots_ArePerUID(t *testing.T) {
	s := connSlots{max: 1, open: map[uint32]int{}}
	if !s.acquire(1) || s.acquire(1) {
		t.Error("uid 1: want one slot")
	}
	if !s.acquire(2) {
		t.Error("uid 2 was refused because of uid 1")
	}
	s.release(1)
	if !s.acquire(1) {
		t.Error("uid 1: slot not returned")
	}
}

func TestDefaultLimitsAreSet(t *testing.T) {
	if defaultLimits.idle <= 0 || defaultLimits.idle > time.Minute || defaultLimits.perLogin <= 0 {
		t.Errorf("defaultLimits = %+v", defaultLimits)
	}
}
