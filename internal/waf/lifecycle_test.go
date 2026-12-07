package waf

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

type fakeBeat struct {
	mu    sync.Mutex
	beats []uint64
}

func (f *fakeBeat) Beat(v uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.beats = append(f.beats, v)
	return nil
}

func (f *fakeBeat) all() []uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]uint64(nil), f.beats...)
}

// The kernel treats a stale timestamp as "the WAF is down", so a beat must mean
// "healthy just now", and a clean stop must say "down" at once.
func TestHeartbeatBeatsOnlyWhileHealthy(t *testing.T) {
	hb := &fakeBeat{}
	var (
		mu    sync.Mutex
		bad   error
		clock uint64
	)
	healthy := func(context.Context) error {
		mu.Lock()
		defer mu.Unlock()
		return bad
	}
	now := func() uint64 {
		mu.Lock()
		defer mu.Unlock()
		clock++
		return clock
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		RunHeartbeat(ctx, hb, 5*time.Millisecond, healthy, now)
	}()
	eventually(t, "beats while healthy", func() bool { return len(hb.all()) >= 3 })

	mu.Lock()
	bad = errors.New("hung")
	mu.Unlock()
	time.Sleep(30 * time.Millisecond)
	n := len(hb.all())
	time.Sleep(50 * time.Millisecond)
	if got := len(hb.all()); got != n {
		t.Fatalf("%d beats while unhealthy", got-n)
	}

	cancel()
	<-done
	all := hb.all()
	if all[len(all)-1] != 0 {
		t.Fatalf("last value written on shutdown = %d, want 0", all[len(all)-1])
	}
}

func TestCheckHealth(t *testing.T) {
	h, _ := startHTTP(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// A real probe arrives with its own loopback address as the destination,
	// which is never in the steer set.
	h.unsteered.Store(true)
	if err := h.proxy.CheckHealth(ctx, h.addr); err != nil {
		t.Fatalf("healthy proxy: %v", err)
	}
	if s := h.proxy.Stats(); s.Refused != 0 {
		t.Fatalf("the probe is counted as a refused connection: %+v", s)
	}

	// Nothing accepting: unhealthy.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	short, cancel2 := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel2()
	if err := h.proxy.CheckHealth(short, ln.Addr().String()); err == nil {
		t.Fatal("a listener nobody accepts from reads as healthy")
	}

	// Never told what to inspect: unhealthy, so nothing is steered to it.
	empty := &Server{}
	if err := empty.CheckHealth(ctx, h.addr); err == nil {
		t.Fatal("a proxy without a steer set reads as healthy")
	}
}

func TestWatchSteerFileKeepsTheLastGoodSet(t *testing.T) {
	path := filepath.Join(t.TempDir(), "steer-set.json")
	write := func(data string) {
		t.Helper()
		tmp := path + ".tmp"
		if err := os.WriteFile(tmp, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, path); err != nil {
			t.Fatal(err)
		}
	}
	p := &Server{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.WatchSteerFile(ctx, path, 5*time.Millisecond)
	}()
	defer func() { cancel(); <-done }()

	time.Sleep(20 * time.Millisecond)
	if p.steer.Load() != nil {
		t.Fatal("a set appeared from a missing file")
	}
	dst := []byte(`{"tenants":[{"policy":{"tenant":"a","mode":"WAF_MODE_DETECT","intraTenantPorts":[80]},"addresses":["192.0.2.1"]}]}`)
	write(string(dst))
	eventually(t, "set loaded", func() bool { return p.steer.Load() != nil })
	good := p.steer.Load()

	write(`{ broken`)
	time.Sleep(50 * time.Millisecond)
	if p.steer.Load() != good {
		t.Fatal("a broken file replaced the last good set")
	}
	write(`{}`)
	eventually(t, "empty set loaded", func() bool { return p.steer.Load() != good })
}

// The daemon writes the steer set before it starts steering a new box, so a
// connection the set in memory does not know is worth one reread of the file
// rather than a refusal until the next tick (#4093).
func TestANewBoxIsNotRefusedBetweenTwoReadsOfTheFile(t *testing.T) {
	rec := &recorder{}
	dst := serveHTTP(t, &http.Server{Handler: rec, ReadHeaderTimeout: time.Second})
	h := startProxy(t, dst, func(s *pb.WafSteerSet) { s.Tenants[0].Addresses = []string{"192.0.2.1"} })

	path := filepath.Join(t.TempDir(), "steer-set.json")
	write := func(address string) {
		t.Helper()
		data := fmt.Sprintf(`{"hostArmed":true,"tenants":[{"policy":{"tenant":"tenant-a","mode":"WAF_MODE_BLOCK","intraTenantPorts":[%d]},"addresses":[%q]}]}`, dst.Port(), address)
		if err := os.WriteFile(path+".tmp", []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+".tmp", path); err != nil {
			t.Fatal(err)
		}
	}
	write("192.0.2.1")
	before := h.proxy.steer.Load()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.proxy.WatchSteerFile(ctx, path, time.Hour)
	}()
	defer func() { cancel(); <-done }()
	eventually(t, "first read", func() bool { return h.proxy.steer.Load() != before })

	write(dst.Addr().String()) // the next tick is an hour away
	if got, _ := h.dial().do("GET", "/", "", ""); got != 200 {
		t.Fatalf("status %d, want 200", got)
	}
}

// Any box can make the proxy refuse connections, so a refusal must not read the
// whole file unless it was replaced (#4093). Rewritten here in place, with its
// size and time kept, only a read could tell.
func TestARefusalDoesNotReadAnUnchangedFile(t *testing.T) {
	dst := serveHTTP(t, &http.Server{Handler: &recorder{}, ReadHeaderTimeout: time.Second})
	h := startProxy(t, dst)
	path := filepath.Join(t.TempDir(), "steer-set.json")
	data := func(address string) []byte {
		return fmt.Appendf(nil, `{"hostArmed":true,"tenants":[{"policy":{"tenant":"tenant-a","mode":"WAF_MODE_BLOCK","intraTenantPorts":[%d]},"addresses":[%q]}]}`, dst.Port(), address)
	}
	if err := os.WriteFile(path, data("192.0.2.1"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := h.proxy.steer.Load()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.proxy.WatchSteerFile(ctx, path, time.Hour)
	}()
	defer func() { cancel(); <-done }()
	eventually(t, "first read", func() bool { return h.proxy.steer.Load() != before })

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(data(dst.Addr().String())) != int(info.Size()) {
		t.Fatal("the two contents differ in size")
	}
	if err := os.WriteFile(path, data(dst.Addr().String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if !h.dial().closedByPeer() {
		t.Fatal("the refusal read a file that had not been replaced")
	}
}
