//go:build !windows

package boxwake

import (
	"log"
	"net"
	"sync"
	"time"
)

// limits bound what a login can hold open on the socket, which every login
// on the host can reach.
type limits struct {
	idle     time.Duration // a connection with no call in progress is closed after this
	perLogin int           // connections one login may have open at once
}

// A wake uses one short connection per SSH session, so 32 leaves room for a
// tool that opens many sessions at once on a stopped box.
var defaultLimits = limits{idle: 10 * time.Second, perLogin: 32}

// connSlots counts open connections per uid.
type connSlots struct {
	max  int
	mu   sync.Mutex
	open map[uint32]int
}

func (s *connSlots) acquire(uid uint32) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.open[uid] >= s.max {
		return false
	}
	s.open[uid]++
	return true
}

func (s *connSlots) release(uid uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.open[uid]--; s.open[uid] <= 0 {
		delete(s.open, uid)
	}
}

// limitListener identifies each caller as it connects and closes connections
// over the login's cap before the server spends anything on them.
type limitListener struct {
	*net.UnixListener
	slots *connSlots
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			return nil, err
		}
		uid, err := peerUID(c)
		if err != nil {
			log.Printf("[wake] refused a connection: read peer credentials: %v", err)
			_ = c.Close()
			continue
		}
		// Not logged: a login that keeps connecting would fill the log.
		if !l.slots.acquire(uid) {
			_ = c.Close()
			continue
		}
		return &callerConn{UnixConn: c, uid: uid, release: sync.OnceFunc(func() { l.slots.release(uid) })}, nil
	}
}

// callerConn is a connection whose caller is known. It gives its slot back
// when closed.
type callerConn struct {
	*net.UnixConn
	uid     uint32
	release func()
}

func (c *callerConn) Close() error {
	defer c.release()
	return c.UnixConn.Close()
}
