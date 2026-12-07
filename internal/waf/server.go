package waf

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Default timeouts of a Server.
const (
	// DefaultPeekTimeout is how long a client may stay silent before the
	// destination is asked whether it speaks first.
	DefaultPeekTimeout = 2 * time.Second
	// DefaultHeaderTimeout bounds receiving a request line and headers.
	DefaultHeaderTimeout = 10 * time.Second
	// DefaultIdleTimeout closes a connection with no request in progress.
	DefaultIdleTimeout = 10 * time.Minute
	defaultDialTimeout = 10 * time.Second
)

// Server is the transparent inspecting proxy. Set the exported fields before
// Serve; zero values take the defaults.
type Server struct {
	// OrigDst returns the destination a connection was steered from. With an
	// IP_TRANSPARENT listener that is the socket's local address, the default.
	OrigDst func(net.Conn) netip.AddrPort
	// Dial connects to a destination. The process's own connections leave
	// through the output path, so they are not steered back to it.
	Dial func(ctx context.Context, addr string) (net.Conn, error)
	// OnEvent receives every rejected or detected request.
	OnEvent func(Event)

	PeekTimeout   time.Duration
	HeaderTimeout time.Duration
	IdleTimeout   time.Duration

	steer atomic.Pointer[SteerSet]
	// reread loads the steer set file now if it was replaced; set while
	// WatchSteerFile runs.
	reread  atomic.Pointer[func()]
	engines engineCache
	stats   counters
	// listenPort tells a health probe from a refused connection.
	listenPort atomic.Uint32

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
}

// SetSteerSet loads the rules the set needs and installs it. On a rule-loading
// error the set is still installed: the tenants concerned get their failure
// mode.
func (s *Server) SetSteerSet(set *SteerSet) error {
	err := s.engines.load(set)
	s.steer.Store(set)
	return err
}

// Stats returns the counters.
func (s *Server) Stats() Stats { return s.stats.snapshot() }

func orDefault(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return def
}

func (s *Server) peekTimeout() time.Duration { return orDefault(s.PeekTimeout, DefaultPeekTimeout) }
func (s *Server) headerTimeout() time.Duration {
	return orDefault(s.HeaderTimeout, DefaultHeaderTimeout)
}
func (s *Server) idleTimeout() time.Duration { return orDefault(s.IdleTimeout, DefaultIdleTimeout) }

func (s *Server) dial(ctx context.Context, addr string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, defaultDialTimeout)
	defer cancel()
	if s.Dial != nil {
		return s.Dial(ctx, addr)
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", addr)
}

func addrPort(a net.Addr) netip.AddrPort {
	ta, ok := a.(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}
	}
	ap := ta.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

// steered is a connection that was accepted for a destination in the steer set.
// Reads replay the bytes consumed while classifying it.
type steered struct {
	net.Conn
	r        io.Reader
	src, dst netip.AddrPort
	// tenant owned dst when the connection was accepted.
	tenant string
}

func (c *steered) Read(p []byte) (int, error) { return c.r.Read(p) }

// CloseWrite keeps half-close working through the wrapper.
func (c *steered) CloseWrite() error { return closeWrite(c.Conn) }

func closeWrite(c net.Conn) error {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// handoff is the listener the HTTP server reads classified connections from.
type handoff struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
	addr  net.Addr
}

func (h *handoff) Accept() (net.Conn, error) {
	select {
	case c := <-h.conns:
		return c, nil
	case <-h.done:
		return nil, net.ErrClosed
	}
}

func (h *handoff) Close() error {
	h.once.Do(func() { close(h.done) })
	return nil
}

func (h *handoff) Addr() net.Addr { return h.addr }

// track remembers a connection so shutdown can close it; the returned func
// closes and forgets it. It reports false when the server is shutting down.
func (s *Server) track(c net.Conn) (func(), bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		_ = c.Close()
		return func() {}, false
	}
	s.conns[c] = struct{}{}
	return func() {
		_ = c.Close()
		s.mu.Lock()
		delete(s.conns, c)
		s.mu.Unlock()
	}, true
}

// Serve accepts from ln until ctx is done, then closes every connection.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	s.mu.Lock()
	s.conns, s.closed = map[net.Conn]struct{}{}, false
	s.mu.Unlock()
	s.listenPort.Store(uint32(addrPort(ln.Addr()).Port()))

	hl := &handoff{conns: make(chan net.Conn), done: make(chan struct{}), addr: ln.Addr()}
	httpSrv := s.httpServer(ctx)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = httpSrv.Serve(hl) // returns when closed below
	}()

	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	var err error
	for {
		var c net.Conn
		if c, err = ln.Accept(); err != nil {
			var ne net.Error
			if ctx.Err() == nil && errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			break
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.handle(ctx, c, hl)
		}()
	}

	_ = ln.Close()
	_ = httpSrv.Close()
	_ = hl.Close()
	s.mu.Lock()
	s.closed = true
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	wg.Wait()
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// handle decides what one accepted connection is, then hands it to the HTTP
// server, tunnels it or closes it.
func (s *Server) handle(ctx context.Context, c net.Conn, hl *handoff) {
	src, dst := addrPort(c.RemoteAddr()), addrPort(c.LocalAddr())
	if s.OrigDst != nil {
		dst = s.OrigDst(c)
	}
	probe := dst.Addr().IsLoopback() && uint32(dst.Port()) == s.listenPort.Load()
	t, ok := s.steer.Load().accepts(src.Addr(), dst)
	if !ok && !probe {
		// The daemon writes the file before it steers a new box, which can be
		// before the next tick reads it.
		if load := s.reread.Load(); load != nil {
			(*load)()
			t, ok = s.steer.Load().accepts(src.Addr(), dst)
		}
	}
	if !ok {
		s.stats.add(func(st *Stats) {
			if probe {
				st.Probes++
			} else {
				st.Refused++
			}
		})
		_ = c.Close()
		return
	}
	s.stats.add(func(st *Stats) { st.Accepted++ })

	done, ok := s.track(c)
	if !ok {
		return
	}
	handedOff := false
	defer func() {
		if !handedOff {
			done()
		}
	}()

	first, upstream, kind := s.peek(ctx, c, dst, t)
	if upstream != nil {
		defer func() { _ = upstream.Close() }()
	}
	switch kind {
	case peekHTTP:
		sc := &steered{Conn: c, r: io.MultiReader(newBytesReader(first), c), src: src, dst: dst, tenant: t.name}
		select {
		case hl.conns <- &untracking{steered: sc, done: done}:
			handedOff = true
		case <-hl.done:
		}
	case peekHTTP2:
		s.stats.add(func(st *Stats) { st.HTTP2Passthrough++ })
		s.tunnel(ctx, c, upstream, dst, first, nil)
	case peekOther:
		if t.failClosed {
			s.stats.add(func(st *Stats) { st.NonHTTPClosed++ })
			return
		}
		s.stats.add(func(st *Stats) { st.NonHTTPPassthrough++ })
		s.tunnel(ctx, c, upstream, dst, first, nil)
	}
}

// untracking forgets the connection when the HTTP server closes it.
type untracking struct {
	*steered
	done func()
	once sync.Once
}

func (u *untracking) Close() error {
	u.once.Do(u.done)
	return nil
}
