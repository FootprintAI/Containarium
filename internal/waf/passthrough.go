package waf

import (
	"bytes"
	"context"
	"io"
	"log"
	"net"
	"net/netip"
	"sync"
	"time"
)

type peekResult int

const (
	peekDone  peekResult = iota // nothing left to do: close
	peekHTTP                    // hand to the HTTP server
	peekHTTP2                   // tunnel
	peekOther                   // tunnel or close, per failure mode
)

func newBytesReader(b []byte) io.Reader { return bytes.NewReader(b) }

type readResult struct {
	data []byte
	err  error
}

func readOnce(c net.Conn) <-chan readResult {
	ch := make(chan readResult, 1)
	go func() {
		buf := make([]byte, 4096)
		n, err := c.Read(buf)
		ch <- readResult{data: buf[:n], err: err}
	}()
	return ch
}

// interrupt makes a pending read on c return, and waits for it.
func interrupt(c net.Conn, pending <-chan readResult) readResult {
	_ = c.SetReadDeadline(time.Unix(1, 0))
	r := <-pending
	_ = c.SetReadDeadline(time.Time{})
	return r
}

// peek reads until the connection can be classified. first holds the bytes
// consumed; upstream is set when the destination was already dialled.
//
// A client that stays silent is not passed through on that account, or waiting
// would be a way around the rules: the destination is dialled, and only if it
// speaks first is the connection treated as a server-speaks-first protocol.
func (s *Server) peek(ctx context.Context, c net.Conn, dst netip.AddrPort, t *tenant) (first []byte, upstream net.Conn, res peekResult) {
	buf := make([]byte, 4096)
	_ = c.SetReadDeadline(time.Now().Add(s.peekTimeout()))
	n, err := c.Read(buf)
	_ = c.SetReadDeadline(time.Time{})
	first = append(first, buf[:n]...)

	if n == 0 {
		var ne net.Error
		if err == nil || !asTimeout(err, &ne) {
			return nil, nil, peekDone
		}
		var speaks []byte
		first, upstream, speaks = s.awaitEitherSide(ctx, c, dst)
		if speaks != nil {
			// An HTTP server saying something unasked is giving up on the
			// connection, not greeting.
			if t.failClosed || bytes.HasPrefix(speaks, []byte("HTTP/")) {
				if t.failClosed {
					s.stats.add(func(st *Stats) { st.NonHTTPClosed++ })
				}
				return nil, upstream, peekDone
			}
			s.stats.add(func(st *Stats) { st.ServerFirstPassthrough++ })
			s.tunnel(ctx, c, upstream, dst, first, speaks)
			return nil, upstream, peekDone
		}
		if len(first) == 0 {
			return nil, upstream, peekDone
		}
	}

	_ = c.SetReadDeadline(time.Now().Add(s.headerTimeout()))
	defer func() { _ = c.SetReadDeadline(time.Time{}) }()
	for {
		switch classify(first) {
		case protocolHTTP1:
			return first, upstream, peekHTTP
		case protocolHTTP2:
			return first, upstream, peekHTTP2
		case protocolOther:
			return first, upstream, peekOther
		}
		n, err := c.Read(buf)
		first = append(first, buf[:n]...)
		if err != nil && n == 0 {
			var ne net.Error
			if err == io.EOF {
				return first, upstream, peekOther
			}
			if asTimeout(err, &ne) {
				s.stats.add(func(st *Stats) { st.Undecided++ })
			}
			return nil, upstream, peekDone
		}
	}
}

// awaitEitherSide waits for the first bytes of a connection whose client has
// said nothing yet. speaks is what the destination sent first, or nil.
func (s *Server) awaitEitherSide(ctx context.Context, c net.Conn, dst netip.AddrPort) (client []byte, upstream net.Conn, speaks []byte) {
	_ = c.SetReadDeadline(time.Now().Add(s.idleTimeout()))
	upstream, err := s.dial(ctx, dst.String())
	if err != nil {
		upstream = nil
	}
	fromClient := readOnce(c)
	var fromUpstream <-chan readResult
	if upstream != nil {
		fromUpstream = readOnce(upstream)
	}
	for {
		select {
		case r := <-fromClient:
			_ = c.SetReadDeadline(time.Time{})
			if fromUpstream != nil {
				if u := interrupt(upstream, fromUpstream); len(u.data) > 0 {
					return r.data, upstream, u.data
				}
			}
			return r.data, upstream, nil
		case u := <-fromUpstream:
			if len(u.data) > 0 {
				return interrupt(c, fromClient).data, upstream, u.data
			}
			// The destination closed an idle connection; dial again later.
			_ = upstream.Close()
			upstream, fromUpstream = nil, nil
		}
	}
}

// tunnel copies bytes both ways. toUpstream and toClient were already read.
func (s *Server) tunnel(ctx context.Context, client, upstream net.Conn, dst netip.AddrPort, toUpstream, toClient []byte) {
	if upstream == nil {
		var err error
		if upstream, err = s.dial(ctx, dst.String()); err != nil {
			s.stats.add(func(st *Stats) { st.UpstreamErrors++ })
			log.Printf("[waf] dial %s: %v", dst, err)
			return
		}
	}
	done, ok := s.track(upstream)
	if !ok {
		return
	}
	defer done()
	var wg sync.WaitGroup
	wg.Add(2)
	pipe := func(dst, src net.Conn, already []byte) {
		defer wg.Done()
		if len(already) > 0 {
			if _, err := dst.Write(already); err != nil {
				_ = src.Close()
				return
			}
		}
		_, _ = io.Copy(dst, src)
		_ = closeWrite(dst) // pass the EOF on; the other direction may go on
	}
	go pipe(upstream, client, toUpstream)
	go pipe(client, upstream, toClient)
	wg.Wait()
}
