package waf

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"syscall"
	"time"
)

// Heartbeat is where the process says it is alive. The value is a
// CLOCK_MONOTONIC time in nanoseconds, comparable with bpf_ktime_get_ns; 0 means
// stopped. The reader treats a value older than a few intervals as down, so a
// crashed or hung process needs nobody to report it.
type Heartbeat interface {
	Beat(monotonicNanos uint64) error
}

// minHealthTimeout is the least time a health check is given.
const minHealthTimeout = time.Second

// RunHeartbeat writes now() to hb every interval while healthy returns nil, and
// writes 0 when ctx ends.
func RunHeartbeat(ctx context.Context, hb Heartbeat, interval time.Duration, healthy func(context.Context) error, now func() uint64) {
	last := ""
	report := func(msg string) {
		if msg != last {
			log.Printf("[waf] heartbeat: %s", msg)
			last = msg
		}
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		hctx, cancel := context.WithTimeout(ctx, max(interval, minHealthTimeout))
		err := healthy(hctx)
		cancel()
		switch {
		case ctx.Err() != nil:
		case err != nil:
			report("withheld: " + err.Error())
		default:
			if err := hb.Beat(now()); err != nil {
				report("write failed: " + err.Error())
			} else {
				report("beating")
			}
		}
		select {
		case <-ctx.Done():
			if err := hb.Beat(0); err != nil {
				log.Printf("[waf] heartbeat: clear on shutdown: %v", err)
			}
			return
		case <-tick.C:
		}
	}
}

// CheckHealth reports whether the proxy at listenAddr can do its job: it has a
// steer set, and its accept loop closes a connection that is not in it.
func (s *Server) CheckHealth(ctx context.Context, listenAddr string) error {
	if s.steer.Load() == nil {
		return errors.New("no steer set loaded yet")
	}
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return fmt.Errorf("listen address %q: %w", listenAddr, err)
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return fmt.Errorf("probe: %w", err)
	}
	defer func() { _ = c.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = c.SetReadDeadline(deadline)
	}
	switch _, err := c.Read(make([]byte, 1)); {
	case errors.Is(err, io.EOF), errors.Is(err, syscall.ECONNRESET):
		return nil
	case err != nil:
		return fmt.Errorf("probe was not closed: %w", err)
	}
	return errors.New("probe got an answer")
}
