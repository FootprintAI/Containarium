//go:build !windows && !containarium_client

package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/footprintai/containarium/internal/netbpf"
	"github.com/footprintai/containarium/internal/waf"
)

const (
	defaultWafListen   = ":15001"
	defaultWafSteerSet = "/run/containarium/waf/steer-set.json"
	wafStatsInterval   = time.Minute
)

type wafServeOptions struct {
	listen            string
	steerSet          string
	heartbeatPin      string
	heartbeatInterval time.Duration
	reloadInterval    time.Duration
}

type wafHeartbeat interface {
	waf.Heartbeat
	io.Closer
}

type wafServeDeps struct {
	listen        func(addr string) (net.Listener, error)
	openHeartbeat func(pin string) (wafHeartbeat, error)
	// events receives one JSON line per blocked or detected request, and the
	// counters.
	events io.Writer
}

func addWafServeCmd(root *cobra.Command) { root.AddCommand(newWafServeCmd()) }

func newWafServeCmd() *cobra.Command {
	opts := wafServeOptions{reloadInterval: time.Second}
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Run the in-host WAF process on this host",
		Long: `Run the in-host WAF process: a transparent proxy that inspects every HTTP
request of the connections steered to it with Coraza and the OWASP CRS, and
forwards them to their original destination. It runs on the host as its own
process, not inside the daemon, and needs CAP_NET_ADMIN (the transparent
listener) and CAP_BPF (the heartbeat map). It does not use --server.

It inspects only what the steer set file lists (a protojson WafSteerSet) and
refuses every other connection; until the file appears it refuses everything and
sends no heartbeat.

Nothing steers traffic to it yet, and the daemon does not write the steer set
yet: running it inspects no tenant traffic on its own.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if opts.heartbeatInterval <= 0 {
				return fmt.Errorf("--heartbeat-interval must be positive")
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return runWafServe(ctx, opts, wafServeDeps{
				listen: waf.NewTransparentListener,
				openHeartbeat: func(pin string) (wafHeartbeat, error) {
					return netbpf.OpenWAFHeartbeat(pin)
				},
				events: cmd.OutOrStdout(),
			})
		},
	}
	cmd.Flags().StringVar(&opts.listen, "listen", defaultWafListen, "Address of the transparent listener")
	cmd.Flags().StringVar(&opts.steerSet, "steer-set", defaultWafSteerSet, "File listing what to inspect (protojson WafSteerSet), reread when it changes")
	cmd.Flags().StringVar(&opts.heartbeatPin, "heartbeat-pin", netbpf.WAFHeartbeatPin, "bpffs path of the liveness map")
	cmd.Flags().DurationVar(&opts.heartbeatInterval, "heartbeat-interval", time.Second, "How often a healthy process beats")
	return cmd
}

// lineWriter keeps concurrent events on their own lines.
type lineWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lineWriter) line(s string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = fmt.Fprintln(l.w, s)
}

func runWafServe(ctx context.Context, opts wafServeOptions, deps wafServeDeps) error {
	// The datapath takes a missing heartbeat for a dead process, so a process
	// that cannot send one must not run as if it were serving.
	hb, err := deps.openHeartbeat(opts.heartbeatPin)
	if err != nil {
		return fmt.Errorf("open heartbeat: %w", err)
	}
	defer func() { _ = hb.Close() }()
	ln, err := deps.listen(opts.listen)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", opts.listen, err)
	}
	addr := ln.Addr().String()

	out := &lineWriter{w: deps.events}
	proxy := &waf.Server{OnEvent: func(e waf.Event) { out.line(e.JSON()) }}
	logStats := func(last waf.Stats) waf.Stats {
		now := proxy.Stats()
		now.Probes = 0 // one per heartbeat: not news
		if now != last {
			b, _ := json.Marshal(now) // counters cannot fail
			out.line(`{"waf_stats":` + string(b) + `}`)
		}
		return now
	}

	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	wg.Add(3)
	go func() {
		defer wg.Done()
		proxy.WatchSteerFile(ctx, opts.steerSet, opts.reloadInterval)
	}()
	go func() {
		defer wg.Done()
		healthy := func(ctx context.Context) error { return proxy.CheckHealth(ctx, addr) }
		waf.RunHeartbeat(ctx, hb, opts.heartbeatInterval, healthy, waf.MonotonicNanos)
	}()
	go func() {
		defer wg.Done()
		var last waf.Stats
		tick := time.NewTicker(wafStatsInterval)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				logStats(last)
				return
			case <-tick.C:
				last = logStats(last)
			}
		}
	}()

	log.Printf("[waf] listening on %s, steer set %q", addr, opts.steerSet)
	if err := proxy.Serve(ctx, ln); err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	return nil
}
