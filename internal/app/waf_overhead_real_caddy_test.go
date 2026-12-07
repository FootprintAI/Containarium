//go:build waf_real_caddy

// What the ingress WAF costs (#662 S6), measured through real Caddy binaries
// over TLS. It records; it does not gate on timing, because shared runners are
// too noisy for that. It does fail when what it measures is not what it says:
// a "flagged" route without the WAF, or a request that did not succeed.
//
// Same binaries as waf_real_caddy_test.go. WAF_OVERHEAD_OUT names a file the
// Markdown report is appended to.

package app

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/caddytest"
)

const (
	plainHost   = "plain.waf.test"  // never opted in
	detectHost  = "detect.waf.test" // opted in, detect
	blockHost   = "block.waf.test"  // opted in, block
	overheadFmt = "| %s | %s | %d | %s | %s | %s | %s |\n"
	tableHeader = "| request | route | n | p50 ms | p99 ms | p50 by round, ms | Caddy CPU ms/req |\n|---|---|---|---|---|---|---|\n"
)

// overheadTarget is one route on one Caddy, with its own kept-alive client.
type overheadTarget struct {
	name   string
	host   string
	pid    int
	client *http.Client
}

func newOverheadTarget(name, host string, c *caddytest.Caddy) *overheadTarget {
	addr := c.TLSAddr
	return &overheadTarget{name: name, host: host, pid: c.PID, client: &http.Client{
		Timeout: 2 * time.Minute,
		Transport: &http.Transport{
			DialTLSContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				// The certificate comes from this Caddy's own throwaway CA.
				d := &tls.Dialer{Config: &tls.Config{ServerName: host, InsecureSkipVerify: true}} // #nosec G402 -- test client for a throwaway local CA
				return d.DialContext(ctx, network, addr)
			},
			MaxIdleConnsPerHost: 64,
		},
	}}
}

type payload struct {
	name, contentType, body string
}

// do sends one request and returns how long the whole exchange took.
func (o *overheadTarget) do(p payload) (time.Duration, int, error) {
	method, body := http.MethodGet, io.Reader(nil)
	if p.contentType != "" {
		method, body = http.MethodPost, strings.NewReader(p.body)
	}
	req, err := http.NewRequest(method, "https://"+o.host+"/", body)
	if err != nil {
		return 0, 0, err
	}
	req.Header.Set("User-Agent", "waf-overhead")
	req.Header.Set("Accept", "*/*")
	if p.contentType != "" {
		req.Header.Set("Content-Type", p.contentType)
	}
	start := time.Now()
	resp, err := o.client.Do(req)
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		return 0, 0, err
	}
	return time.Since(start), resp.StatusCode, nil
}

// cpuTime is the CPU a process has used, from /proc (100 ticks a second).
func cpuTime(t *testing.T, pid int) time.Duration {
	t.Helper()
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		t.Fatalf("read process stat: %v", err)
	}
	// The command name may contain spaces; the fields after it do not.
	fields := strings.Fields(string(raw[bytes.LastIndexByte(raw, ')')+1:]))
	var ticks int64
	for _, f := range fields[11:13] { // utime, stime
		n, err := strconv.ParseInt(f, 10, 64)
		if err != nil {
			t.Fatalf("parse process stat: %v", err)
		}
		ticks += n
	}
	return time.Duration(ticks) * 10 * time.Millisecond
}

type samples struct {
	all    []time.Duration
	rounds []time.Duration // p50 of each round
	cpu    time.Duration
}

func quantile(d []time.Duration, q float64) time.Duration {
	s := slices.Clone(d)
	slices.Sort(s)
	return s[min(len(s)-1, int(q*float64(len(s))))]
}

func ms(d time.Duration) string { return fmt.Sprintf("%.2f", float64(d)/float64(time.Millisecond)) }

// measure sends one request at a time, going round the targets so that a slow
// spell on the runner falls on all of them.
func measure(t *testing.T, p payload, targets []*overheadTarget, rounds, perRound int) []samples {
	t.Helper()
	out := make([]samples, len(targets))
	send := func(o *overheadTarget) time.Duration {
		d, status, err := o.do(p)
		if err != nil || status != http.StatusOK {
			t.Fatalf("%s to %s: status %d, %v", p.name, o.name, status, err)
		}
		return d
	}
	for _, o := range targets {
		for range min(perRound, 20) {
			send(o)
		}
	}
	for r := range rounds {
		for j := range targets {
			i := (j + r) % len(targets) // no target is always first
			before := cpuTime(t, targets[i].pid)
			round := make([]time.Duration, perRound)
			for n := range round {
				round[n] = send(targets[i])
			}
			out[i].cpu += cpuTime(t, targets[i].pid) - before
			out[i].all = append(out[i].all, round...)
			out[i].rounds = append(out[i].rounds, quantile(round, 0.5))
		}
	}
	return out
}

func report(b *strings.Builder, p payload, targets []*overheadTarget, got []samples) {
	for i, s := range got {
		fmt.Fprintf(b, overheadFmt, p.name, targets[i].name, len(s.all), ms(quantile(s.all, 0.5)), ms(quantile(s.all, 0.99)),
			ms(slices.Min(s.rounds))+" to "+ms(slices.Max(s.rounds)), ms(s.cpu/time.Duration(len(s.all))))
	}
}

// load sends p from workers until stop is closed, and returns how many requests
// succeeded.
func load(o *overheadTarget, p payload, workers int, stop <-chan struct{}) (done *atomic.Int64, failed *atomic.Int64, wait func()) {
	done, failed = &atomic.Int64{}, &atomic.Int64{}
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if _, status, err := o.do(p); err != nil || status != http.StatusOK {
					failed.Add(1)
				} else {
					done.Add(1)
				}
			}
		}()
	}
	return done, failed, wg.Wait
}

// fill returns n bytes of unit repeated.
func fill(unit string, n int) string { return strings.Repeat(unit, n/len(unit)+1)[:n] }

func jsonString(name string, size int, unit string) payload {
	const head, tail = `{"a":"`, `"}`
	return payload{name, "application/json", head + fill(unit, size-len(head)-len(tail)) + tail}
}

func overheadPayloads() (small, large []payload) {
	r := rand.New(rand.NewPCG(1, 2))
	random := make([]byte, 100<<10)
	for i := range random {
		random[i] = byte(r.UintN(256))
	}
	prose := "the quick brown fox jumps over the lazy dog and keeps running "
	var fields strings.Builder
	fields.WriteString("{")
	for i := 0; fields.Len() < maxInspectedBody-300; i++ {
		fmt.Fprintf(&fields, `"field%d":%q,`, i, fill(prose, 240))
	}
	fields.WriteString(`"end":"x"}`)

	small = []payload{
		{name: "GET, no body"},
		jsonString("POST JSON 1 KiB", 1<<10, prose),
	}
	large = []payload{
		jsonString("POST JSON 16 KiB, one string of words", 16<<10, prose),
		jsonString("POST JSON 64 KiB, one string of words", 64<<10, prose),
		jsonString("POST JSON 128 KiB, one string of words", maxInspectedBody, prose),
		{"POST JSON 128 KiB, about 500 fields", "application/json", fields.String()},
		jsonString("POST JSON 128 KiB, base64 data", maxInspectedBody, base64.StdEncoding.EncodeToString(random)),
		{"POST form 128 KiB, one value of words", "application/x-www-form-urlencoded", "a=" + fill("quick+brown+fox+", maxInspectedBody-2)},
		jsonString("POST JSON 1 MiB (past the limit)", 1<<20, prose),
	}
	return small, large
}

func runnerDescription() string {
	cpu := "unknown CPU"
	if raw, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if name, ok := strings.CutPrefix(line, "model name"); ok {
				cpu = strings.TrimSpace(strings.TrimLeft(name, " \t:"))
				break
			}
		}
	}
	kernel, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	return fmt.Sprintf("%d vCPU, %s, kernel %s, %s %s, image %s %s", runtime.NumCPU(), cpu, strings.TrimSpace(string(kernel)),
		runtime.GOOS, runtime.GOARCH, os.Getenv("ImageOS"), os.Getenv("ImageVersion"))
}

func TestWAFOverheadRealCaddy(t *testing.T) {
	ip, port, _ := caddytest.Backend(t)

	// Two identical stock instances: how far apart they come out is the noise.
	stockA := caddytest.Start(t, "STOCK_CADDY_BIN", plainHost)
	stockB := caddytest.Start(t, "STOCK_CADDY_BIN", plainHost)
	// The release asset with no tenant opted in, and with two opted in.
	idle := caddytest.Start(t, "WAF_CADDY_BIN", plainHost)
	armed := caddytest.Start(t, "WAF_CADDY_BIN", plainHost, detectHost, blockHost)

	program := func(c *caddytest.Caddy, src IngressWAFSource, hosts ...string) {
		t.Helper()
		p := NewProxyManager(c.AdminURL, "waf.test").OfferWAF()
		if src != nil {
			p.SetIngressWAFSource(src)
		}
		for _, h := range hosts {
			if err := p.AddRoute(h, ip, port); err != nil {
				t.Fatalf("add %s: %v", h, err)
			}
		}
	}
	program(stockA, nil, plainHost)
	program(stockB, nil, plainHost)
	program(idle, &staticWAF{def: RouteWAF{Tenant: "beta"}}, plainHost)
	program(armed, &staticWAF{def: RouteWAF{Tenant: "beta"}, hosts: map[string]RouteWAF{
		detectHost: {Tenant: "acme", Policy: &IngressWAFPolicy{}},
		blockHost:  {Tenant: "acme2", Policy: &IngressWAFPolicy{Block: true}},
	}}, plainHost, detectHost, blockHost)

	// What is measured is what it says it is: the flagged routes carry the WAF
	// and the plain one does not.
	probe := func(host string, status int) {
		t.Helper()
		if got := armed.Send(t, host, caddytest.Log4Shell(t, host)); got != status {
			t.Fatalf("Log4Shell to %s: status %d, want %d", host, got, status)
		}
	}
	probe(plainHost, http.StatusOK)
	if strings.Contains(armed.Logs(), "944150") {
		t.Fatal("the unflagged route was inspected")
	}
	probe(detectHost, http.StatusOK)
	waitForRule(t, armed, "detect route", 0)
	probe(blockHost, http.StatusForbidden)

	unflagged := []*overheadTarget{
		newOverheadTarget("stock Caddy A", plainHost, stockA),
		newOverheadTarget("stock Caddy B", plainHost, stockB),
		newOverheadTarget("release asset, no tenant opted in", plainHost, idle),
		newOverheadTarget("release asset, unflagged route beside flagged ones", plainHost, armed),
	}
	detect := newOverheadTarget("flagged, detect", detectHost, armed)
	block := newOverheadTarget("flagged, block", blockHost, armed)
	flagged := []*overheadTarget{unflagged[0], detect, block}

	small, large := overheadPayloads()
	var out strings.Builder
	fmt.Fprintf(&out, "## Ingress WAF overhead\n\nRunner: %s\n", runnerDescription())

	out.WriteString("\n### Non-flagged traffic (one request at a time, kept-alive TLS)\n\n" + tableHeader)
	for _, p := range small {
		report(&out, p, unflagged, measure(t, p, unflagged, 10, 300))
	}
	// A large body on an unflagged route is where an accidental engine would show.
	big := large[2]
	report(&out, big, unflagged, measure(t, big, unflagged, 5, 40))

	out.WriteString("\n### Flagged traffic (one request at a time)\n\n" + tableHeader)
	for _, p := range small {
		report(&out, p, flagged, measure(t, p, flagged, 10, 100))
	}
	for _, p := range large {
		report(&out, p, flagged, measure(t, p, flagged, 4, 6))
	}

	// Throughput of small requests, 32 at once, one target at a time.
	const workers, window = 32, 5 * time.Second
	out.WriteString("\n### Throughput, GET, 32 concurrent connections, 5 s per run, 3 runs\n\n| route | requests/s by run | Caddy CPU ms/req |\n|---|---|---|\n")
	targets := append(slices.Clone(unflagged), detect, block)
	rates := make([][]string, len(targets))
	cpu := make([]time.Duration, len(targets))
	counts := make([]int64, len(targets))
	for range 3 {
		for i, o := range targets {
			stop := make(chan struct{})
			before, start := cpuTime(t, o.pid), time.Now()
			done, failed, wait := load(o, small[0], workers, stop)
			time.Sleep(window)
			close(stop)
			wait()
			elapsed := time.Since(start)
			if failed.Load() > 0 || done.Load() == 0 {
				t.Fatalf("throughput on %s: %d ok, %d failed", o.name, done.Load(), failed.Load())
			}
			cpu[i] += cpuTime(t, o.pid) - before
			counts[i] += done.Load()
			rates[i] = append(rates[i], fmt.Sprintf("%.0f", float64(done.Load())/elapsed.Seconds()))
		}
	}
	for i, o := range targets {
		fmt.Fprintf(&out, "| %s | %s | %.3f |\n", o.name, strings.Join(rates[i], ", "),
			float64(cpu[i])/float64(counts[i])/float64(time.Millisecond))
	}

	// What one tenant's expensive requests do to a route that did not opt in, on
	// the same Caddy.
	out.WriteString("\n### Unflagged route while the same Caddy inspects 128 KiB bodies\n\n" +
		"| concurrent 128 KiB uploads to the block route | n | unflagged GET p50 ms | p99 ms | uploads/s |\n|---|---|---|---|---|\n")
	neighbor := unflagged[3]
	for _, uploads := range []int{0, 1, runtime.NumCPU(), 4 * runtime.NumCPU()} {
		stop := make(chan struct{})
		done, failed, wait := load(block, big, uploads, stop)
		if uploads > 0 {
			time.Sleep(2 * time.Second) // let every worker be mid-inspection
		}
		before, start := done.Load(), time.Now()
		var got []time.Duration
		for time.Since(start) < 15*time.Second {
			d, status, err := neighbor.do(small[0])
			if err != nil || status != http.StatusOK {
				t.Fatalf("neighbor under load: status %d, %v", status, err)
			}
			got = append(got, d)
			time.Sleep(10 * time.Millisecond)
		}
		rate := float64(done.Load()-before) / time.Since(start).Seconds()
		close(stop)
		wait()
		if failed.Load() > 0 {
			t.Fatalf("%d uploads failed", failed.Load())
		}
		fmt.Fprintf(&out, "| %d | %d | %s | %s | %.1f |\n", uploads, len(got), ms(quantile(got, 0.5)), ms(quantile(got, 0.99)), rate)
	}

	fmt.Fprintf(&out, "\nCaddy resident memory at the end: stock %d MiB, asset with no tenant %d MiB, asset with two flagged routes %d MiB.\n",
		residentKB(t, stockA.PID)/1024, residentKB(t, idle.PID)/1024, residentKB(t, armed.PID)/1024)

	t.Log("\n" + out.String())
	if path := os.Getenv("WAF_OVERHEAD_OUT"); path != "" {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 -- path chosen by the CI job
		if err != nil {
			t.Fatalf("open report: %v", err)
		}
		defer func() { _ = f.Close() }()
		if _, err := f.WriteString(out.String()); err != nil {
			t.Fatalf("write report: %v", err)
		}
	}
}
