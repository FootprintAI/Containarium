//go:build ebpf_load && waf_overhead && !containarium_client

// What the in-host WAF costs box to box (#4091, slice S10 of #662), over the
// topology of waf_datapath_load_test.go: the real enforcer and programs, and the
// real `containarium waf serve` process (WAF_OVERHEAD_SERVE_BIN). The load
// generator and the box servers are this test binary, run inside the boxes'
// namespaces. WAF_OVERHEAD_OUT names a file the Markdown report is appended to.
//
// It records; it does not gate on timing, because shared runners are too noisy
// for that. It does fail when what it measures is not what it says: unflagged
// traffic that was steered, flagged traffic that was not, or a request that did
// not succeed.
//
// It changes bridge, nftables and routing state: run it only on a throwaway
// host (.github/workflows/ebpf-load.yml), never on one that matters.
package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/events"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

const (
	wafoEnvRole = "WAF_OVERHEAD_ROLE"
	wafoEnvJob  = "WAF_OVERHEAD_JOB"
	wafoResult  = "RESULT "

	wafoRounds    = 5
	wafoBulkBytes = int64(1) << 30
	wafoBodyLimit = 128 << 10 // the WAF's inspection limit
)

// wafoJob is what the load generator in a box is asked to do.
type wafoJob struct {
	URL         string `json:"url"`
	Requests    int    `json:"requests"`
	Concurrency int    `json:"concurrency"`
	NewConn     bool   `json:"new_conn"`
	BodyBytes   int    `json:"body_bytes"` // 0 = GET
	// UntilClosed sends until stdin is closed, instead of Requests.
	UntilClosed bool `json:"until_closed"`
	// PaceMillis waits between requests, and Millis bounds the run.
	PaceMillis int `json:"pace_millis"`
	Millis     int `json:"millis"`
}

type wafoOutcome struct {
	Requests int     `json:"requests"`
	P50Ms    float64 `json:"p50_ms"`
	P99Ms    float64 `json:"p99_ms"`
	PerSec   float64 `json:"per_sec"`
	Bytes    int64   `json:"bytes"`
	Seconds  float64 `json:"seconds"`
	Peer     string  `json:"peer"` // the address the server saw
	Error    string  `json:"error"`
}

// TestWAFOverheadHelper is the process run inside a box; it does nothing when
// run as a test.
func TestWAFOverheadHelper(t *testing.T) {
	switch os.Getenv(wafoEnvRole) {
	case "serve":
		wafoServeBox(os.Getenv(wafoEnvJob))
	case "job":
		var job wafoJob
		out := wafoOutcome{}
		if err := json.Unmarshal([]byte(os.Getenv(wafoEnvJob)), &job); err != nil {
			out.Error = err.Error()
		} else {
			out = wafoRunJob(job)
		}
		b, _ := json.Marshal(out) // plain fields cannot fail
		fmt.Println(wafoResult + string(b))
		os.Exit(0)
	}
}

func wafoServeBox(ip string) {
	chunk := bytes.Repeat([]byte("x"), 256<<10)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer, _, _ := net.SplitHostPort(r.RemoteAddr)
		w.Header().Set("X-Peer", peer)
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			return
		}
		n, _ := strconv.ParseInt(r.URL.Query().Get("n"), 10, 64)
		if n <= 0 {
			_, _ = io.WriteString(w, "ok")
			return
		}
		w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
		for n > 0 {
			m, err := w.Write(chunk[:min(n, int64(len(chunk)))])
			if err != nil {
				return
			}
			n -= int64(m)
		}
	})
	var listeners []net.Listener
	for _, port := range []int{wafdPort, wafdOther} {
		ln, err := net.Listen("tcp4", net.JoinHostPort(ip, strconv.Itoa(port)))
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		listeners = append(listeners, ln)
	}
	fmt.Println("ready")
	srv := &http.Server{Handler: h, ReadHeaderTimeout: time.Minute}
	go func() { _ = srv.Serve(listeners[1]) }()
	_ = srv.Serve(listeners[0])
}

func wafoRunJob(job wafoJob) wafoOutcome {
	var out wafoOutcome
	workers := max(job.Concurrency, 1)
	client := &http.Client{Timeout: 3 * time.Minute, Transport: &http.Transport{
		DisableKeepAlives: job.NewConn, DisableCompression: true, MaxIdleConnsPerHost: workers,
	}}
	var body []byte
	if job.BodyBytes > 0 {
		const head, tail = `{"a":"`, `"}`
		const prose = "the quick brown fox jumps over the lazy dog and keeps running "
		n := job.BodyBytes - len(head) - len(tail)
		body = []byte(head + strings.Repeat(prose, n/len(prose)+1)[:n] + tail)
	}
	var mu sync.Mutex
	var latencies []time.Duration
	one := func() error {
		method, reader := http.MethodGet, io.Reader(nil)
		if body != nil {
			method, reader = http.MethodPost, bytes.NewReader(body)
		}
		req, err := http.NewRequest(method, job.URL, reader)
		if err != nil {
			return err
		}
		req.Host = "app.example.com" // a numeric Host would score on its own
		req.Header.Set("User-Agent", "waf-overhead")
		req.Header.Set("Accept", "*/*")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		start := time.Now()
		resp, err := client.Do(req) // #nosec G704 -- the URL comes from the test that started this process
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		n, err := io.Copy(io.Discard, resp.Body)
		if err != nil {
			return err
		}
		took := time.Since(start)
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("status %d", resp.StatusCode)
		}
		mu.Lock()
		defer mu.Unlock()
		if peer := resp.Header.Get("X-Peer"); out.Peer == "" {
			out.Peer = peer
		} else if peer != out.Peer {
			return fmt.Errorf("the server saw %s and %s", out.Peer, peer)
		}
		out.Bytes += n
		latencies = append(latencies, took)
		return nil
	}

	closed := make(chan struct{})
	if job.UntilClosed {
		go func() { _, _ = io.Copy(io.Discard, os.Stdin); close(closed) }()
	} else {
		// Warm up: ARP, and a kept-alive connection.
		for range min(job.Requests, 5) {
			if err := one(); err != nil {
				out.Error = err.Error()
				return out
			}
		}
		latencies, out.Bytes = nil, 0
	}

	start := time.Now()
	var next int
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				mu.Lock()
				next++
				stop := out.Error != "" ||
					(job.Requests > 0 && next > job.Requests) ||
					(job.Millis > 0 && time.Since(start) >= time.Duration(job.Millis)*time.Millisecond)
				mu.Unlock()
				select {
				case <-closed:
					stop = true
				default:
				}
				if stop {
					return
				}
				if err := one(); err != nil {
					mu.Lock()
					out.Error = err.Error()
					mu.Unlock()
					return
				}
				time.Sleep(time.Duration(job.PaceMillis) * time.Millisecond)
			}
		}()
	}
	wg.Wait()
	out.Seconds = time.Since(start).Seconds()
	out.Requests = len(latencies)
	if len(latencies) > 0 {
		slices.Sort(latencies)
		at := func(q float64) float64 {
			return float64(latencies[min(len(latencies)-1, int(q*float64(len(latencies))))]) / float64(time.Millisecond)
		}
		out.P50Ms, out.P99Ms = at(0.5), at(0.99)
		out.PerSec = float64(len(latencies)) / out.Seconds
	}
	return out
}

func wafoHelper(ctx context.Context, box, role, job string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "ip", "netns", "exec", wafdNS(box), os.Args[0], "-test.run=^TestWAFOverheadHelper$") // #nosec G204 G702 -- this test binary, in a namespace named by this file
	cmd.Env = append(os.Environ(), wafoEnvRole+"="+role, wafoEnvJob+"="+job)
	cmd.Stderr = os.Stderr
	return cmd
}

// wafoStart starts a job in a box; the returned function waits for its outcome,
// closing stdin first (which ends an UntilClosed job).
func wafoStart(t *testing.T, box string, job wafoJob) func() wafoOutcome {
	t.Helper()
	raw, err := json.Marshal(job)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	cmd := wafoHelper(ctx, box, "job", string(raw))
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return func() wafoOutcome {
		t.Helper()
		defer cancel()
		_ = in.Close()
		if err := cmd.Wait(); err != nil {
			t.Fatalf("job in %s: %v\n%s", box, err, stdout.String())
		}
		for _, line := range strings.Split(stdout.String(), "\n") {
			if rest, ok := strings.CutPrefix(line, wafoResult); ok {
				var out wafoOutcome
				if err := json.Unmarshal([]byte(rest), &out); err != nil {
					t.Fatal(err)
				}
				if out.Error != "" || out.Requests == 0 {
					t.Fatalf("job in %s (%s): %d requests, %s", box, job.URL, out.Requests, out.Error)
				}
				return out
			}
		}
		t.Fatalf("job in %s printed no result:\n%s", box, stdout.String())
		return wafoOutcome{}
	}
}

type wafoTarget struct {
	name, from, to string
	port           int
	flagged        bool // in the phases with steering on
}

func (g wafoTarget) url(query string) string {
	return "http://" + net.JoinHostPort(wafdSpec(g.to).ip, strconv.Itoa(g.port)) + "/" + query
}

var (
	wafoFlagged = wafoTarget{name: "flagged port, opted-in tenant", from: "a1", to: "a2", port: wafdPort, flagged: true}
	wafoSibling = wafoTarget{name: "other port, opted-in tenant", from: "a1", to: "a2", port: wafdOther}
	wafoOutside = wafoTarget{name: "tenant that did not opt in", from: "b1", to: "b2", port: wafdPort}
)

// wafoPhase is one state of the host. Each starts a fresh enforcer, so that
// "off" has no steering map, nft table or route, as on a host that never used
// the WAF.
type wafoPhase struct {
	name string
	mode pb.WafMode // alice's; unspecified = no WAF policy
}

var (
	wafoOffA   = wafoPhase{name: "off A"}
	wafoOffB   = wafoPhase{name: "off B"}
	wafoBlock  = wafoPhase{name: "on, block", mode: pb.WafMode_WAF_MODE_BLOCK}
	wafoDetect = wafoPhase{name: "on, detect", mode: pb.WafMode_WAF_MODE_DETECT}
)

func (p wafoPhase) on() bool { return p.mode != pb.WafMode_WAF_MODE_UNSPECIFIED }

func wafoEnter(t *testing.T, setPath string, p wafoPhase) (*wafdEnv, func()) {
	t.Helper()
	env := &wafdEnv{t: t, policies: NewMemWafPolicyStore(), network: NewMemNetworkPolicyStore(), setPath: setPath}
	for _, tenant := range []string{"alice", "bob", "eve"} {
		env.setNetworkPolicy(tenant, pb.NetworkPolicyMode_NETWORK_POLICY_MODE_LOG_ONLY, true)
	}
	if p.on() {
		env.setWAF("alice", p.mode, pb.WafFailureMode_WAF_FAILURE_MODE_OPEN)
	}
	env.steerer = newWafSteerer(wafSteererConfig{
		Policies:  func() WafPolicyStore { return env.policies },
		HostArmed: true,
		SetPath:   setPath,
		Host:      newWafHostPlumbing(),
	})
	// The production reconcile interval: no extra daemon work during a measurement.
	env.enforcer = NewNetworkPolicyEnforcer(wafdObject, env.network, NewMemTenantRegistry(), wafdInventory{down: &env.inventoryDown}, nil, events.GetBus(), true)
	env.enforcer.SetWAFSteerer(env.steerer)
	if err := env.enforcer.Start(context.Background()); err != nil {
		t.Fatalf("enforcer: %v", err)
	}
	var once sync.Once
	leave := func() { once.Do(env.enforcer.Stop) }
	t.Cleanup(leave)
	if p.on() {
		env.waitState("alice", pb.WafPlaneState_WAF_PLANE_STATE_APPLIED)
	}
	// The programs are in the path, and the host plumbing is there only when on.
	for _, g := range []wafoTarget{wafoSibling, wafoOutside} {
		before, _, err := env.enforcer.loader.Stats()
		if err != nil {
			t.Fatal(err)
		}
		wafoStart(t, g.from, wafoJob{URL: g.url(""), Requests: 5})()
		after, _, err := env.enforcer.loader.Stats()
		if err != nil || after <= before {
			t.Fatalf("%s: the sender program of %s saw nothing (%d -> %d, %v)", p.name, g.from, before, after, err)
		}
	}
	err := exec.Command("nft", "list", "table", "ip", wafNftTableName).Run() // #nosec G204 -- fixed argv
	if (err == nil) != p.on() {
		t.Fatalf("%s: nft table present = %v", p.name, err == nil)
	}
	return env, leave
}

// wafoProcCPU is the WAF process's CPU time.
func wafoProcCPU(t *testing.T, pid int) time.Duration {
	t.Helper()
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid)) // #nosec G304 -- procfs
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(string(raw[bytes.LastIndexByte(raw, ')')+1:]))
	return wafoTicks(t, f[11], f[12])
}

// wafoMachineCPU is the busy time of every CPU: the load generator and the
// servers included, which are the same with the WAF on and off.
func wafoMachineCPU(t *testing.T) time.Duration {
	t.Helper()
	raw, err := os.ReadFile("/proc/stat")
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(strings.SplitN(string(raw), "\n", 2)[0])
	return wafoTicks(t, f[1], f[2], f[3], f[6], f[7], f[8])
}

func wafoTicks(t *testing.T, fields ...string) time.Duration {
	t.Helper()
	var ticks int64
	for _, f := range fields {
		n, err := strconv.ParseInt(f, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		ticks += n
	}
	return time.Duration(ticks) * 10 * time.Millisecond
}

func wafoMemory(t *testing.T, pid int, key string) int {
	t.Helper()
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid)) // #nosec G304 -- procfs
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if rest, ok := strings.CutPrefix(line, key+":"); ok {
			kb, err := strconv.Atoi(strings.Fields(rest)[0])
			if err != nil {
				t.Fatal(err)
			}
			return kb / 1024
		}
	}
	t.Fatalf("no %s in the process status", key)
	return 0
}

type wafoKey struct{ target, metric string }

// wafoTable collects one value per phase and round for each target and metric.
type wafoTable struct {
	order  []wafoKey
	values map[wafoKey]map[string][]float64
}

func (w *wafoTable) add(target, metric, phase string, v float64) {
	k := wafoKey{target, metric}
	if w.values == nil {
		w.values = map[wafoKey]map[string][]float64{}
	}
	if w.values[k] == nil {
		w.values[k] = map[string][]float64{}
		w.order = append(w.order, k)
	}
	w.values[k][phase] = append(w.values[k][phase], v)
}

func wafoMedian(v []float64) float64 {
	c := slices.Clone(v)
	slices.Sort(c)
	return c[len(c)/2]
}

func wafoNum(v float64) string {
	switch {
	case v >= 100:
		return fmt.Sprintf("%.0f", v)
	case v >= 10:
		return fmt.Sprintf("%.1f", v)
	}
	return fmt.Sprintf("%.3f", v)
}

func wafoCell(v []float64) string {
	if len(v) == 0 {
		return "-"
	}
	if len(v) == 1 {
		return wafoNum(v[0])
	}
	return fmt.Sprintf("%s (%s-%s)", wafoNum(wafoMedian(v)), wafoNum(slices.Min(v)), wafoNum(slices.Max(v)))
}

func wafoDelta(v, base []float64) string {
	if len(v) == 0 || len(base) == 0 || wafoMedian(base) == 0 {
		return "-"
	}
	return fmt.Sprintf("%+.1f%%", 100*(wafoMedian(v)-wafoMedian(base))/wafoMedian(base))
}

// measure runs the connection metrics of one target in the current phase.
func (w *wafoTable) measure(t *testing.T, g wafoTarget, p wafoPhase) {
	t.Helper()
	peer := wafdSpec(g.from).ip
	if g.flagged && p.on() {
		peer = wafdGateway
	}
	run := func(job wafoJob) (wafoOutcome, float64) {
		t.Helper()
		cpu := wafoMachineCPU(t)
		out := wafoStart(t, g.from, job)()
		used := wafoMachineCPU(t) - cpu
		if out.Peer != peer {
			t.Fatalf("%s, %s: the server saw %s, want %s", p.name, g.name, out.Peer, peer)
		}
		return out, float64(used) / float64(out.Requests) / float64(time.Microsecond)
	}

	get, cpu := run(wafoJob{URL: g.url(""), Requests: 4000})
	w.add(g.name, "GET, kept-alive: p50 ms", p.name, get.P50Ms)
	w.add(g.name, "GET, kept-alive: p99 ms", p.name, get.P99Ms)
	w.add(g.name, "GET, kept-alive: machine CPU us/request", p.name, cpu)

	fresh, _ := run(wafoJob{URL: g.url(""), Requests: 400, NewConn: true})
	w.add(g.name, "GET, new connection each: p50 ms", p.name, fresh.P50Ms)
	w.add(g.name, "GET, new connection each: p99 ms", p.name, fresh.P99Ms)

	rate, cpu := run(wafoJob{URL: g.url(""), Requests: 2000, Concurrency: 8, NewConn: true})
	w.add(g.name, "new connections/s, 8 at once", p.name, rate.PerSec)
	w.add(g.name, "new connections: machine CPU us/connection", p.name, cpu)

	bulk, _ := run(wafoJob{URL: g.url("?n=" + strconv.FormatInt(wafoBulkBytes, 10)), Requests: 1})
	// The warm-up request downloads too; only the measured one is counted.
	if bulk.Bytes != wafoBulkBytes {
		t.Fatalf("bulk read %d bytes, want %d", bulk.Bytes, wafoBulkBytes)
	}
	w.add(g.name, "1 GiB download, one connection: Gbit/s", p.name, float64(bulk.Bytes)*8/bulk.Seconds/1e9)
}

// measureBodies runs the inspected-body requests against the flagged pair.
func (w *wafoTable) measureBodies(t *testing.T, p wafoPhase, wafPID int) {
	t.Helper()
	g := wafoFlagged
	for _, b := range []struct {
		name  string
		bytes int
		n     int
	}{
		{"POST JSON 1 KiB", 1 << 10, 200},
		{"POST JSON 16 KiB", 16 << 10, 20},
		{"POST JSON 128 KiB", wafoBodyLimit, 6},
	} {
		cpu := wafoProcCPU(t, wafPID)
		out := wafoStart(t, g.from, wafoJob{URL: g.url(""), Requests: b.n, BodyBytes: b.bytes})()
		used := wafoProcCPU(t, wafPID) - cpu
		w.add(g.name, b.name+": p50 ms", p.name, out.P50Ms)
		if p.on() {
			// The warm-up requests are inspected too.
			w.add(g.name, b.name+": WAF process CPU ms/request", p.name, float64(used)/float64(out.Requests+min(b.n, 5))/float64(time.Millisecond))
		}
	}
	if p.on() {
		const n = 4000
		cpu := wafoProcCPU(t, wafPID)
		wafoStart(t, g.from, wafoJob{URL: g.url(""), Requests: n})()
		w.add(g.name, "GET, kept-alive: WAF process CPU ms/request", p.name, float64(wafoProcCPU(t, wafPID)-cpu)/float64(n+5)/float64(time.Millisecond))
	}
}

func wafoRunner() string {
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
	return fmt.Sprintf("%d vCPU, %s, kernel %s, %s, image %s %s", runtime.NumCPU(), cpu, strings.TrimSpace(string(kernel)),
		runtime.GOARCH, os.Getenv("ImageOS"), os.Getenv("ImageVersion"))
}

// wafoServeWAF runs the real WAF process and returns its pid.
func wafoServeWAF(t *testing.T, bin, setPath string) int {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "waf-serve.log")
	logFile, err := os.Create(logPath) // #nosec G304 -- in the test's own directory
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "waf", "serve", "--steer-set", setPath) // #nosec G204 G702 -- the daemon binary the CI job built
	cmd.Stdout, cmd.Stderr = logFile, logFile
	if err := cmd.Start(); err != nil {
		t.Fatalf("waf serve: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		_ = cmd.Wait()
		_ = logFile.Close()
		if t.Failed() {
			out, _ := os.ReadFile(logPath) // #nosec G304 -- written above
			t.Logf("waf serve:\n%s", out)
		}
	})
	return cmd.Process.Pid
}

func TestWAFOverheadInHost(t *testing.T) {
	bin := os.Getenv("WAF_OVERHEAD_SERVE_BIN")
	if bin == "" {
		t.Fatal("WAF_OVERHEAD_SERVE_BIN is not set")
	}
	// Bridge netfilter on, as on a Docker or Kubernetes host: bridged frames then
	// also cross the host's IP hooks, where the WAF's nft table sits.
	wafdTopology(t, true)
	if _, err := os.Stat("/proc/sys/net/netfilter/nf_conntrack_max"); err == nil {
		wafdSysctl(t, "/proc/sys/net/netfilter/nf_conntrack_max", "1048576")
	}
	for _, box := range []string{"a1", "b1"} {
		wafdIn(t, box, "sh", "-c", "echo '1024 65535' > /proc/sys/net/ipv4/ip_local_port_range && echo 1 > /proc/sys/net/ipv4/tcp_tw_reuse")
	}
	for _, box := range []string{"a2", "b2"} {
		ctx, cancel := context.WithCancel(context.Background())
		cmd := wafoHelper(ctx, box, "serve", wafdSpec(box).ip)
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cancel(); _ = cmd.Wait() })
		if line, err := bufio.NewReader(stdout).ReadString('\n'); err != nil || line != "ready\n" {
			t.Fatalf("server in %s: %q %v", box, line, err)
		}
	}
	setPath := filepath.Join(t.TempDir(), "steer-set.json")
	wafPID := wafoServeWAF(t, bin, setPath)

	var table wafoTable
	for round := range wafoRounds {
		phases := []wafoPhase{wafoOffA, wafoOffB, wafoBlock}
		for j := range phases {
			p := phases[(j+round)%len(phases)] // no state is always first
			env, leave := wafoEnter(t, setPath, p)
			for _, g := range []wafoTarget{wafoSibling, wafoOutside} {
				table.measure(t, g, p)
			}
			// The structural property, which does not depend on timing.
			if st := env.stats(); st.Steered != 0 || st.Bypassed != 0 || st.Dropped != 0 {
				t.Fatalf("%s: unflagged traffic reached the steering counters: %+v", p.name, st)
			}
			table.measure(t, wafoFlagged, p)
			table.measureBodies(t, p, wafPID)
			st := env.stats()
			if p.on() != (st.Steered > 0) || st.Dropped != 0 || st.Bypassed != 0 {
				t.Fatalf("%s: after the flagged traffic: %+v", p.name, st)
			}
			t.Logf("round %d, %s done", round+1, p.name)
			leave()
		}
	}
	env, leave := wafoEnter(t, setPath, wafoDetect)
	table.measure(t, wafoFlagged, wafoDetect)
	table.measureBodies(t, wafoDetect, wafPID)
	if env.stats().Steered == 0 {
		t.Fatal("detect: nothing was steered")
	}
	leave()

	var out strings.Builder
	fmt.Fprintf(&out, "## Box to box, over a Linux bridge with bridge netfilter on\n\nRunner: %s\n\n", wafoRunner())
	fmt.Fprintf(&out, "Median of %d rounds (min-max). `off A` and `off B` are two runs of the same state: their difference is the noise.\n", wafoRounds)

	out.WriteString("\n### Unflagged traffic\n\n| connection | metric | off A | off B | on (for the other tenant or port) | noise: off B vs A | on vs off A |\n|---|---|---|---|---|---|---|\n")
	for _, k := range table.order {
		if k.target == wafoFlagged.name {
			continue
		}
		v := table.values[k]
		fmt.Fprintf(&out, "| %s | %s | %s | %s | %s | %s | %s |\n", k.target, k.metric,
			wafoCell(v[wafoOffA.name]), wafoCell(v[wafoOffB.name]), wafoCell(v[wafoBlock.name]),
			wafoDelta(v[wafoOffB.name], v[wafoOffA.name]), wafoDelta(v[wafoBlock.name], v[wafoOffA.name]))
	}
	out.WriteString("\n### The flagged connection: direct when off, through the WAF when on\n\n| metric | off A (direct) | off B (direct) | on, block | on, detect (one round) |\n|---|---|---|---|---|\n")
	for _, k := range table.order {
		if k.target != wafoFlagged.name {
			continue
		}
		v := table.values[k]
		fmt.Fprintf(&out, "| %s | %s | %s | %s | %s |\n", k.metric,
			wafoCell(v[wafoOffA.name]), wafoCell(v[wafoOffB.name]), wafoCell(v[wafoBlock.name]), wafoCell(v[wafoDetect.name]))
	}

	// What inspecting one tenant's bodies does to a tenant that did not opt in:
	// they share the host's CPU. The same uploads sent direct are the control.
	out.WriteString("\n### Another tenant's GET while the flagged connection uploads 128 KiB bodies\n\n" +
		"| WAF | concurrent uploads | n | p50 ms | p99 ms | uploads/s |\n|---|---|---|---|---|---|\n")
	for _, p := range []wafoPhase{wafoOffA, wafoBlock} {
		_, leave := wafoEnter(t, setPath, p)
		for _, uploads := range []int{0, runtime.NumCPU(), 4 * runtime.NumCPU()} {
			var stop func() wafoOutcome
			if uploads > 0 {
				stop = wafoStart(t, wafoFlagged.from, wafoJob{URL: wafoFlagged.url(""), BodyBytes: wafoBodyLimit, Concurrency: uploads, UntilClosed: true})
				time.Sleep(3 * time.Second) // every worker mid-request
			}
			got := wafoStart(t, wafoOutside.from, wafoJob{URL: wafoOutside.url(""), Millis: 12000, PaceMillis: 10})()
			rate := "-"
			if stop != nil {
				rate = fmt.Sprintf("%.1f", stop().PerSec)
			}
			name := "off (uploads go direct)"
			if p.on() {
				name = "on, block"
			}
			fmt.Fprintf(&out, "| %s | %d | %d | %s | %s | %s |\n", name, uploads, got.Requests, wafoNum(got.P50Ms), wafoNum(got.P99Ms), rate)
		}
		leave()
	}
	fmt.Fprintf(&out, "\nWAF process resident memory: %d MiB at the end, %d MiB at its peak.\n", wafoMemory(t, wafPID, "VmRSS"), wafoMemory(t, wafPID, "VmHWM"))

	t.Log("\n" + out.String())
	if path := os.Getenv("WAF_OVERHEAD_OUT"); path != "" {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644) // #nosec G302 G304 G703 -- a report path set by the CI job
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		if _, err := f.WriteString(out.String()); err != nil {
			t.Fatal(err)
		}
	}
}
