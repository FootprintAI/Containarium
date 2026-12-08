//go:build waf_real_caddy

// What each proposed mitigation for #4089 would buy: large inspected bodies on
// one tenant's routes slow every route on the same ingress. Nothing here
// changes how the product behaves; each section sets up, in the test, the
// condition a mitigation would produce, and measures it through real Caddy
// binaries over TLS. Recorded, not gated, like waf_overhead_real_caddy_test.go,
// whose helpers and payloads it uses.
//
// WAF_MITIGATION_OUT names a file the Markdown report is appended to.
// WAF_RE2_CADDY_BIN is a Caddy whose @rx operator runs on RE2
// (scripts/build-caddy-re2-variant.sh).

package app

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/footprintai/containarium/internal/caddytest"
)

// contendWindow is how long the unflagged route is sampled under each load.
const contendWindow = 10 * time.Second

var noBody = payload{name: "GET, no body"}

// contention is the unflagged route's latency while a load runs.
type contention struct {
	n        int
	p50, p99 time.Duration
	uploads  float64 // completed per second during the window
}

func (c contention) row() string {
	return fmt.Sprintf("%d | %s | %s | %.2f", c.n, ms(c.p50), ms(c.p99), c.uploads)
}

const contentionHeader = "n | GET p50 ms | GET p99 ms | uploads/s"

// loadFunc starts a load that runs until stop is closed.
type loadFunc func(stop <-chan struct{}) (done, failed *atomic.Int64, wait func())

func closedLoop(o *overheadTarget, p payload, workers int) loadFunc {
	if workers == 0 {
		return nil
	}
	return func(stop <-chan struct{}) (*atomic.Int64, *atomic.Int64, func()) { return load(o, p, workers, stop) }
}

// paced sends p every interval whether or not earlier requests have finished,
// as clients held to a request rate would.
func paced(o *overheadTarget, p payload, every time.Duration) loadFunc {
	return func(stop <-chan struct{}) (*atomic.Int64, *atomic.Int64, func()) {
		done, failed := &atomic.Int64{}, &atomic.Int64{}
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			tick := time.NewTicker(every)
			defer tick.Stop()
			for {
				select {
				case <-stop:
					return
				case <-tick.C:
				}
				wg.Add(1)
				go func() {
					defer wg.Done()
					if _, status, err := o.do(p); err != nil || status != http.StatusOK {
						failed.Add(1)
					} else {
						done.Add(1)
					}
				}()
			}
		}()
		return done, failed, wg.Wait
	}
}

// contend samples GETs on neighbor every 10 ms while run's load is going.
func contend(t *testing.T, neighbor *overheadTarget, run loadFunc) contention {
	t.Helper()
	stop := make(chan struct{})
	done, failed, wait := &atomic.Int64{}, &atomic.Int64{}, func() {}
	if run != nil {
		done, failed, wait = run(stop)
		time.Sleep(2 * time.Second) // let the load be mid-inspection
	}
	if _, _, err := neighbor.do(noBody); err != nil { // the handshake is not a sample
		t.Fatalf("neighbor: %v", err)
	}
	before, start := done.Load(), time.Now()
	var got []time.Duration
	for time.Since(start) < contendWindow {
		d, status, err := neighbor.do(noBody)
		if err != nil || status != http.StatusOK {
			close(stop)
			wait()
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
	return contention{n: len(got), p50: quantile(got, 0.5), p99: quantile(got, 0.99), uploads: rate}
}

// programWAF puts plainHost on c without the WAF and each blocking host with
// it, and checks that is what Caddy does.
func programWAF(t *testing.T, c *caddytest.Caddy, ip string, port int, plain bool, blocking ...string) {
	t.Helper()
	hosts := map[string]RouteWAF{}
	for _, h := range blocking {
		hosts[h] = RouteWAF{Tenant: "t-" + h, Policy: &IngressWAFPolicy{Block: true}}
	}
	p := NewProxyManager(c.AdminURL, "waf.test").OfferWAF()
	p.SetIngressWAFSource(&staticWAF{def: RouteWAF{Tenant: "beta"}, hosts: hosts})
	all := blocking
	if plain {
		all = append([]string{plainHost}, blocking...)
	}
	for _, h := range all {
		if err := p.AddRoute(h, ip, port); err != nil {
			t.Fatalf("add %s: %v", h, err)
		}
	}
	for _, h := range blocking {
		if got := c.Send(t, h, caddytest.Log4Shell(t, h)); got != http.StatusForbidden {
			t.Fatalf("Log4Shell to %s: status %d, want 403", h, got)
		}
	}
	if plain {
		if got := c.Send(t, plainHost, caddytest.Log4Shell(t, plainHost)); got != http.StatusOK {
			t.Fatalf("Log4Shell to the unflagged route: status %d, want 200", got)
		}
	}
}

// setInspectionLimit rewrites host's WAF directives in Caddy's live config so
// that the WAF inspects limit bytes of a body instead of maxInspectedBody.
// Everything else about the route stays as the product wrote it.
func setInspectionLimit(t *testing.T, c *caddytest.Caddy, host string, limit int) {
	t.Helper()
	url := c.AdminURL + "/config/apps/http/servers/srv0/routes"
	resp, err := http.Get(url) // #nosec G107 -- the loopback admin port of a test Caddy
	if err != nil {
		t.Fatalf("read routes: %v", err)
	}
	raw, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read routes: %v", err)
	}
	var routes []json.RawMessage
	if err := json.Unmarshal(raw, &routes); err != nil {
		t.Fatalf("parse routes: %v", err)
	}
	from, to := "Limit "+strconv.Itoa(maxInspectedBody)+`\n`, "Limit "+strconv.Itoa(limit)+`\n`
	found := false
	for i, r := range routes {
		if !strings.Contains(string(r), `"`+host+`"`) {
			continue
		}
		if n := strings.Count(string(r), from); n != 2 {
			t.Fatalf("%s: %d body limits in the directives, want 2", host, n)
		}
		routes[i], found = json.RawMessage(strings.ReplaceAll(string(r), from, to)), true
	}
	if !found {
		t.Fatalf("no route for %s", host)
	}
	body, err := json.Marshal(routes)
	if err != nil {
		t.Fatalf("encode routes: %v", err)
	}
	req, err := http.NewRequest(http.MethodPatch, url, strings.NewReader(string(body)))
	if err != nil {
		t.Fatalf("patch routes: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("patch routes: %v", err)
	}
	msg, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("patch routes: %d %s", resp.StatusCode, msg)
	}
}

// probeLimit sends a form whose second field is a script tag 100 KiB into the
// body, and returns the status: 403 if it was inspected, 200 if not.
func probeLimit(t *testing.T, o *overheadTarget) int {
	t.Helper()
	_, status, err := o.do(payload{"limit probe", "application/x-www-form-urlencoded",
		"a=" + fill("quick+brown+fox+", 100<<10) + "&b=%3Cscript%3Ealert(1)%3C%2Fscript%3E"})
	if err != nil {
		t.Fatalf("limit probe: %v", err)
	}
	return status
}

// oneAtATime sends p to o n times and returns the p50 and the Caddy CPU per
// request.
func oneAtATime(t *testing.T, o *overheadTarget, p payload, n int) (time.Duration, time.Duration) {
	t.Helper()
	got := make([]time.Duration, n)
	before := cpuTime(t, o.pid)
	for i := range got {
		d, status, err := o.do(p)
		if err != nil || status != http.StatusOK {
			t.Fatalf("%s to %s: status %d, %v", p.name, o.name, status, err)
		}
		got[i] = d
	}
	return quantile(got, 0.5), (cpuTime(t, o.pid) - before) / time.Duration(n)
}

// cpuProfile records a CPU profile of c through its admin API while load runs.
func cpuProfile(t *testing.T, c *caddytest.Caddy, run loadFunc, dir, name string) string {
	t.Helper()
	stop := make(chan struct{})
	_, failed, wait := run(stop)
	time.Sleep(2 * time.Second)
	client := &http.Client{Timeout: time.Minute}
	resp, err := client.Get(c.AdminURL + "/debug/pprof/profile?seconds=10")
	close(stop)
	wait()
	if err != nil {
		t.Fatalf("profile: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("profile: status %d", resp.StatusCode)
	}
	if failed.Load() > 0 {
		t.Fatalf("%d uploads failed while profiling", failed.Load())
	}
	path := filepath.Join(dir, name+".pprof")
	f, err := os.Create(path) // #nosec G304 -- a directory chosen by the CI job or the test
	if err != nil {
		t.Fatalf("save profile: %v", err)
	}
	defer func() { _ = f.Close() }()
	if _, err := io.Copy(f, resp.Body); err != nil {
		t.Fatalf("save profile: %v", err)
	}
	return path
}

func pprofTop(t *testing.T, path string, args ...string) string {
	t.Helper()
	out, err := exec.Command("go", append(append([]string{"tool", "pprof"}, args...), path)...).CombinedOutput() // #nosec G204 -- fixed arguments and a file this test wrote
	if err != nil {
		t.Fatalf("pprof: %v\n%s", err, out)
	}
	return string(out)
}

// profileShare is the share of all CPU samples spent in, or below, the first
// function a match picks out.
type profileShare struct {
	label string
	match func(fn string) bool
}

// wasmShare is code the Go runtime cannot attribute: here, RE2 compiled from
// WebAssembly to machine code. Its callers are not on the sampled stack, so
// the variant's `(*rx).Evaluate` row undercounts.
const wasmShare = "code outside Go (`runtime._ExternalCode`: compiled WebAssembly)"

var profileShares = []profileShare{
	{"all rule evaluation (`(*RuleGroup).Eval`)", func(fn string) bool { return strings.HasSuffix(fn, ".(*RuleGroup).Eval") }},
	{"`@rx` operator, Go regexp or RE2 (`(*rx).Evaluate`)", func(fn string) bool { return strings.HasSuffix(fn, ".(*rx).Evaluate") }},
	{"Go `regexp` package", func(fn string) bool { return strings.HasPrefix(fn, "regexp.") }},
	{wasmShare, func(fn string) bool { return fn == "runtime._ExternalCode" }},
	{"WebAssembly runtime's Go code (wazero)", func(fn string) bool { return strings.HasPrefix(fn, "github.com/tetratelabs/wazero") }},
	{"`@pm` operator (`(*pm).Evaluate`)", func(fn string) bool { return strings.HasSuffix(fn, ".(*pm).Evaluate") }},
	{"libinjection (`@detectSQLi`, `@detectXSS`)", func(fn string) bool { return strings.Contains(fn, "libinjection") }},
	{"transformations", func(fn string) bool { return strings.Contains(fn, "/internal/transformations.") }},
	{"body parsing", func(fn string) bool { return strings.Contains(fn, "/internal/bodyprocessors.") }},
	{"garbage collector (`runtime.gcBgMarkWorker`)", func(fn string) bool { return fn == "runtime.gcBgMarkWorker" }},
}

// shares reads `pprof -top -cum` output: the highest cum% of a matching
// function is the share of samples with it on the stack.
func shares(top string) map[string]string {
	got := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(top))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 6 || !strings.HasSuffix(f[4], "%") || !strings.HasSuffix(f[1], "%") {
			continue
		}
		fn := strings.Join(f[5:], " ")
		for _, s := range profileShares {
			if _, seen := got[s.label]; !seen && s.match(fn) {
				got[s.label] = f[4] // sorted by cum, so the first is the outermost
			}
		}
	}
	return got
}

// pinSelf confines every thread of this test process, and so every thread it
// starts later, to cpu.
func pinSelf(t *testing.T, cpu int) {
	t.Helper()
	var set unix.CPUSet
	set.Set(cpu)
	tasks, err := os.ReadDir("/proc/self/task")
	if err != nil {
		t.Fatalf("list threads: %v", err)
	}
	for _, task := range tasks {
		tid, err := strconv.Atoi(task.Name())
		if err != nil {
			continue
		}
		if err := unix.SchedSetaffinity(tid, &set); err != nil && err != unix.ESRCH {
			t.Fatalf("pin thread %d: %v", tid, err)
		}
	}
}

// allowedCPUs are the CPUs this process may run on, in order.
func allowedCPUs(t *testing.T) []int {
	t.Helper()
	var set unix.CPUSet
	if err := unix.SchedGetaffinity(0, &set); err != nil {
		t.Fatalf("CPU affinity: %v", err)
	}
	var ids []int
	for i := 0; len(ids) < set.Count(); i++ {
		if set.IsSet(i) {
			ids = append(ids, i)
		}
	}
	return ids
}

// cpuList is ids in taskset's list format.
func cpuList(ids []int) string {
	s := make([]string, len(ids))
	for i, id := range ids {
		s[i] = strconv.Itoa(id)
	}
	return strings.Join(s, ",")
}

func TestWAFInspectionMitigations(t *testing.T) {
	cpus := runtime.NumCPU()
	if cpus < 4 {
		t.Fatalf("needs at least 4 CPUs to keep the load generator off the ingress's cores, have %d", cpus)
	}
	if _, err := exec.LookPath("taskset"); err != nil {
		t.Fatalf("taskset: %v", err)
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Fatalf("go (for pprof): %v", err)
	}
	ip, port, _ := caddytest.Backend(t)
	_, large := overheadPayloads()
	big := large[2] // JSON 128 KiB, one string of words: the #4086 upload
	form := large[5]

	var out strings.Builder
	fmt.Fprintf(&out, "## Ingress WAF: mitigations for large inspected bodies (#4089)\n\nRunner: %s\n", runnerDescription())
	defer func() {
		t.Log("\n" + out.String())
		if path := os.Getenv("WAF_MITIGATION_OUT"); path != "" {
			f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 -- path chosen by the CI job
			if err != nil {
				t.Errorf("open report: %v", err)
				return
			}
			defer func() { _ = f.Close() }()
			if _, err := f.WriteString(out.String()); err != nil {
				t.Errorf("write report: %v", err)
			}
		}
	}()

	// A cap on concurrent inspections, or a request rate, bounds how many
	// inspections run at once. Here the clients hold to the bound themselves,
	// which is the load such a cap would let through; the cap's own queueing or
	// rejecting is not measured.
	t.Run("concurrency and rate", func(t *testing.T) {
		c := caddytest.Start(t, "WAF_CADDY_BIN", plainHost, blockHost)
		programWAF(t, c, ip, port, true, blockHost)
		plain, block := newOverheadTarget("unflagged", plainHost, c), newOverheadTarget("block", blockHost, c)
		out.WriteString("\n### Inspections in flight at once (128 KiB JSON to the block route; unflagged GET on the same Caddy)\n\n" +
			"| 128 KiB uploads in flight | " + contentionHeader + " |\n|---|---|---|---|---|\n")
		for _, k := range []int{0, 1, 2, 3, 4, 8, 16} {
			fmt.Fprintf(&out, "| %d | %s |\n", k, contend(t, plain, closedLoop(block, big, k)).row())
		}
		out.WriteString("\n### Uploads at a fixed rate (128 KiB JSON, sent whether or not earlier ones finished)\n\n" +
			"| uploads sent per second | " + contentionHeader + " |\n|---|---|---|---|---|\n")
		for _, r := range []float64{0.5, 1, 2, 4} {
			fmt.Fprintf(&out, "| %.1f | %s |\n", r, contend(t, plain, paced(block, big, time.Duration(float64(time.Second)/r))).row())
		}
	})

	// A lower limit, set the way the product sets 128 KiB, by rewriting only
	// the two body-limit directives of each route in Caddy's live config.
	t.Run("inspection limit", func(t *testing.T) {
		limits := []int{8 << 10, 16 << 10, 32 << 10, 64 << 10, maxInspectedBody}
		hosts := make([]string, len(limits))
		for i, l := range limits {
			hosts[i] = fmt.Sprintf("limit%d.waf.test", l>>10)
		}
		c := caddytest.Start(t, "WAF_CADDY_BIN", append([]string{plainHost}, hosts...)...)
		programWAF(t, c, ip, port, true, hosts...)
		plain := newOverheadTarget("unflagged", plainHost, c)
		out.WriteString("\n### Inspection limit (block route; unflagged GET on the same Caddy)\n\n" +
			"A form body is inspected up to the limit; a JSON body cut at the limit does not parse and is passed on uninspected.\n\n" +
			"| limit | form probe with a script tag 100 KiB in | JSON at the limit: p50 ms, CPU ms | 128 KiB JSON: p50 ms, CPU ms | 128 KiB form: p50 ms, CPU ms | 16 × 128 KiB form in flight: " + contentionHeader + " |\n" +
			"|---|---|---|---|---|---|---|---|---|\n")
		for i, l := range limits {
			if l != maxInspectedBody {
				setInspectionLimit(t, c, hosts[i], l)
			}
			o := newOverheadTarget(hosts[i], hosts[i], c)
			// The limit in force is the one set: content past it is not seen.
			probe, wantProbe := probeLimit(t, o), http.StatusOK
			if l > 100<<10 {
				wantProbe = http.StatusForbidden
			}
			if probe != wantProbe {
				t.Fatalf("%s: limit probe status %d, want %d", hosts[i], probe, wantProbe)
			}
			atLimit := jsonString("JSON at the limit", l, "the quick brown fox jumps over the lazy dog and keeps running ")
			for _, p := range []payload{atLimit, big, form} { // warm up
				oneAtATime(t, o, p, 1)
			}
			cells := []string{fmt.Sprintf("%d KiB", l>>10), strconv.Itoa(probe)}
			for _, p := range []payload{atLimit, big, form} {
				p50, cpu := oneAtATime(t, o, p, 8)
				cells = append(cells, ms(p50)+", "+ms(cpu))
			}
			cells = append(cells, contend(t, plain, closedLoop(o, form, 16)).row())
			out.WriteString("| " + strings.Join(cells, " | ") + " |\n")
		}
	})

	// A faster regular-expression backend: where inspection spends its CPU, and
	// a build whose @rx runs on RE2 against the release asset.
	t.Run("regex backend", func(t *testing.T) {
		dir := os.Getenv("WAF_PROFILE_DIR")
		if dir == "" {
			dir = t.TempDir()
		}
		asset := caddytest.Start(t, "WAF_CADDY_BIN", plainHost, blockHost)
		re2 := caddytest.Start(t, "WAF_RE2_CADDY_BIN", plainHost, blockHost)
		programWAF(t, asset, ip, port, true, blockHost)
		programWAF(t, re2, ip, port, true, blockHost)
		targets := []*overheadTarget{
			newOverheadTarget("release asset (Go regexp)", blockHost, asset),
			newOverheadTarget("RE2 variant", blockHost, re2),
		}
		profiles := make([]map[string]string, len(targets))
		var flat strings.Builder
		for i, c := range []*caddytest.Caddy{asset, re2} {
			path := cpuProfile(t, c, closedLoop(targets[i], big, cpus), dir, fmt.Sprintf("regex-%d", i))
			profiles[i] = shares(pprofTop(t, path, "-top", "-cum", "-nodecount=5000"))
			fmt.Fprintf(&flat, "\n%s, top functions by own CPU:\n\n```\n%s```\n", targets[i].name, pprofTop(t, path, "-top", "-nodecount=15"))
		}
		// What is measured is what it says: the variant runs compiled RE2. (The
		// asset can show a little code outside Go too, the vDSO's clock.)
		if _, ok := profiles[1][wasmShare]; !ok {
			t.Fatal("the RE2 variant's profile has no compiled WebAssembly: its @rx is not RE2")
		}

		out.WriteString("\n### Where inspection CPU goes (CPU profile, 10 s, " + strconv.Itoa(cpus) + " concurrent 128 KiB JSON uploads)\n\n" +
			"Share of all samples with the function on the stack; rows overlap.\n\n| | " + targets[0].name + " | " + targets[1].name + " |\n|---|---|---|\n")
		for _, s := range profileShares {
			fmt.Fprintf(&out, "| %s | %s | %s |\n", s.label, orDash(profiles[0][s.label]), orDash(profiles[1][s.label]))
		}
		out.WriteString(flat.String())

		small, _ := overheadPayloads()
		out.WriteString("\n### Go regexp against RE2 (block route, one request at a time, rounds alternate)\n\n" + tableHeader)
		for _, p := range small {
			report(&out, p, targets, measure(t, p, targets, 5, 50))
		}
		for _, p := range large[:6] {
			report(&out, p, targets, measure(t, p, targets, 3, 3))
		}
		out.WriteString("\n### Unflagged GET on the same Caddy while it inspects 128 KiB JSON\n\n" +
			"| build | 128 KiB uploads in flight | " + contentionHeader + " |\n|---|---|---|---|---|---|\n")
		for _, k := range []int{cpus, 4 * cpus} {
			for i, c := range []*caddytest.Caddy{asset, re2} {
				fmt.Fprintf(&out, "| %s | %d | %s |\n", targets[i].name, k,
					contend(t, newOverheadTarget("unflagged", plainHost, c), closedLoop(targets[i], big, k)).row())
			}
		}
		fmt.Fprintf(&out, "\nResident memory at the end: release asset %d MiB, RE2 variant %d MiB.\n",
			residentKB(t, asset.PID)/1024, residentKB(t, re2.PID)/1024)
	})

	// More CPU, and a separate ingress for inspected tenants, on one runner: the
	// load generator and the upstream are pinned to the last CPU and the
	// Caddies to the others, so each Caddy has only the cores it is given.
	// Last, because the pinning stays for the rest of the process.
	t.Run("cpu and separate ingress", func(t *testing.T) {
		ids := allowedCPUs(t)
		client, cores := ids[len(ids)-1], ids[:len(ids)-1] // cores for Caddy
		n := len(cores)
		pinSelf(t, client)
		type layout struct {
			name           string
			inspect, plain string // CPU lists; equal plain and inspect with one Caddy
			separate       bool
		}
		layouts := []layout{
			{name: "one ingress, 1 core", inspect: cpuList(cores[:1]), plain: cpuList(cores[:1])},
			{name: "one ingress, 2 cores", inspect: cpuList(cores[:2]), plain: cpuList(cores[:2])},
			{name: fmt.Sprintf("one ingress, %d cores", n), inspect: cpuList(cores), plain: cpuList(cores)},
			{name: fmt.Sprintf("two ingresses sharing %d cores", n), inspect: cpuList(cores), plain: cpuList(cores), separate: true},
			{name: fmt.Sprintf("inspecting ingress on %d cores, the other on 1", n-1), inspect: cpuList(cores[:n-1]), plain: cpuList(cores[n-1:]), separate: true},
		}
		fmt.Fprintf(&out, "\n### Cores and a separate ingress (load generator and upstream pinned to one CPU, %d for the Caddies)\n\n"+
			"| layout | 128 KiB uploads in flight | %s |\n|---|---|---|---|---|---|\n", n, contentionHeader)
		for _, l := range layouts {
			t.Run(l.name, func(t *testing.T) {
				var plain, block *overheadTarget
				if l.separate {
					ci := caddytest.StartOn(t, "WAF_CADDY_BIN", l.inspect, blockHost)
					cp := caddytest.StartOn(t, "WAF_CADDY_BIN", l.plain, plainHost)
					programWAF(t, ci, ip, port, false, blockHost)
					programWAF(t, cp, ip, port, true)
					plain, block = newOverheadTarget("unflagged", plainHost, cp), newOverheadTarget("block", blockHost, ci)
				} else {
					c := caddytest.StartOn(t, "WAF_CADDY_BIN", l.inspect, plainHost, blockHost)
					programWAF(t, c, ip, port, true, blockHost)
					plain, block = newOverheadTarget("unflagged", plainHost, c), newOverheadTarget("block", blockHost, c)
				}
				for _, k := range []int{0, n, 4 * n} {
					fmt.Fprintf(&out, "| %s | %d | %s |\n", l.name, k, contend(t, plain, closedLoop(block, big, k)).row())
				}
			})
		}
	})
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
