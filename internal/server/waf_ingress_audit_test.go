//go:build !containarium_client

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/app"
	"github.com/footprintai/containarium/internal/audit"
	"github.com/footprintai/containarium/internal/waflog"
	"github.com/footprintai/containarium/pkg/core/incus"
)

// blockedLines is what the ingress Caddy logs for one blocked request.
func blockedLines(tx, host string) []string {
	return []string{
		fmt.Sprintf(`{"logger":"http.handlers.waf","msg":"[client \"203.0.113.9\"] Coraza: Warning. Remote Command Execution [file \"f\"] [line \"1\"] [id \"944150\"] [rev \"\"] [msg \"Remote Command Execution\"] [data \"secret-payload\"] [severity \"critical\"] [unique_id \"%s\"]"}`, tx),
		fmt.Sprintf(`{"logger":"http.handlers.waf","msg":"WAF rule violation detected","hostname":%q,"uri":"/?token=secret","client_ip":"203.0.113.9","unique_id":%q}`, host, tx),
	}
}

type memCursors map[string]string

func (m memCursors) Get(_ context.Context, key string) (string, error) {
	if v, ok := m[key]; ok {
		return v, nil
	}
	return "", app.ErrDaemonConfigNotFound
}

func (m memCursors) Set(_ context.Context, key, value string) error {
	m[key] = value
	return nil
}

type collectorFixture struct {
	batches []waflog.Batch
	readErr error
	asked   []string // cursor of each read
	synced  bool
	failing bool
	audited []*audit.AuditEntry
	cursors memCursors
	// What a listing of the route owners made now answers, and how many were.
	owners    map[string]string
	ownersErr error
	listings  int
}

func (f *collectorFixture) collector() *wafMatchCollector {
	return newWafMatchCollector(
		func(cursor string, _ time.Time) (waflog.Batch, error) {
			f.asked = append(f.asked, cursor)
			if f.readErr != nil {
				return waflog.Batch{}, f.readErr
			}
			if len(f.batches) == 0 {
				return waflog.Batch{Cursor: cursor}, nil
			}
			b := f.batches[0]
			f.batches = f.batches[1:]
			return b, nil
		},
		func() (map[string]string, bool) {
			return map[string]string{"a.example.com": "alice", "b.example.com": "bob"}, f.synced
		},
		func(context.Context) (map[string]string, error) {
			f.listings++
			return f.owners, f.ownersErr
		},
		func(_ context.Context, e *audit.AuditEntry) error {
			if f.failing {
				return errors.New("database is down")
			}
			f.audited = append(f.audited, e)
			return nil
		},
		f.cursors,
	)
}

func wafDetail(t *testing.T, e *audit.AuditEntry) wafMatchDetail {
	t.Helper()
	var d wafMatchDetail
	if err := json.Unmarshal([]byte(e.Detail), &d); err != nil {
		t.Fatalf("detail %q: %v", e.Detail, err)
	}
	return d
}

func TestWafMatchCollectorRecords(t *testing.T) {
	var lines []string
	for i := range 3 {
		lines = append(lines, blockedLines(fmt.Sprint("a", i), "a.example.com")...)
	}
	lines = append(lines, blockedLines("b0", "b.example.com")...)
	f := &collectorFixture{synced: true, cursors: memCursors{}, batches: []waflog.Batch{
		{Messages: lines[:3], Cursor: "c1", More: true},
		{Messages: lines[3:], Cursor: "c2"},
	}}
	f.collector().poll(context.Background())

	if len(f.audited) != 2 {
		t.Fatalf("entries = %d, want one per tenant, host and rules", len(f.audited))
	}
	e := f.audited[0]
	if e.Action != "network_policy.waf_block" || e.ResourceType != "waf_policy" || e.ResourceID != "alice" || e.Username != "_system" {
		t.Errorf("entry = %+v", e)
	}
	if got, want := wafDetail(t, e), (wafMatchDetail{Host: "a.example.com", RuleIDs: []int{944150}, Requests: 3}); !reflect.DeepEqual(got, want) {
		t.Errorf("detail = %+v, want %+v", got, want)
	}
	if f.audited[1].ResourceID != "bob" {
		t.Errorf("second entry = %+v", f.audited[1])
	}
	for _, e := range f.audited {
		for _, leak := range []string{"secret", "token", "203.0.113.9"} {
			if strings.Contains(e.Detail, leak) {
				t.Errorf("the entry carries request data (%q): %s", leak, e.Detail)
			}
		}
	}
	if f.cursors[wafLogCursorKey] != "c2" {
		t.Errorf("stored cursor = %q", f.cursors[wafLogCursorKey])
	}
}

func TestWafMatchCollectorResumes(t *testing.T) {
	f := &collectorFixture{synced: true, cursors: memCursors{wafLogCursorKey: "saved"}}
	f.collector().poll(context.Background())
	if len(f.asked) != 1 || f.asked[0] != "saved" {
		t.Errorf("read from %q, want the stored cursor", f.asked)
	}
}

// Before the first route sync no host has a tenant.
func TestWafMatchCollectorWaitsForTheRoutes(t *testing.T) {
	f := &collectorFixture{cursors: memCursors{}}
	f.collector().poll(context.Background())
	if len(f.asked) != 0 {
		t.Errorf("read before the first sync: %q", f.asked)
	}
}

// An entry that cannot be written is kept, nothing more is read, and the
// stored position does not move past it.
func TestWafMatchCollectorKeepsWhatItCouldNotRecord(t *testing.T) {
	f := &collectorFixture{synced: true, failing: true, cursors: memCursors{}, batches: []waflog.Batch{
		{Messages: blockedLines("a0", "a.example.com"), Cursor: "c1"},
	}}
	c := f.collector()
	c.poll(context.Background())
	c.poll(context.Background())
	if len(f.asked) != 1 || f.cursors[wafLogCursorKey] != "" {
		t.Fatalf("reads = %q, stored cursor %q", f.asked, f.cursors[wafLogCursorKey])
	}
	f.failing = false
	c.poll(context.Background())
	if len(f.audited) != 1 || f.cursors[wafLogCursorKey] != "c1" {
		t.Errorf("after recovery: %d entries, cursor %q", len(f.audited), f.cursors[wafLogCursorKey])
	}
}

// A cursor the journal no longer takes is dropped rather than retried forever.
// One that merely could not be asked about is kept.
func TestWafMatchCollectorDropsOnlyARefusedCursor(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{fmt.Errorf("read: %w", waflog.ErrJournalRefused), ""},
		{errors.New("incus is not answering"), "saved"},
	} {
		f := &collectorFixture{synced: true, readErr: tc.err, cursors: memCursors{wafLogCursorKey: "saved"}}
		c := f.collector()
		for range wafReadFailuresBeforeReset + 1 {
			c.poll(context.Background())
		}
		if got := f.asked[len(f.asked)-1]; got != tc.want {
			t.Errorf("%v: last read from %q, want %q", tc.err, got, tc.want)
		}
	}
}

// A poll that read nothing does not age out a request that is half read, and the
// stored position stays behind it.
func TestWafMatchCollectorKeepsAHalfReadRequest(t *testing.T) {
	lines := blockedLines("a0", "a.example.com")
	f := &collectorFixture{synced: true, cursors: memCursors{}, batches: []waflog.Batch{{Messages: lines[:1], Cursor: "c1"}}}
	c := f.collector()
	c.poll(context.Background())
	if got := f.cursors[wafLogCursorKey]; got != "" {
		t.Errorf("stored cursor %q is past a request that is not recorded", got)
	}
	f.readErr = errors.New("incus is not answering")
	c.poll(context.Background())
	c.poll(context.Background())
	f.readErr, f.batches = nil, []waflog.Batch{{Messages: lines[1:], Cursor: "c2"}}
	c.poll(context.Background())
	if len(f.audited) != 1 || len(wafDetail(t, f.audited[0]).RuleIDs) != 1 {
		t.Fatalf("entries = %+v, want the block with its rule", f.audited)
	}
	if got := f.cursors[wafLogCursorKey]; got != "c2" {
		t.Errorf("stored cursor = %q", got)
	}
}

func TestWafRouteTenantsMatchesAnyCase(t *testing.T) {
	got := wafTenantsByHost(app.IngressWAFReport{
		Routes: []app.WAFRouteOutcome{{Host: "App.Example.com", Tenant: "alice"}},
		// The first is on no route a tenant policy asks about.
		Patches: []app.PatchOutcome{{Host: "Shop.Example.com"}, {Host: "APP.example.com"}},
	})
	if tenant, ok := got["shop.example.com"]; got["app.example.com"] != "alice" || !ok || tenant != "" {
		t.Errorf("hosts = %v", got)
	}
}

// A flood of distinct matches is a bounded number of rows that still counts
// every request.
func TestWafMatchCollectorBoundsAFlood(t *testing.T) {
	var lines []string
	const requests = wafMaxEntriesPerPoll + 50
	for i := range requests {
		lines = append(lines, blockedLines(fmt.Sprint("t", i), fmt.Sprintf("h%d.example.com", i))...)
	}
	f := &collectorFixture{synced: true, cursors: memCursors{}, batches: []waflog.Batch{{Messages: lines, Cursor: "c1"}}}
	f.collector().poll(context.Background())
	if len(f.audited) != wafMaxEntriesPerPoll+1 {
		t.Fatalf("entries = %d, want %d plus one for the rest", len(f.audited), wafMaxEntriesPerPoll)
	}
	rest := wafDetail(t, f.audited[len(f.audited)-1])
	if !rest.Overflow || rest.Requests != 50 {
		t.Errorf("overflow entry = %+v", rest)
	}
}

func TestIngressCaddyExecOnlyForTheManagedContainer(t *testing.T) {
	get := func(string) (*incus.ContainerInfo, error) {
		return &incus.ContainerInfo{IPAddress: "192.0.2.10"}, nil
	}
	run := func([]string) (string, string, int, error) { return "out", "", 0, nil }
	if out, _, err := ingressCaddyExec("http://192.0.2.10:2019", get, run)(nil); err != nil || out != "out" {
		t.Errorf("managed container: %q, %v", out, err)
	}
	if _, _, err := ingressCaddyExec("http://192.0.2.99:2019", get, run)(nil); err == nil {
		t.Error("a Caddy elsewhere: read the core container's journal anyway")
	}
}

// A request that never finishes must not hold the stored position back: a
// restart would record everything since again.
func TestWafMatchCollectorStoresThePositionWhileRequestsArePending(t *testing.T) {
	const polls = 20
	f := &collectorFixture{synced: true, cursors: memCursors{wafLogCursorKey: "c0"}}
	for i := range polls {
		msgs := append(blockedLines(fmt.Sprint("ok", i), "a.example.com"), blockedLines(fmt.Sprint("dangling", i), "a.example.com")[0])
		f.batches = append(f.batches, waflog.Batch{Messages: msgs, Cursor: fmt.Sprint("c", i+1)})
	}
	c := f.collector()
	for range polls {
		c.poll(context.Background())
	}
	// Behind only by what is still waiting: the request from the last read.
	if got, want := f.cursors[wafLogCursorKey], fmt.Sprint("c", polls-1); got != want {
		t.Errorf("stored cursor = %q, want %q", got, want)
	}
}

// One host's flood must not take the attribution away from another tenant.
func TestWafMatchCollectorFloodKeepsOtherTenants(t *testing.T) {
	var lines []string
	for i := range wafMaxEntriesPerPoll {
		lines = append(lines, blockedLines(fmt.Sprint("n", i), fmt.Sprintf("noise%d.example.com", i))...)
	}
	lines = append(lines, blockedLines("v0", "b.example.com")...)
	lines = append(lines, blockedLines("v1", "b.example.com")...)
	f := &collectorFixture{synced: true, cursors: memCursors{}, batches: []waflog.Batch{{Messages: lines, Cursor: "c1"}}}
	f.collector().poll(context.Background())

	if len(f.audited) != wafMaxEntriesPerPoll+1 {
		t.Fatalf("entries = %d, want %d plus one for bob", len(f.audited), wafMaxEntriesPerPoll)
	}
	last := f.audited[len(f.audited)-1]
	if got, want := wafDetail(t, last), (wafMatchDetail{Host: "b.example.com", Requests: 2, Overflow: true}); last.ResourceID != "bob" || !reflect.DeepEqual(got, want) {
		t.Errorf("entry for tenant %q = %+v, want bob with %+v", last.ResourceID, got, want)
	}
}

// A line read without its middle whose URI could not be found is not recorded,
// and the collector says so (#4092).
func TestWafMatchCollectorWarnsOfUnreadableLines(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	f := &collectorFixture{synced: true, cursors: memCursors{}, batches: []waflog.Batch{
		{Messages: blockedLines("a0", "a.example.com"), Cursor: "c1", More: true, Unreadable: 2},
		{Cursor: "c2", Unreadable: 1},
	}}
	f.collector().poll(context.Background())
	if len(f.audited) != 1 {
		t.Errorf("entries = %d, want the readable request's", len(f.audited))
	}
	if !strings.Contains(buf.String(), "3 ingress log lines read without their middle") {
		t.Errorf("log = %q, want a warning counting 3 lines", buf.String())
	}
}

// patchLines is what the ingress Caddy logs for one request a virtual patch
// matched.
func patchLines(tx, host string, block bool) []string {
	rule := func(id int, data string) string {
		return fmt.Sprintf(`{"logger":"http.handlers.waf","msg":"[client \"203.0.113.9\"] Coraza: Warning. m [file \"\"] [line \"1\"] [id \"%d\"] [rev \"\"] [msg \"m\"] [data \"%s\"] [severity \"critical\"] [unique_id \"%s\"]"}`, id, data, tx)
	}
	if block {
		return []string{rule(41001, ""), blockedLines(tx, host)[1]}
	}
	return []string{rule(41001, ""), rule(waflog.MarkerRuleID, host)}
}

// A virtual patch hit is filed under the tenant that owns the host, as an
// event of its own: neither its action nor its resource type is a tenant WAF
// match's or a patch lifecycle entry's (#4159).
func TestWafMatchCollectorRecordsVirtualPatchHits(t *testing.T) {
	lines := slices.Concat(
		patchLines("p0", "a.example.com", true), patchLines("p1", "a.example.com", false),
		blockedLines("t0", "a.example.com"))
	f := &collectorFixture{synced: true, owners: map[string]string{"a.example.com": "alice"}, cursors: memCursors{}, batches: []waflog.Batch{{Messages: lines, Cursor: "c1"}}}
	f.collector().poll(context.Background())

	type row struct {
		action, resource, tenant string
		rule                     int
	}
	var got []row
	for _, e := range f.audited {
		d := wafDetail(t, e)
		if d.Host != "a.example.com" || d.Requests != 1 || len(d.RuleIDs) != 1 {
			t.Fatalf("detail = %+v", d)
		}
		got = append(got, row{e.Action, e.ResourceType, e.ResourceID, d.RuleIDs[0]})
	}
	want := []row{
		{"virtual_patch.blocked", "virtual_patch_match", "alice", 41001},
		{"virtual_patch.detected", "virtual_patch_match", "alice", 41001},
		{"network_policy.waf_block", "waf_policy", "alice", 944150},
	}
	if !slices.Equal(got, want) {
		t.Errorf("entries = %+v, want %+v", got, want)
	}
}

// What does not fit in a pass is still counted as a patch hit.
func TestWafMatchCollectorOverflowKeepsVirtualPatchHitsApart(t *testing.T) {
	var lines []string
	for i := range wafMaxEntriesPerPoll {
		lines = append(lines, blockedLines(fmt.Sprint("n", i), fmt.Sprintf("noise%d.example.com", i))...)
	}
	lines = append(lines, blockedLines("t0", "b.example.com")...)
	lines = append(lines, patchLines("p0", "b.example.com", true)...)
	f := &collectorFixture{synced: true, owners: map[string]string{"b.example.com": "bob"}, cursors: memCursors{},
		batches: []waflog.Batch{{Messages: lines, Cursor: "c1"}}}
	f.collector().poll(context.Background())
	if len(f.audited) != wafMaxEntriesPerPoll+2 {
		t.Fatalf("entries = %d, want %d plus two", len(f.audited), wafMaxEntriesPerPoll)
	}
	last := f.audited[len(f.audited)-1]
	if last.Action != "virtual_patch.blocked" || last.ResourceType != "virtual_patch_match" || last.ResourceID != "bob" || !wafDetail(t, last).Overflow {
		t.Errorf("last entry = %+v", last)
	}
}

// A patch hit is filed under the owner a listing made now confirms, or under
// none: the tenant the last route sync had (alice) may no longer be the owner
// (#4159). The tenant's own WAF match keeps going by the route sync.
func TestWafMatchCollectorFilesPatchHitsOnlyUnderAConfirmedTenant(t *testing.T) {
	var filler []string
	for i := range wafMaxEntriesPerPoll {
		filler = append(filler, blockedLines(fmt.Sprint("n", i), fmt.Sprintf("noise%d.example.com", i))...)
	}
	for name, tc := range map[string]struct {
		owners map[string]string
		err    error
		want   string
	}{
		"confirmed":      {owners: map[string]string{"a.example.com": "alice"}, want: "alice"},
		"moved":          {owners: map[string]string{"a.example.com": "bob"}, want: "bob"},
		"not listed":     {owners: map[string]string{"b.example.com": "bob"}},
		"listing failed": {err: errors.New("incus is not answering")},
	} {
		for _, overflow := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, overflow %v", name, overflow), func(t *testing.T) {
				lines := slices.Concat(patchLines("p0", "a.example.com", true), patchLines("p1", "a.example.com", false),
					blockedLines("t0", "a.example.com"))
				if overflow {
					lines = slices.Concat(filler, lines)
				}
				f := &collectorFixture{synced: true, owners: tc.owners, ownersErr: tc.err, cursors: memCursors{},
					batches: []waflog.Batch{{Messages: lines, Cursor: "c1"}}}
				f.collector().poll(context.Background())
				if len(f.audited) < 3 {
					t.Fatalf("entries = %d, want the two patch hits and the WAF match", len(f.audited))
				}
				for i, e := range f.audited[len(f.audited)-3:] {
					want := tc.want
					if i == 2 {
						want = "alice"
					}
					d := wafDetail(t, e)
					if e.ResourceID != want || d.Host != "a.example.com" || d.Overflow != overflow {
						t.Errorf("%s: tenant %q, detail %+v, want tenant %q", e.Action, e.ResourceID, d, want)
					}
					if i < 2 && !overflow && !slices.Equal(d.RuleIDs, []int{41001}) {
						t.Errorf("%s: rule ids = %v, want [41001]", e.Action, d.RuleIDs)
					}
				}
				if f.listings != 1 {
					t.Errorf("listed the owners %d times in one pass, want once", f.listings)
				}
			})
		}
	}

	// With no patch hit nothing is listed.
	f := &collectorFixture{synced: true, cursors: memCursors{}, batches: []waflog.Batch{{Messages: blockedLines("t0", "a.example.com"), Cursor: "c1"}}}
	f.collector().poll(context.Background())
	if len(f.audited) != 1 || f.listings != 0 {
		t.Errorf("entries = %d, listings = %d, want one entry and no listing", len(f.audited), f.listings)
	}
}
