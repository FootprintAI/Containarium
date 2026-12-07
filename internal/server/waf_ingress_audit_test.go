//go:build !containarium_client

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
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
func TestWafMatchCollectorDropsABadCursor(t *testing.T) {
	f := &collectorFixture{synced: true, readErr: errors.New("bad cursor"), cursors: memCursors{wafLogCursorKey: "stale"}}
	c := f.collector()
	for range wafReadFailuresBeforeReset + 1 {
		c.poll(context.Background())
	}
	if got := f.asked[len(f.asked)-1]; got != "" {
		t.Errorf("last read from %q, want a fresh position", got)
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
