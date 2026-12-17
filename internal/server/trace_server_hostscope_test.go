package server

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/footprintai/containarium/internal/auth"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Generic stand-ins for what the daemon puts in a host gap id: its host name
// and its run (start time and pid).
const (
	hostScopeTestHost = "backend-host-example"
	hostScopeTestPID  = "48213"
	hostScopeTestRun  = "1765432109876543210-" + hostScopeTestPID
)

func hostScopeCoverage() *pb.TraceCoverage {
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	lost := uint64(1234567)
	boxLost := uint64(7)
	return &pb.TraceCoverage{
		Status: pb.TraceCoverageStatus_TRACE_COVERAGE_STATUS_INCOMPLETE, GapCount: 3,
		Gaps: []*pb.TraceGap{
			{
				GapId: hostScopeTestHost + "/" + hostScopeTestRun + "/exec-ring/3", Scope: pb.TraceGapScope_TRACE_GAP_SCOPE_HOST,
				Sources:   []pb.TraceCoverageSource{pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_PROCESS},
				Reason:    pb.TraceGapReason_TRACE_GAP_REASON_RING_OVERFLOW,
				StartedAt: timestamppb.New(t0), EndedAt: timestamppb.New(t0.Add(time.Minute)), LostCount: &lost,
			},
			{
				GapId: hostScopeTestHost + "/" + hostScopeTestRun + "/outage", Scope: pb.TraceGapScope_TRACE_GAP_SCOPE_HOST,
				Sources:   []pb.TraceCoverageSource{pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_PROCESS, pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_FILE},
				Reason:    pb.TraceGapReason_TRACE_GAP_REASON_DAEMON_CRASHED,
				StartedAt: timestamppb.New(t0.Add(2 * time.Minute)), EndedAt: timestamppb.New(t0.Add(3 * time.Minute)),
			},
			{
				GapId: "box-gap-1", Scope: pb.TraceGapScope_TRACE_GAP_SCOPE_BOX, ContainerName: "alice-container",
				Sources:   []pb.TraceCoverageSource{pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_FILE},
				Reason:    pb.TraceGapReason_TRACE_GAP_REASON_RING_OVERFLOW,
				StartedAt: timestamppb.New(t0), EndedAt: timestamppb.New(t0.Add(time.Second)), LostCount: &boxLost,
			},
		},
	}
}

func queryHostScope(t *testing.T, srv *TraceServer, admin bool) *pb.QueryTraceEventsResponse {
	t.Helper()
	ctx := ctxWithScopes("alice", admin, auth.ScopeAuditRead)
	resp, err := srv.QueryTraceEvents(ctx, &pb.QueryTraceEventsRequest{ContainerName: "alice-container", SessionId: "s1"})
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// A tenant reading its own box gets host gaps without the daemon's host name,
// its pid or the host-wide lost count (#4385, E1). The gap itself, its period,
// reason and sources stay, and the box's own gaps are untouched.
func TestTraceServer_TenantGetsNoHostDetail(t *testing.T) {
	want := hostScopeCoverage()
	store := &coveredTraceStore{coverage: hostScopeCoverage()}
	srv := NewTraceServer()
	// A fixed key, so the opaque ids, and the byte checks below, are the same
	// on every run.
	srv.SetHostGapIDKey([]byte("tenant-test-key"))
	srv.SetStore(store)

	resp := queryHostScope(t, srv, false)
	got := resp.GetCoverage()
	if len(got.GetGaps()) != 3 || got.GetGapCount() != 3 || got.GetStatus() != want.GetStatus() {
		t.Fatalf("coverage = %v", got)
	}
	for i, g := range got.GetGaps() {
		w := want.GetGaps()[i]
		if g.GetScope() != w.GetScope() || g.GetReason() != w.GetReason() ||
			!proto.Equal(g.GetStartedAt(), w.GetStartedAt()) || !proto.Equal(g.GetEndedAt(), w.GetEndedAt()) ||
			len(g.GetSources()) != len(w.GetSources()) {
			t.Errorf("gap %d: %v, want the period, reason and sources of %v", i, g, w)
		}
		if w.GetScope() == pb.TraceGapScope_TRACE_GAP_SCOPE_HOST {
			if g.GetGapId() == "" || g.GetGapId() == w.GetGapId() {
				t.Errorf("host gap %d id %q: want an opaque id", i, g.GetGapId())
			}
			if g.LostCount != nil {
				t.Errorf("host gap %d: lost_count %d returned to a tenant", i, g.GetLostCount())
			}
		} else if !proto.Equal(g, w) {
			t.Errorf("box gap changed for its tenant: %v, want %v", g, w)
		}
	}
	if got.GetGaps()[0].GetGapId() == got.GetGaps()[1].GetGapId() {
		t.Errorf("two host gaps share the opaque id %q", got.GetGaps()[0].GetGapId())
	}

	// Nowhere in the response, in any of its encodings.
	js, err := protojson.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := proto.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	for form, b := range map[string][]byte{"protojson": js, "prototext": []byte(prototext.Format(resp)), "wire": wire} {
		for _, secret := range []string{hostScopeTestHost, hostScopeTestPID, hostScopeTestRun, "1234567"} {
			if bytes.Contains(b, []byte(secret)) {
				t.Errorf("%s form of a tenant's response contains %q:\n%s", form, secret, b)
			}
		}
	}

	// The store's copy is not rewritten.
	if !proto.Equal(store.coverage, want) {
		t.Errorf("store coverage modified: %v", store.coverage)
	}
}

// An admin (host-level access) keeps every detail.
func TestTraceServer_AdminGetsHostDetail(t *testing.T) {
	srv := NewTraceServer()
	srv.SetStore(&coveredTraceStore{coverage: hostScopeCoverage()})
	resp := queryHostScope(t, srv, true)
	if !proto.Equal(resp.GetCoverage(), hostScopeCoverage()) {
		t.Errorf("admin coverage = %v, want it unchanged", resp.GetCoverage())
	}
}

// The opaque id is the same on every read, after the stored gap is extended
// (an upsert keeps its stored id), and across daemon restarts sharing a key;
// a different key gives a different id.
func TestTraceServer_TenantHostGapIDStable(t *testing.T) {
	newSrv := func(key string, cov *pb.TraceCoverage) *TraceServer {
		s := NewTraceServer()
		if key != "" {
			s.SetHostGapIDKey([]byte(key))
		}
		s.SetStore(&coveredTraceStore{coverage: cov})
		return s
	}
	ids := func(r *pb.QueryTraceEventsResponse) []string {
		var out []string
		for _, g := range r.GetCoverage().GetGaps() {
			out = append(out, g.GetGapId())
		}
		return out
	}

	srv := newSrv("", hostScopeCoverage())
	first := ids(queryHostScope(t, srv, false))
	if again := ids(queryHostScope(t, srv, false)); strings.Join(again, ",") != strings.Join(first, ",") {
		t.Errorf("ids changed between reads: %v then %v", first, again)
	}

	extended := hostScopeCoverage()
	extended.Gaps[0].EndedAt = timestamppb.New(extended.Gaps[0].GetEndedAt().AsTime().Add(30 * time.Second))
	more := uint64(9999999)
	extended.Gaps[0].LostCount = &more
	srv.SetStore(&coveredTraceStore{coverage: extended})
	if got := ids(queryHostScope(t, srv, false)); got[0] != first[0] {
		t.Errorf("extended gap id %q, want %q", got[0], first[0])
	}

	a := ids(queryHostScope(t, newSrv("daemon-key", hostScopeCoverage()), false))
	b := ids(queryHostScope(t, newSrv("daemon-key", hostScopeCoverage()), false))
	c := ids(queryHostScope(t, newSrv("other-key", hostScopeCoverage()), false))
	if a[0] != b[0] || a[1] != b[1] {
		t.Errorf("same key, different ids: %v and %v", a, b)
	}
	if a[0] == c[0] {
		t.Errorf("different keys, same id %q", a[0])
	}
}
