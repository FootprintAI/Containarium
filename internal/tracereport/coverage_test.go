package tracereport

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func sampleCoverage() *pb.TraceCoverage {
	five := uint64(5)
	return &pb.TraceCoverage{
		Status: pb.TraceCoverageStatus_TRACE_COVERAGE_STATUS_INCOMPLETE,
		Sources: []*pb.TraceSourceCoverage{
			{Source: pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_AGENT, Status: pb.TraceCoverageStatus_TRACE_COVERAGE_STATUS_INCOMPLETE, Events: 2},
			{Source: pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_PROCESS, Status: pb.TraceCoverageStatus_TRACE_COVERAGE_STATUS_INCOMPLETE, Events: 4, IncompleteEvents: 1},
			{Source: pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_FILE, Status: pb.TraceCoverageStatus_TRACE_COVERAGE_STATUS_NOT_OBSERVED},
			{Source: pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_NETWORK, Status: pb.TraceCoverageStatus_TRACE_COVERAGE_STATUS_NOT_RECORDED},
		},
		Gaps: []*pb.TraceGap{
			{GapId: "g1", Scope: pb.TraceGapScope_TRACE_GAP_SCOPE_HOST, Reason: pb.TraceGapReason_TRACE_GAP_REASON_RING_OVERFLOW,
				Sources: []pb.TraceCoverageSource{pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_PROCESS}, StartedAt: at(1), EndedAt: at(31), LostCount: &five},
			{GapId: "g2", Scope: pb.TraceGapScope_TRACE_GAP_SCOPE_BOX, ContainerName: "box-1", Reason: pb.TraceGapReason_TRACE_GAP_REASON_HOOK_ROWS_LOST,
				Sources: []pb.TraceCoverageSource{pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_AGENT}, StartedAt: at(-1e6), StartUnknown: true, EndedAt: at(40)},
		},
		GapCount: 3,
	}
}

// The daemon's coverage (#4385) is kept from the pages and printed: the trace
// status, each source, and each gap with its scope, reason and count.
func TestRender_ShowsTheDaemonsCoverage(t *testing.T) {
	q := &fakeQuerier{events: []*pb.TraceEvent{prompt("pA", 0), toolCall("tu1", "pA", "Bash", 2)}, page: 1, cov: sampleCoverage()}
	r, err := Fetch(q, Query{Container: "box-1", Session: "s1"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Coverage.GetGapCount() != 3 {
		t.Fatalf("coverage not kept: %v", r.Coverage)
	}
	var buf bytes.Buffer
	if err := Render(&buf, r); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"trace: incomplete",
		"agent: incomplete (2 events)",
		"process: incomplete (4 events, 1 marked incomplete)",
		"file: not observed (0 events)",
		"network: not recorded",
		"3 recorded gaps overlap the trace:",
		"2026-12-16T08:00:01Z to 2026-12-16T08:00:31Z, host, ring_overflow, process, 5 lost",
		"an unknown time to 2026-12-16T08:00:40Z, box box-1, hook_rows_lost, agent, not counted",
		"... and 1 not returned",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "predates #4385") {
		t.Errorf("says the daemon has no coverage although it sent one:\n%s", out)
	}
}

func TestRender_SaysWhenTheDaemonSentNoCoverage(t *testing.T) {
	var buf bytes.Buffer
	if err := Render(&buf, &Report{Container: "b", Session: "s1", Total: 1, Events: []*pb.TraceEvent{prompt("pA", 0)}}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "returned no coverage") {
		t.Fatalf("no note for a daemon without coverage:\n%s", buf.String())
	}
}

func TestJSON_CarriesTheDaemonsCoverage(t *testing.T) {
	r := &Report{Container: "box-1", Session: "s1", Total: 1, Events: []*pb.TraceEvent{prompt("pA", 0)}, Coverage: sampleCoverage()}
	b, err := JSON(r)
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		TraceCoverage struct {
			Status   string            `json:"status"`
			GapCount int               `json:"gapCount"`
			Gaps     []json.RawMessage `json:"gaps"`
		} `json:"trace_coverage"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.TraceCoverage.Status != "TRACE_COVERAGE_STATUS_INCOMPLETE" || out.TraceCoverage.GapCount != 3 || len(out.TraceCoverage.Gaps) != 2 {
		t.Fatalf("%s", b)
	}
}

// A gap's box name comes from the daemon like any recorded value, so it is
// escaped before it reaches a terminal (#4425).
func TestRender_EscapesTheGapsBoxName(t *testing.T) {
	cov := sampleCoverage()
	cov.Gaps[1].ContainerName = "box-1\x1b[2J\u202e"
	var out bytes.Buffer
	if err := Render(&out, &Report{Container: "box-1", Session: "s1", Coverage: cov}); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(out.String(), "\x1b\u202e") {
		t.Fatalf("a control character reached the output:\n%q", out.String())
	}
	if !strings.Contains(out.String(), `box box-1\x1b[2J\u202e,`) {
		t.Fatalf("the escaped box name is missing:\n%q", out.String())
	}
}

// observed_through (#4450) says how far the daemon has read its loss
// counters; the text and the JSON both carry it, and an unset one is said.
func TestRender_ShowsObservedThrough(t *testing.T) {
	cov := sampleCoverage()
	cov.ObservedThrough = at(45)
	var buf bytes.Buffer
	if err := Render(&buf, &Report{Container: "box-1", Session: "s1", Coverage: cov}); err != nil {
		t.Fatal(err)
	}
	if want := "observed through 2026-12-16T08:00:45Z"; !strings.Contains(buf.String(), want) {
		t.Errorf("output lacks %q:\n%s", want, buf.String())
	}
}

func TestRender_SaysWhenNothingIsObserved(t *testing.T) {
	var buf bytes.Buffer
	if err := Render(&buf, &Report{Container: "box-1", Session: "s1", Coverage: sampleCoverage()}); err != nil {
		t.Fatal(err)
	}
	if want := "observed through: not recorded"; !strings.Contains(buf.String(), want) {
		t.Errorf("output lacks %q:\n%s", want, buf.String())
	}
}

func TestJSON_CarriesObservedThrough(t *testing.T) {
	cov := sampleCoverage()
	cov.ObservedThrough = at(45)
	b, err := JSON(&Report{Container: "box-1", Session: "s1", Total: 1, Events: []*pb.TraceEvent{prompt("pA", 0)}, Coverage: cov})
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		TraceCoverage struct {
			ObservedThrough string `json:"observedThrough"`
		} `json:"trace_coverage"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.TraceCoverage.ObservedThrough != "2026-12-16T08:00:45Z" {
		t.Errorf("json lacks observedThrough:\n%s", b)
	}
}

// #4377 Q6: file records whose identity is not covered or not checked are
// named on the file line; the path is what such a record names.
func TestRenderTraceCoverage_FileIdentity(t *testing.T) {
	c := sampleCoverage()
	c.Sources[2] = &pb.TraceSourceCoverage{Source: pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_FILE,
		Status: pb.TraceCoverageStatus_TRACE_COVERAGE_STATUS_COMPLETE, Events: 5, IdentityNotCoveredEvents: 3, IdentityNotCheckedEvents: 1}
	var buf bytes.Buffer
	if err := renderTraceCoverage(&buf, c); err != nil {
		t.Fatal(err)
	}
	want := "file: complete (5 events; file identity not covered for 3, not checked for 1: those records name the file by path only)"
	if !strings.Contains(buf.String(), want) {
		t.Errorf("output lacks %q:\n%s", want, buf.String())
	}
}
