package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/footprintai/containarium/internal/guardraildropin"
	"github.com/footprintai/containarium/internal/netbpf"
	"github.com/footprintai/containarium/internal/threatdetect"
	"github.com/footprintai/containarium/internal/trace"
	"github.com/footprintai/containarium/internal/trace/correlate"
	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// traceStoreUnderTest is what the scenario needs of a store: *trace.Store, or
// memTraceStore where there is no Postgres.
type traceStoreUnderTest interface {
	Insert(ctx context.Context, events []*pb.TraceEvent) error
	Query(ctx context.Context, f trace.Filter) ([]*pb.TraceEvent, int, error)
}

// memTraceStore keeps what trace.Prepare lets through, one copy per event id,
// like the real store.
type memTraceStore struct {
	mu     sync.Mutex
	events []*pb.TraceEvent
	err    error
}

func (s *memTraceStore) Insert(_ context.Context, events []*pb.TraceEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	var prepared []*pb.TraceEvent
	for _, ev := range events {
		p, err := trace.Prepare(ev, time.Now())
		if err != nil {
			return err
		}
		prepared = append(prepared, p)
	}
next:
	for _, p := range prepared {
		for _, have := range s.events {
			if have.GetContainerName() == p.GetContainerName() && have.GetEventId() == p.GetEventId() {
				continue next
			}
		}
		s.events = append(s.events, p)
	}
	return nil
}

func (s *memTraceStore) Query(_ context.Context, f trace.Filter) ([]*pb.TraceEvent, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*pb.TraceEvent
	for _, ev := range s.events {
		if ev.GetContainerName() == f.ContainerName && ev.GetSessionId() == f.SessionID && (f.PromptID == "" || ev.GetPromptId() == f.PromptID) {
			out = append(out, ev)
		}
	}
	// The real store's order, cursor, offset and limit.
	sort.Slice(out, func(i, j int) bool {
		return traceKeyLess(out[i].GetOccurredAt().AsTime(), out[i].GetEventId(), out[j])
	})
	start := f.Offset
	if f.After != nil {
		start = sort.Search(len(out), func(i int) bool { return traceKeyLess(f.After.OccurredAt, f.After.EventID, out[i]) })
	}
	start = min(start, len(out))
	end := len(out)
	if f.Limit > 0 {
		end = min(start+f.Limit, end)
	}
	return out[start:end], len(out), nil
}

func (s *memTraceStore) all() []*pb.TraceEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*pb.TraceEvent(nil), s.events...)
}

// fakeProcTree is the live process tree: pid -> {parent, start ticks}.
type fakeProcTree map[uint32][2]uint64

func (f fakeProcTree) Parent(pid uint32) (uint32, uint64, bool) {
	p, ok := f[pid]
	return uint32(p[0]), p[1], ok // #nosec G115 -- test pids
}

// Host pids in the scenario. The agent's client and the SSH user's shell both
// hang off the box's init; 899 is a parent that is gone.
const (
	pidInit, pidClient, pidSSH = 100, 500, 700
	pidGone                    = 899
)

var execTraceT0 = time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)

// execTraceRig is an exec watcher over a fake kernel map with a recorder
// attached, two boxes watched: one in one-session mode, one not.
type execTraceRig struct {
	w        *ExecWatcher
	r        *ExecTraceRecorder
	now      time.Time
	tree     fakeProcTree
	cgroup   map[string]uint64
	box, off string
}

func oneSession(c *incus.ContainerInfo) {
	c.TraceMode = incus.TraceModeOneSession
	c.GuardrailHook = incus.GuardrailHookOn
}

func newExecTraceRig(t *testing.T, store traceInserter, box string) *execTraceRig {
	t.Helper()
	g := &execTraceRig{now: execTraceT0, box: box, off: box + "-off"}
	procRoot, cgroupRoot, ino := fakeTree(t, map[int64]string{100: "lxc.payload." + g.box, 200: "lxc.payload." + g.off})
	g.cgroup = map[string]uint64{g.box: ino["lxc.payload."+g.box], g.off: ino["lxc.payload."+g.off]}
	g.tree = fakeProcTree{pidInit: {1, 10}, pidClient: {pidInit, 50}, pidSSH: {pidInit, 60}}
	g.w = newTestWatcher(t, procRoot, cgroupRoot, newFakeCgroupMap())
	g.w.now = func() time.Time { return g.now }
	g.r = NewExecTraceRecorder(store, g.tree)
	g.r.now = func() time.Time { return g.now }
	g.w.SetTraceRecorder(g.r)
	g.w.Reconcile(g.containers())
	return g
}

func (g *execTraceRig) containers() []incus.ContainerInfo {
	return []incus.ContainerInfo{running(g.box, 100, oneSession), running(g.off, 200, func(c *incus.ContainerInfo) { c.GuardrailHook = incus.GuardrailHookOn })}
}

// exec sends one kernel exec record for box through the watcher at t0+sec.
func (g *execTraceRig) exec(box string, sec int, pid, ppid uint32, argv ...string) {
	g.now = execTraceT0.Add(time.Duration(sec) * time.Second)
	if _, ok := g.tree[pid]; !ok {
		g.tree[pid] = [2]uint64{uint64(ppid), uint64(1000 + pid)}
	}
	g.w.OnExecEvent(context.Background(), netbpf.ExecEvent{
		HostPID: pid, PPID: ppid, CgroupID: g.cgroup[box], Comm: filepath.Base(argv[0]), Filename: argv[0], Argv: argv,
	})
	g.r.drain()
}

// hook is a hook firing in the box at t0+sec: the kernel sees the client
// start the managed hook binary, and the hook writes a row.
func (g *execTraceRig) hook(sec int, pid uint32, session, prompt string) {
	g.exec(g.box, sec, pid, pidClient, guardraildropin.HookBinaryPath, "guardrail", "hook", "UserPromptSubmit")
	g.r.Hook(correlate.Mark{Container: g.box, At: g.now, SessionID: session, PromptID: prompt})
}

// collected is a collection round that covers everything up to t0+sec.
func (g *execTraceRig) collected(sec int, lost bool) {
	g.r.Collected(g.box, execTraceT0.Add(time.Duration(sec)*time.Second), lost)
}

func (g *execTraceRig) flushAt(sec int) {
	g.now = execTraceT0.Add(time.Duration(sec) * time.Second)
	g.r.flush(context.Background(), false)
}

// execsByPID indexes the kernel's events by the process they name.
func execsByPID(t *testing.T, events []*pb.TraceEvent) map[uint32]*pb.TraceEvent {
	t.Helper()
	out := map[uint32]*pb.TraceEvent{}
	for _, ev := range events {
		if ev.GetSource() != pb.TraceEventSource_TRACE_EVENT_SOURCE_EBPF {
			continue
		}
		if ev.GetType() != pb.TraceEventType_TRACE_EVENT_TYPE_PROCESS_EXEC {
			t.Errorf("kernel event %s has type %v", ev.GetEventId(), ev.GetType())
		}
		out[ev.GetProcess().GetHostPid()] = ev
	}
	return out
}

func query(t *testing.T, store traceStoreUnderTest, box, session, prompt string) []*pb.TraceEvent {
	t.Helper()
	evs, _, err := store.Query(context.Background(), trace.Filter{ContainerName: box, SessionID: session, PromptID: prompt, Limit: 1000})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	return evs
}

// runExecTraceScenario drives exec records and hook rows for one session with
// two prompts through the watcher and the recorder into store, and reads the
// trace back: the acceptance criteria of #4383 that concern kernel events.
func runExecTraceScenario(t *testing.T, store traceStoreUnderTest, box string) {
	g := newExecTraceRig(t, store, box)
	const lineage, inferred, unattributed = pb.TraceAttribution_TRACE_ATTRIBUTION_PROCESS_LINEAGE,
		pb.TraceAttribution_TRACE_ATTRIBUTION_BOX_INFERRED, pb.TraceAttribution_TRACE_ATTRIBUTION_UNATTRIBUTED

	g.hook(0, 501, "s1", "pA")
	g.exec(g.box, 1, 510, pidClient, "/bin/bash", "-c", "make & sleep 1000 &")
	g.exec(g.box, 2, 511, 510, "/bin/sleep", "1000") // prompt A's background process
	g.hook(10, 502, "s1", "pB")
	g.exec(g.box, 11, 520, pidClient, "/usr/bin/env", "PASSWORD=leakfake", "deploy")
	g.exec(g.box, 12, 512, 511, "/bin/date")         // the background process, during prompt B
	g.exec(g.box, 12, 701, pidSSH, "/bin/ls", "-la") // a user logged in over SSH
	g.exec(g.box, 13, 901, pidGone, "/bin/true")     // its parent is gone: ancestry unknown
	g.exec(g.off, 13, 950, 949, "/bin/ls")           // a box not in one-session mode

	// The hook rows reach the store through the collector, later than the
	// kernel's records. Until they have, nothing is filed.
	g.flushAt(14)
	if got := query(t, store, g.box, "s1", ""); len(got) != 0 {
		t.Fatalf("%d events filed before the box's hook rows were collected", len(got))
	}
	rows := []*pb.TraceEvent{}
	for i, p := range []string{"pA", "pB"} {
		rows = append(rows, &pb.TraceEvent{
			EventId: "hook-" + p, ContainerName: g.box, TenantId: "t-" + g.box, SessionId: "s1", PromptId: p,
			Type: pb.TraceEventType_TRACE_EVENT_TYPE_PROMPT, Source: pb.TraceEventSource_TRACE_EVENT_SOURCE_HOOK,
			Attribution:    pb.TraceAttribution_TRACE_ATTRIBUTION_DIRECT,
			IdentitySource: pb.TraceIdentitySource_TRACE_IDENTITY_SOURCE_BOX_REPORTED,
			OccurredAt:     timestamppb.New(execTraceT0.Add(time.Duration(i*10) * time.Second)),
		})
	}
	if err := store.Insert(context.Background(), rows); err != nil {
		t.Fatalf("Insert hook rows: %v", err)
	}
	g.collected(20, false)
	g.flushAt(21)

	all := query(t, store, g.box, "s1", "")
	execs := execsByPID(t, all)
	want := map[uint32]struct {
		prompt string
		attr   pb.TraceAttribution
	}{
		501: {"", lineage}, // the hook itself: the client's child, started before its own row
		510: {"pA", lineage},
		511: {"pA", lineage},
		502: {"", lineage},
		520: {"pB", lineage},
		512: {"pA", lineage}, // not prompt B's, though it ran during B
		701: {"", unattributed},
		901: {"", inferred},
	}
	if len(execs) != len(want) {
		t.Errorf("%d kernel events in the session, want %d", len(execs), len(want))
	}
	for pid, w := range want {
		ev := execs[pid]
		if ev == nil {
			t.Errorf("pid %d: no event", pid)
			continue
		}
		if ev.GetPromptId() != w.prompt || ev.GetAttribution() != w.attr {
			t.Errorf("pid %d: prompt %q, %v; want %q, %v", pid, ev.GetPromptId(), ev.GetAttribution(), w.prompt, w.attr)
		}
		if ev.GetContainerName() != g.box || ev.GetTenantId() != "t-"+g.box {
			t.Errorf("pid %d filed under %q / %q, want the daemon's own record of the box", pid, ev.GetContainerName(), ev.GetTenantId())
		}
		if ev.GetIdentitySource() != pb.TraceIdentitySource_TRACE_IDENTITY_SOURCE_BOX_REPORTED {
			t.Errorf("pid %d: identity source %v: its ids come from hook rows", pid, ev.GetIdentitySource())
		}
		if ev.GetIncomplete() {
			t.Errorf("pid %d marked incomplete though nothing was dropped", pid)
		}
	}
	for _, ev := range all {
		// Only a hook row names its own session.
		if direct := ev.GetAttribution() == pb.TraceAttribution_TRACE_ATTRIBUTION_DIRECT; direct != (ev.GetSource() == pb.TraceEventSource_TRACE_EVENT_SOURCE_HOOK) {
			t.Errorf("%s from %v is %v", ev.GetEventId(), ev.GetSource(), ev.GetAttribution())
		}
	}
	// One prompt's page holds its own row and its own processes, in order.
	var pageB []string
	for _, ev := range query(t, store, g.box, "s1", "pB") {
		pageB = append(pageB, fmt.Sprintf("%v:%d", ev.GetType(), ev.GetProcess().GetHostPid()))
	}
	if got := strings.Join(pageB, " "); got != "TRACE_EVENT_TYPE_PROMPT:0 TRACE_EVENT_TYPE_PROCESS_EXEC:520" {
		t.Errorf("prompt B's page: %s", got)
	}
	if ev := execs[520]; ev != nil {
		if strings.Contains(strings.Join(ev.GetArgv(), " "), "leakfake") || len(ev.GetArgv()) != 3 || ev.GetPath() != "/usr/bin/env" {
			t.Errorf("stored argv %q path %q: want it masked and whole", ev.GetArgv(), ev.GetPath())
		}
		if p := ev.GetProcess(); p.GetHostPpid() != pidClient || p.GetStartTicks() != 1520 || p.GetComm() != "env" || ev.GetCgroupId() != g.cgroup[g.box] {
			t.Errorf("process %v cgroup %d", p, ev.GetCgroupId())
		}
	}
	if got := query(t, store, g.off, "s1", ""); len(got) != 0 || g.r.Stats(g.off) != (ExecTraceStats{}) {
		t.Errorf("a box not in one-session mode was recorded: %d events, stats %+v", len(got), g.r.Stats(g.off))
	}
	if st := g.r.Stats(g.box); st.Stored != 8 || st.OverRate+st.Overflow+st.NoPrompt != 0 {
		t.Errorf("stats %+v", st)
	}
	// A second flush files nothing twice.
	g.flushAt(22)
	if again := query(t, store, g.box, "s1", ""); len(again) != len(all) {
		t.Errorf("a second flush changed the trace: %d events, was %d", len(again), len(all))
	}
}

func TestExecTrace_ExecsAndHookRowsToTheStoreAndBack(t *testing.T) {
	runExecTraceScenario(t, &memTraceStore{}, "alice-container")
}

// The same against the real store, where the lane has a database.
func TestExecTrace_ExecsAndHookRowsToTheStoreAndBack_Postgres(t *testing.T) {
	dsn := os.Getenv("CONTAINARIUM_TEST_DSN")
	if dsn == "" {
		t.Skip("set CONTAINARIUM_TEST_DSN to run this against Postgres (the store-integration lane does)")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)
	store, err := trace.NewStore(ctx, pool)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	box := fmt.Sprintf("t%d-%d", os.Getpid(), time.Now().UnixNano())
	t.Cleanup(func() { _, _ = pool.Exec(ctx, `DELETE FROM trace_events WHERE container_name LIKE $1`, box+"%") })
	runExecTraceScenario(t, store, box)
}

// Hook rows that never arrive must not hold an event for ever, and must not
// be guessed at: after the bound the event is filed under the session the box
// is known to run, with no prompt, as inferred and incomplete.
func TestExecTrace_FiledWithoutAPromptWhenHookRowsDoNotArrive(t *testing.T) {
	store := &memTraceStore{}
	g := newExecTraceRig(t, store, "alice-container")
	g.hook(0, 501, "s1", "pA")
	g.exec(g.box, 1, 510, pidClient, "/bin/bash")
	g.exec(g.box, 2, 701, pidSSH, "/bin/ls")

	g.flushAt(int(execTraceMaxHold/time.Second) - 1)
	if n := len(store.all()); n != 0 {
		t.Fatalf("%d events filed inside the bound with no collection round", n)
	}
	g.flushAt(int(execTraceMaxHold/time.Second) + 3)
	execs := execsByPID(t, store.all())
	if ev := execs[510]; ev == nil || ev.GetSessionId() != "s1" || ev.GetPromptId() != "" || !ev.GetIncomplete() ||
		ev.GetAttribution() != pb.TraceAttribution_TRACE_ATTRIBUTION_BOX_INFERRED {
		t.Errorf("the agent's process: %v", ev)
	}
	if ev := execs[701]; ev == nil || ev.GetPromptId() != "" || ev.GetAttribution() != pb.TraceAttribution_TRACE_ATTRIBUTION_UNATTRIBUTED {
		t.Errorf("the SSH user's process: %v", ev)
	}
	if st := g.r.Stats(g.box); st.NoPrompt != 3 || st.Stored != 3 {
		t.Errorf("stats %+v", st)
	}
}

// With hook rows known to be missing, a prompt may have begun that no row
// shows, so no event of that time is given a prompt.
func TestExecTrace_LostHookRowsTakeThePromptAway(t *testing.T) {
	store := &memTraceStore{}
	g := newExecTraceRig(t, store, "alice-container")
	g.hook(0, 501, "s1", "pA")
	g.exec(g.box, 1, 510, pidClient, "/bin/bash")
	g.collected(5, true)
	g.exec(g.box, 6, 511, 510, "/bin/date") // later, but its chain began in the lossy time
	g.collected(10, false)
	g.flushAt(11)
	execs := execsByPID(t, store.all())
	for _, pid := range []uint32{510, 511} {
		if ev := execs[pid]; ev == nil || ev.GetPromptId() != "" || !ev.GetIncomplete() || ev.GetSessionId() != "s1" ||
			ev.GetAttribution() != pb.TraceAttribution_TRACE_ATTRIBUTION_BOX_INFERRED {
			t.Errorf("pid %d: %v", pid, ev)
		}
	}
}

// A box is bounded in what it may file a minute. What is over is counted and
// the next event filed says that events before it are missing; the processes
// are still followed, so a later one is not mistaken for someone else's.
func TestExecTrace_RateBound(t *testing.T) {
	store := &memTraceStore{}
	g := newExecTraceRig(t, store, "alice-container")
	g.hook(0, 501, "s1", "pA")
	g.exec(g.box, 1, 510, pidClient, "/bin/bash")
	g.exec(g.box, 1, 701, pidSSH, "/bin/ls") // others have their own bound
	const over = 5
	for i := 0; i < execTraceAgentPerMinute-2+over; i++ { // the hook and the shell took two
		g.exec(g.box, 2, 511, 510, "/usr/bin/cc", fmt.Sprint(i))
	}
	g.exec(g.box, 61, 512, 511, "/bin/date") // the next minute
	g.collected(70, false)
	g.flushAt(71)

	st := g.r.Stats(g.box)
	if st.OverRate != over || st.Stored != execTraceAgentPerMinute+2 {
		t.Errorf("stats %+v, want %d over the bound and %d stored", st, over, execTraceAgentPerMinute+2)
	}
	execs := execsByPID(t, store.all())
	if ev := execs[512]; ev == nil || !ev.GetIncomplete() || ev.GetPromptId() != "pA" || ev.GetAttribution() != pb.TraceAttribution_TRACE_ATTRIBUTION_PROCESS_LINEAGE {
		t.Errorf("the first event after the gap: %v", ev)
	}
	if ev := execs[701]; ev == nil || ev.GetIncomplete() {
		t.Errorf("the SSH user's event, filed before anything was dropped: %v", ev)
	}
}

// Events waiting for their hook rows are bounded too.
func TestExecTrace_WaitingBound(t *testing.T) {
	store := &memTraceStore{}
	g := newExecTraceRig(t, store, "alice-container")
	g.r.maxPending = 3
	g.collected(100, false)
	for i := 0; i < 5; i++ {
		g.exec(g.box, i, uint32(800+i), pidSSH, "/bin/ls") // #nosec G115 -- test pids
	}
	g.r.mu.Lock()
	waiting := len(g.r.boxes[g.box].pending)
	g.r.mu.Unlock()
	if st := g.r.Stats(g.box); waiting != 3 || st.Overflow != 2 {
		t.Errorf("%d waiting, stats %+v", waiting, st)
	}
	g.exec(g.box, 6, 900, pidSSH, "/bin/ls")
	g.r.flush(context.Background(), false)
	g.exec(g.box, 7, 901, pidSSH, "/bin/ls")
	g.r.flush(context.Background(), false)
	execs := execsByPID(t, store.all())
	if execs[900] != nil || execs[901] == nil || !execs[901].GetIncomplete() {
		t.Errorf("after the gap: 900 %v, 901 %v", execs[900], execs[901])
	}
}

// Records the kernel or the recorder's own queue dropped leave a gap in every
// box's trace.
func TestExecTrace_MissedRecordsMarkAGap(t *testing.T) {
	store := &memTraceStore{}
	g := newExecTraceRig(t, store, "alice-container")
	var lost int64
	g.r.ringLost = func() int64 { return lost }
	g.collected(100, false)
	g.exec(g.box, 1, 801, pidSSH, "/bin/ls")
	lost = 4
	g.r.flush(context.Background(), false)
	g.exec(g.box, 2, 802, pidSSH, "/bin/ls")
	g.r.flush(context.Background(), false)
	execs := execsByPID(t, store.all())
	if execs[801].GetIncomplete() || !execs[802].GetIncomplete() {
		t.Errorf("801 incomplete=%v, 802 incomplete=%v", execs[801].GetIncomplete(), execs[802].GetIncomplete())
	}

	// A full queue drops the record and never blocks the kernel ring's reader.
	g.r.queue = make(chan ExecEventRecord, 1)
	rec := ExecEventRecord{Container: g.box, TenantID: "t", At: g.now, Event: netbpf.ExecEvent{HostPID: 803, PPID: pidSSH}}
	g.r.Offer(rec)
	g.r.Offer(rec)
	if n := g.r.queueDropped.Load(); n != 1 {
		t.Errorf("queue dropped %d, want 1", n)
	}
}

// A store that is down keeps the events for the next flush.
func TestExecTrace_StoreFailureIsRetried(t *testing.T) {
	store := &memTraceStore{err: errors.New("database is down")}
	g := newExecTraceRig(t, store, "alice-container")
	g.exec(g.box, 1, 801, pidSSH, "/bin/ls")
	g.r.flush(context.Background(), true)
	store.mu.Lock()
	store.err = nil
	store.mu.Unlock()
	g.r.flush(context.Background(), false)
	if n := len(store.all()); n != 1 {
		t.Errorf("%d events after the store came back, want 1", n)
	}
}

// A box that leaves one-session mode is forgotten: what it had waiting is
// filed as it stands, and nothing more of it is recorded.
func TestExecTrace_BoxLeavingTheModeIsForgotten(t *testing.T) {
	store := &memTraceStore{}
	g := newExecTraceRig(t, store, "alice-container")
	g.hook(0, 501, "s1", "pA")
	g.exec(g.box, 1, 510, pidClient, "/bin/bash")
	g.w.Reconcile([]incus.ContainerInfo{running(g.box, 100, func(c *incus.ContainerInfo) { c.GuardrailHook = incus.GuardrailHookOn })})
	g.exec(g.box, 2, 511, 510, "/bin/date")
	g.r.Hook(correlate.Mark{Container: g.box, At: g.now, SessionID: "s2", PromptID: "pZ"})
	g.r.flush(context.Background(), false)
	execs := execsByPID(t, store.all())
	if len(execs) != 2 || execs[510] == nil || execs[510].GetPromptId() != "" || !execs[510].GetIncomplete() {
		t.Errorf("filed %v", execs)
	}
	// It is kept a grace period for the file-open records still pending for
	// it (#4383, review of #4404), then forgotten.
	if !g.r.corr.Covered(g.box, time.Time{}) {
		t.Error("the correlation forgot the box before its pending file opens closed")
	}
	g.flushAt(2 + int(execTraceLeaveGrace/time.Second))
	if g.r.corr.Covered(g.box, time.Time{}) {
		t.Error("the correlation still knows the box")
	}
}

// The loop follows queued records and files what is still waiting when it
// stops.
func TestExecTrace_LoopFilesWhatIsLeftOnStop(t *testing.T) {
	store := &memTraceStore{}
	g := newExecTraceRig(t, store, "alice-container")
	g.r.Start(context.Background())
	g.w.OnExecEvent(context.Background(), netbpf.ExecEvent{
		HostPID: 801, PPID: pidSSH, CgroupID: g.cgroup[g.box], Filename: "/bin/ls", Argv: []string{"/bin/ls"},
	})
	g.r.Stop()
	if n := len(store.all()); n != 1 {
		t.Errorf("%d events filed on stop, want 1", n)
	}
}

func TestExecTrace_InvalidTextDoesNotPoisonABatch(t *testing.T) {
	store := &memTraceStore{}
	g := newExecTraceRig(t, store, "alice-container")
	g.exec(g.box, 1, 801, pidSSH, "/bin/\xffls", "a\xfe")
	g.r.flush(context.Background(), true)
	ev := execsByPID(t, store.all())[801]
	if ev == nil || !strings.ContainsRune(ev.GetPath(), 0xfffd) || !strings.ContainsRune(ev.GetArgv()[1], 0xfffd) || !strings.ContainsRune(ev.GetProcess().GetComm(), 0xfffd) {
		t.Errorf("event %v: want invalid bytes replaced", ev)
	}
}

func TestProcParents(t *testing.T) {
	root := t.TempDir()
	write := func(pid, stat string) {
		if err := os.MkdirAll(filepath.Join(root, pid), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, pid, "stat"), []byte(stat), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// A comm with spaces and a parenthesis must not shift the fields.
	write("4242", "4242 (a) b (c) S 4000 4242 4242 0 -1 4194304 100 0 0 0 1 2 0 0 20 0 1 0 987654 1000 10 18446744073709551615\n")
	write("7", "7 (short) S\n")
	p := procParents{root: root}
	if ppid, start, ok := p.Parent(4242); !ok || ppid != 4000 || start != 987654 {
		t.Errorf("Parent(4242) = %d, %d, %v", ppid, start, ok)
	}
	if _, _, ok := p.Parent(7); ok {
		t.Error("a stat line that is too short was accepted")
	}
	if _, _, ok := p.Parent(99); ok {
		t.Error("a process that is gone was reported")
	}
}

// openRecord is a closed file-open record as the workspace watch hands it
// over: no session, UNATTRIBUTED.
func openRecord(box string, sec int, pid uint32, start uint64) *pb.TraceEvent {
	return &pb.TraceEvent{
		EventId: fmt.Sprintf("file-open-%d", pid), ContainerName: box, TenantId: "t-" + box,
		Process: &pb.TraceProcess{HostPid: pid, StartTicks: start},
		Source:  pb.TraceEventSource_TRACE_EVENT_SOURCE_EBPF, Type: pb.TraceEventType_TRACE_EVENT_TYPE_FILE_OPEN,
		Attribution: pb.TraceAttribution_TRACE_ATTRIBUTION_UNATTRIBUTED,
		OccurredAt:  timestamppb.New(execTraceT0.Add(time.Duration(sec) * time.Second)),
		Path:        "/workspace/a.go",
	}
}

// A file open is the opening process's: it carries that process's session and
// prompt, by the same rules as the process's own exec event.
func TestExecTrace_AttributeOpen(t *testing.T) {
	g := newExecTraceRig(t, &memTraceStore{}, "alice-container")
	g.hook(0, 501, "s1", "pA")
	g.exec(g.box, 1, 510, pidClient, "/bin/bash")
	// 530 is forked by the client during prompt A and opens a file at t+6, but
	// starts its first program only during prompt B, at t+12.
	g.tree[530] = [2]uint64{pidClient, 1530}
	g.hook(10, 502, "s1", "pB")
	g.exec(g.box, 12, 530, pidClient, "/usr/bin/git")
	g.collected(20, false)
	delete(g.tree, 510) // it has exited by the time its record closes

	const lineage, inferred, unattributed = pb.TraceAttribution_TRACE_ATTRIBUTION_PROCESS_LINEAGE,
		pb.TraceAttribution_TRACE_ATTRIBUTION_BOX_INFERRED, pb.TraceAttribution_TRACE_ATTRIBUTION_UNATTRIBUTED
	cases := map[string]struct {
		ev         *pb.TraceEvent
		session    string
		prompt     string
		attr       pb.TraceAttribution
		incomplete bool
	}{
		"prompt A's process, opening during prompt B": {openRecord(g.box, 12, 510, 1510), "s1", "pA", lineage, false},
		"Claude Code client opening during prompt B":  {openRecord(g.box, 12, pidClient, 50), "s1", "", lineage, false},
		"the SSH user's shell":                        {openRecord(g.box, 12, pidSSH, 60), "s1", "", unattributed, false},
		"an earlier holder of the SSH shell's pid":    {openRecord(g.box, 12, pidSSH, 59), "s1", "", inferred, false},
		"a process never seen starting":               {openRecord(g.box, 12, 950, 7), "s1", "", inferred, false},
		"later than the hook rows collected so far":   {openRecord(g.box, 30, 510, 1510), "s1", "", inferred, true},
		// Its chain is anchored at an exec after the open: that anchor's prompt
		// (B) is not the open's, and nothing earlier names A.
		"opening before its first program start, a prompt earlier": {openRecord(g.box, 6, 530, 1530), "s1", "", inferred, false},
		"opening after its first program start":                    {openRecord(g.box, 14, 530, 1530), "s1", "pB", lineage, false},
	}
	for name, tc := range cases {
		if !g.r.AttributeOpen(tc.ev) {
			t.Errorf("%s: not attributed", name)
		}
		if tc.ev.GetSessionId() != tc.session || tc.ev.GetPromptId() != tc.prompt || tc.ev.GetAttribution() != tc.attr || tc.ev.GetIncomplete() != tc.incomplete {
			t.Errorf("%s: session %q prompt %q %v incomplete=%v", name, tc.ev.GetSessionId(), tc.ev.GetPromptId(), tc.ev.GetAttribution(), tc.ev.GetIncomplete())
		}
		if _, err := trace.Prepare(tc.ev, time.Now()); err != nil {
			t.Errorf("%s: the store would refuse it: %v", name, err)
		}
	}
	// A box not in one-session mode keeps its record as it was.
	other := openRecord(g.off, 12, 510, 1510)
	if g.r.AttributeOpen(other) || other.GetSessionId() != "" || other.GetAttribution() != unattributed {
		t.Errorf("a box not in one-session mode was attributed: %v", other)
	}
}

// A one-session box that stops while a file-open record is still pending:
// the record, closing after the stop, keeps its session and prompt, within a
// grace period (#4383, review of #4404). After it the box is not followed.
func TestExecTrace_AttributeOpenAfterTheBoxStopped(t *testing.T) {
	g := newExecTraceRig(t, &memTraceStore{}, "alice-container")
	g.hook(0, 501, "s1", "pA")
	g.exec(g.box, 1, 510, pidClient, "/bin/bash")
	g.collected(20, false)
	rec := openRecord(g.box, 12, 510, 1510)
	g.r.NoteOpen(rec)
	g.now = execTraceT0.Add(30 * time.Second)
	g.r.SetBoxes(nil) // the box stopped, or left the mode while still running
	// An open made after the box left is not one the mode licenses, even
	// within the grace period and with its process still known.
	afterLeave := openRecord(g.box, 40, 510, 1510)
	afterLeave.EventId = "file-open-after-leave"
	g.r.NoteOpen(afterLeave)
	g.flushAt(100)
	if g.r.AttributeOpen(afterLeave) || afterLeave.GetSessionId() != "" || afterLeave.GetPromptId() != "" {
		t.Errorf("an open after the box left was attributed: %v", afterLeave)
	}
	delete(g.tree, 510)
	if !g.r.AttributeOpen(rec) || rec.GetSessionId() != "s1" || rec.GetPromptId() != "pA" ||
		rec.GetAttribution() != pb.TraceAttribution_TRACE_ATTRIBUTION_PROCESS_LINEAGE || rec.GetIncomplete() {
		t.Errorf("record after the stop: %v", rec)
	}
	g.flushAt(30 + int(execTraceLeaveGrace/time.Second) + 1)
	late := openRecord(g.box, 12, 510, 1510)
	if g.r.AttributeOpen(late) || late.GetSessionId() != "" {
		t.Errorf("a box past its grace period was attributed: %v", late)
	}
}

// A box that comes back within the grace period starts afresh: nothing from
// before the stop is carried into it.
func TestExecTrace_BoxBackWithinTheGraceStartsAfresh(t *testing.T) {
	g := newExecTraceRig(t, &memTraceStore{}, "alice-container")
	g.hook(0, 501, "s1", "pA")
	g.exec(g.box, 1, 510, pidClient, "/bin/bash")
	g.collected(5, false)
	g.r.SetBoxes(nil)
	g.w.Reconcile(g.containers())
	rec := openRecord(g.box, 3, 510, 1510)
	if !g.r.AttributeOpen(rec) || rec.GetPromptId() != "" || rec.GetSessionId() != "" {
		t.Errorf("state from before the stop was used: %v", rec)
	}
}

// The opening process's lineage is taken when the file is opened (#4383,
// review of #4404): a process that opens a file during prompt A, is then
// reparented and starts another program before the record closes keeps
// prompt A on that record; its opens after the new program get the new
// lineage, even when the kernel's exec record is followed after them.
func TestExecTrace_OpenLineageIsTakenAtOpenTime(t *testing.T) {
	g := newExecTraceRig(t, &memTraceStore{}, "alice-container")
	g.hook(0, 501, "s1", "pA")
	g.exec(g.box, 1, 510, pidClient, "/bin/bash")
	g.hook(10, 502, "s1", "pB")

	before := openRecord(g.box, 12, 510, 1510)
	g.r.NoteOpen(before)
	after := openRecord(g.box, 16, 510, 1510)
	after.EventId = "file-open-after"
	g.r.NoteOpen(after) // seen before the exec record below is followed

	g.tree[510] = [2]uint64{pidInit, 1510} // its parent exited: reparented
	g.exec(g.box, 15, 510, pidInit, "/bin/sh")
	g.collected(20, false)

	if !g.r.AttributeOpen(before) || before.GetPromptId() != "pA" ||
		before.GetAttribution() != pb.TraceAttribution_TRACE_ATTRIBUTION_PROCESS_LINEAGE {
		t.Errorf("open before the reparent: %v", before)
	}
	if !g.r.AttributeOpen(after) || after.GetPromptId() != "" ||
		after.GetAttribution() != pb.TraceAttribution_TRACE_ATTRIBUTION_UNATTRIBUTED {
		t.Errorf("open after the new program: %v", after)
	}
}

// A forked child that never starts a program and has exited by the time its
// record closes keeps the lineage it had when it opened the file.
func TestExecTrace_OpenByAnExitedForkKeepsItsLineage(t *testing.T) {
	g := newExecTraceRig(t, &memTraceStore{}, "alice-container")
	g.hook(0, 501, "s1", "pA")
	g.exec(g.box, 1, 510, pidClient, "/bin/bash")
	g.tree[530] = [2]uint64{510, 1530} // forked by 510, never exec'd
	rec := openRecord(g.box, 12, 530, 1530)
	g.r.NoteOpen(rec)
	delete(g.tree, 530)
	g.collected(20, false)
	if !g.r.AttributeOpen(rec) || rec.GetPromptId() != "pA" ||
		rec.GetAttribution() != pb.TraceAttribution_TRACE_ATTRIBUTION_PROCESS_LINEAGE {
		t.Errorf("open by an exited fork: %v", rec)
	}
}

// The open-time lineage and #4404's anchor rule hold together. A child the
// client forked during prompt A opens a file at t+6 and starts its first
// program during prompt B, at t+12. Noted when it was seen, the open keeps the
// lineage it had then: the client's, which names the session but, with no
// program start yet, no prompt. Noted only after the exec was followed, the
// lineage taken is anchored at t+12, after the open, so B is not named and the
// open is BOX_INFERRED, as it is when nothing was noted at all.
func TestExecTrace_OpenBeforeTheFirstProgramStart(t *testing.T) {
	inferred, lineage := pb.TraceAttribution_TRACE_ATTRIBUTION_BOX_INFERRED, pb.TraceAttribution_TRACE_ATTRIBUTION_PROCESS_LINEAGE
	cases := map[string]struct {
		noteBefore, noteAfter bool
		prompt                string
		attribution           pb.TraceAttribution
	}{
		"noted when it was seen":            {noteBefore: true, prompt: "", attribution: lineage},
		"noted after the exec was followed": {noteAfter: true, prompt: "", attribution: inferred},
		"never noted":                       {prompt: "", attribution: inferred},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			g := newExecTraceRig(t, &memTraceStore{}, "alice-container")
			g.hook(0, 501, "s1", "pA")
			g.exec(g.box, 1, 510, pidClient, "/bin/bash")
			g.tree[530] = [2]uint64{pidClient, 1530} // forked by the client
			rec := openRecord(g.box, 6, 530, 1530)
			if tc.noteBefore {
				g.r.NoteOpen(rec)
			}
			g.hook(10, 502, "s1", "pB")
			g.exec(g.box, 12, 530, pidClient, "/usr/bin/git")
			if tc.noteAfter {
				g.r.NoteOpen(rec)
			}
			g.collected(20, false)
			if !g.r.AttributeOpen(rec) {
				t.Fatal("not attributed")
			}
			if rec.GetSessionId() != "s1" || rec.GetPromptId() != tc.prompt || rec.GetAttribution() != tc.attribution {
				t.Errorf("got session %q prompt %q %v, want s1 %q %v", rec.GetSessionId(), rec.GetPromptId(), rec.GetAttribution(), tc.prompt, tc.attribution)
			}
		})
	}
}

// What is kept of opens is bounded in time: a process that has not opened a
// file for the grace period is forgotten.
func TestExecTrace_OpenLineagesAreForgotten(t *testing.T) {
	g := newExecTraceRig(t, &memTraceStore{}, "alice-container")
	g.hook(0, 501, "s1", "pA")
	g.exec(g.box, 1, 510, pidClient, "/bin/bash")
	g.r.NoteOpen(openRecord(g.box, 12, 510, 1510))
	if n := len(g.r.boxes[g.box].opens); n != 1 {
		t.Fatalf("%d processes kept, want 1", n)
	}
	g.flushAt(12 + int(execTraceLeaveGrace/time.Second) + 1)
	if n := len(g.r.boxes[g.box].opens); n != 0 {
		t.Errorf("%d processes kept after the grace period, want 0", n)
	}
}

// #4418: the daemon's own commands in a box carry, in the kernel record, the
// host pid of the exec session they entered the box through. Every process of
// such a round is filed UNATTRIBUTED, even once all its parents are gone; the
// same commands started in the box are filed as before. None is dropped.
func TestExecTrace_DaemonExecRoundIsUnattributed(t *testing.T) {
	store := &memTraceStore{}
	g := newExecTraceRig(t, store, "alice-container")
	g.hook(0, 501, "s1", "pA")
	// gone sends a record for a process that exited, with its parents,
	// before the recorder followed it.
	gone := func(sec int, pid, ppid, entry uint32, argv ...string) {
		g.now = execTraceT0.Add(time.Duration(sec) * time.Second)
		g.w.OnExecEvent(context.Background(), netbpf.ExecEvent{
			HostPID: pid, PPID: ppid, CgroupID: g.cgroup[g.box], Comm: filepath.Base(argv[0]), Filename: argv[0], Argv: argv, HostEntryPID: entry,
		})
		g.r.drain()
	}
	const entry = 800
	gone(1, entry, 799, entry, "/usr/bin/timeout", "-k", "2", "10", "sh", "-c", "x")
	gone(1, 801, entry, entry, "/bin/sh", "-c", "x")
	gone(1, 803, 802, entry, "/usr/bin/getent", "passwd", "u") // 802: a subshell, never exec'd
	gone(1, 804, 801, entry, "/usr/bin/flock", "-w", "5", "9")
	// The same command lines started in the box, with no entry.
	gone(2, 811, 810, 0, "/usr/bin/timeout", "-k", "2", "10", "sh", "-c", "x")
	gone(2, 813, 812, 0, "/usr/bin/getent", "passwd", "u")
	g.collected(5, false)
	g.flushAt(6)

	execs := execsByPID(t, store.all())
	for _, pid := range []uint32{entry, 801, 803, 804} {
		if ev := execs[pid]; ev == nil || ev.GetAttribution() != pb.TraceAttribution_TRACE_ATTRIBUTION_UNATTRIBUTED ||
			ev.GetSessionId() != "s1" || ev.GetPromptId() != "" {
			t.Errorf("daemon's process %d: %v", pid, ev)
		}
	}
	for _, pid := range []uint32{811, 813} {
		if ev := execs[pid]; ev == nil || ev.GetAttribution() != pb.TraceAttribution_TRACE_ATTRIBUTION_BOX_INFERRED {
			t.Errorf("box's process %d: %v", pid, ev)
		}
	}
	if st := g.r.Stats(g.box); st.Stored != 7 {
		t.Errorf("stats %+v, want all 7 execs stored", st)
	}
}

// A client that could not be read at its first hook is BOX_INFERRED (#4412).
// Once a later hook reads it, its opens from then on are the agent's again,
// though it has been opening files all along; the earlier open stays as it was.
func TestExecTrace_OpenLineageRecoversWhenTheClientIsReread(t *testing.T) {
	g := newExecTraceRig(t, &memTraceStore{}, "alice-container")
	delete(g.tree, pidClient)
	g.hook(0, 501, "s1", "pA")
	g.tree[pidClient] = [2]uint64{pidInit, 50}
	before := openRecord(g.box, 2, pidClient, 50)
	g.r.NoteOpen(before)
	g.hook(10, 502, "s1", "pB")
	after := openRecord(g.box, 12, pidClient, 50)
	after.EventId = "file-open-after"
	g.r.NoteOpen(after)
	g.collected(20, false)

	if !g.r.AttributeOpen(before) || before.GetAttribution() != pb.TraceAttribution_TRACE_ATTRIBUTION_BOX_INFERRED {
		t.Errorf("open before the client was read: %v", before)
	}
	if !g.r.AttributeOpen(after) || after.GetSessionId() != "s1" ||
		after.GetAttribution() != pb.TraceAttribution_TRACE_ATTRIBUTION_PROCESS_LINEAGE {
		t.Errorf("open after the client was read: %v", after)
	}
}

// A short command the client ran that exited before its exec was followed
// keeps its lineage on its own opens, and does not pass it to a later holder
// of its pid (#4492). The exec's stamp bounds its start time.
func TestExecTrace_ReusedPIDOfAnExitedCommandIsNotItsLineage(t *testing.T) {
	g := newExecTraceRig(t, &memTraceStore{}, "alice-container")
	g.w.bootTicks = func() (threatdetect.ProcStartTicks, error) { return 2000, nil }
	g.hook(0, 501, "s1", "pA")
	// 510 is gone when its exec is followed: its start cannot be read.
	g.now = execTraceT0.Add(time.Second)
	g.w.OnExecEvent(context.Background(), netbpf.ExecEvent{
		HostPID: 510, PPID: pidClient, CgroupID: g.cgroup[g.box], Comm: "true", Filename: "/bin/true", Argv: []string{"/bin/true"},
	})
	g.r.drain()
	g.hook(10, 502, "s1", "pB")
	g.collected(20, false)

	own := openRecord(g.box, 2, 510, 1990)
	if !g.r.AttributeOpen(own) || own.GetPromptId() != "pA" ||
		own.GetAttribution() != pb.TraceAttribution_TRACE_ATTRIBUTION_PROCESS_LINEAGE {
		t.Errorf("open by the short command: %v", own)
	}
	// An SSH user's process gets pid 510 later.
	g.tree[510] = [2]uint64{pidSSH, 2500}
	reused := openRecord(g.box, 12, 510, 2500)
	if !g.r.AttributeOpen(reused) || reused.GetPromptId() != "" ||
		reused.GetAttribution() == pb.TraceAttribution_TRACE_ATTRIBUTION_PROCESS_LINEAGE {
		t.Errorf("open by a later holder of the pid: %v", reused)
	}
}

// execGone sends a kernel exec record for a process that is not in the live
// tree when the recorder follows it, at t0+sec.
func (g *execTraceRig) execGone(sec int, pid, ppid uint32) {
	g.now = execTraceT0.Add(time.Duration(sec) * time.Second)
	g.w.OnExecEvent(context.Background(), netbpf.ExecEvent{
		HostPID: pid, PPID: ppid, CgroupID: g.cgroup[g.box], Comm: "true", Filename: "/bin/true", Argv: []string{"/bin/true"},
	})
}

// A later holder of the pid whose open was noted before a delayed exec of the
// short command was followed keeps its own lineage: the exec does not replace
// it with the command's (#4492, review of #4495).
func TestExecTrace_DelayedExecDoesNotReplaceALaterHoldersOpenLineage(t *testing.T) {
	g := newExecTraceRig(t, &memTraceStore{}, "alice-container")
	g.w.bootTicks = func() (threatdetect.ProcStartTicks, error) { return 2000, nil }
	g.hook(0, 501, "s1", "pA")
	g.execGone(1, 510, pidClient) // queued, not yet followed
	g.tree[510] = [2]uint64{pidSSH, 2500}
	reused := openRecord(g.box, 3, 510, 2500)
	g.r.NoteOpen(reused)
	delete(g.tree, 510)
	g.r.drain()
	g.collected(20, false)
	if !g.r.AttributeOpen(reused) || reused.GetPromptId() != "" ||
		reused.GetAttribution() == pb.TraceAttribution_TRACE_ATTRIBUTION_PROCESS_LINEAGE {
		t.Errorf("open by a later holder of the pid: %v", reused)
	}
	own := openRecord(g.box, 2, 510, 1990)
	if !g.r.AttributeOpen(own) || own.GetPromptId() != "pA" ||
		own.GetAttribution() != pb.TraceAttribution_TRACE_ATTRIBUTION_PROCESS_LINEAGE {
		t.Errorf("open by the short command: %v", own)
	}
}

// A start read after the exec's stamp is a later holder's, not the exec'd
// process's: a second exec of the same short command keeps its chain's
// prompt even when the pid has been taken again by the time it is followed
// (review of #4495).
func TestExecTrace_StartReadAfterTheStampIsNotTheExecs(t *testing.T) {
	store := &memTraceStore{}
	g := newExecTraceRig(t, store, "alice-container")
	g.w.bootTicks = func() (threatdetect.ProcStartTicks, error) { return 2000, nil }
	g.hook(0, 501, "s1", "pA")
	g.execGone(1, 510, pidClient)
	g.r.drain()
	g.hook(5, 502, "s1", "pB")
	g.execGone(6, 510, pidClient) // the same process, running another program
	g.tree[510] = [2]uint64{pidSSH, 2500}
	g.r.drain()
	g.collected(20, false)
	g.flushAt(30)
	n := 0
	for _, ev := range store.all() {
		if ev.GetProcess().GetHostPid() != 510 {
			continue
		}
		n++
		if ev.GetPromptId() != "pA" || ev.GetProcess().GetStartTicks() != 0 {
			t.Errorf("exec of the short command: %v", ev)
		}
	}
	if n != 2 {
		t.Fatalf("%d execs of pid 510 filed, want 2", n)
	}
}

// A process whose start is one tick past the exec's stamp is still the exec'd
// one: the stamp's documented clock skew applies here too (review of #4495).
func TestExecTrace_StartOneTickPastTheStampIsKept(t *testing.T) {
	store := &memTraceStore{}
	g := newExecTraceRig(t, store, "alice-container")
	g.w.bootTicks = func() (threatdetect.ProcStartTicks, error) { return 2000, nil }
	g.hook(0, 501, "s1", "pA")
	g.tree[510] = [2]uint64{pidClient, 2000 + execStampSlackTicks}
	g.exec(g.box, 1, 510, pidClient, "/bin/true")
	g.collected(20, false)
	g.flushAt(30)
	ev := execsByPID(t, store.all())[510]
	if ev.GetProcess().GetStartTicks() != 2000+execStampSlackTicks {
		t.Errorf("exec of 510: %v", ev)
	}
}

// A re-exec whose stamp failed keeps the bound an earlier exec of the same
// process had, so it does not replace a later holder's open-time lineage
// (review of #4495).
func TestExecTrace_ReExecWithNoStampKeepsTheEarlierBound(t *testing.T) {
	g := newExecTraceRig(t, &memTraceStore{}, "alice-container")
	stamps := []threatdetect.ProcStartTicks{1000, 2000} // the hook's, then 510's
	g.w.bootTicks = func() (threatdetect.ProcStartTicks, error) {
		if len(stamps) == 0 {
			return 0, errors.New("clock_gettime: EINVAL")
		}
		v := stamps[0]
		stamps = stamps[1:]
		return v, nil
	}
	g.hook(0, 501, "s1", "pA")
	g.execGone(1, 510, pidClient)
	g.r.drain()
	g.execGone(3, 510, pidClient) // the same process again, no stamp; queued
	g.tree[510] = [2]uint64{pidSSH, 2500}
	reused := openRecord(g.box, 4, 510, 2500)
	g.r.NoteOpen(reused)
	delete(g.tree, 510)
	g.r.drain()
	g.collected(20, false)
	if !g.r.AttributeOpen(reused) || reused.GetPromptId() != "" ||
		reused.GetAttribution() == pb.TraceAttribution_TRACE_ATTRIBUTION_PROCESS_LINEAGE {
		t.Errorf("open by a later holder of the pid: %v", reused)
	}
}
