package trace

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func testStore(t *testing.T) (*Store, *pgxpool.Pool, string) {
	t.Helper()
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
	s, err := NewStore(ctx, pool)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	// Unique per run so runs cannot see each other's rows.
	box := fmt.Sprintf("t%d-%d", os.Getpid(), time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, `DELETE FROM trace_events WHERE container_name LIKE $1`, box+"%")
	})
	return s, pool, box
}

func ids(evs []*pb.TraceEvent) []string {
	var out []string
	for _, e := range evs {
		out = append(out, e.GetEventId())
	}
	return out
}

func TestStore_QueryBySessionAndPrompt(t *testing.T) {
	s, pool, box := testStore(t)
	ctx := context.Background()
	at := func(id, session, prompt string, sec int) *pb.TraceEvent {
		e := validEvent(box, id)
		e.SessionId, e.PromptId = session, prompt
		e.OccurredAt = timestamppb.New(t0.Add(time.Duration(sec) * time.Second))
		return e
	}
	other := validEvent(box+"-other", "x")
	err := s.Insert(ctx, []*pb.TraceEvent{at("b", "s1", "p2", 2), at("a", "s1", "p1", 1), at("c", "s2", "p1", 3), other})
	if err != nil {
		t.Fatalf("Insert: %v", err)
	}
	// A repeated id is stored once.
	if err := s.Insert(ctx, []*pb.TraceEvent{at("a", "s1", "p1", 1)}); err != nil {
		t.Fatalf("Insert again: %v", err)
	}

	// A new Store reads what the old one wrote, as after a daemon restart.
	s2, err := NewStore(ctx, pool)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	got, total, err := s2.Query(ctx, Filter{ContainerName: box, SessionID: "s1", Limit: 10})
	if err != nil || total != 2 || fmt.Sprint(ids(got)) != "[a b]" {
		t.Fatalf("session s1 = %v total %d err %v; want [a b], 2", ids(got), total, err)
	}
	got, total, err = s2.Query(ctx, Filter{ContainerName: box, SessionID: "s1", PromptID: "p2", Limit: 10})
	if err != nil || total != 1 || fmt.Sprint(ids(got)) != "[b]" {
		t.Fatalf("prompt p2 = %v total %d err %v", ids(got), total, err)
	}
	got, total, err = s2.Query(ctx, Filter{ContainerName: box, SessionID: "s1", Limit: 1, Offset: 1})
	if err != nil || total != 2 || fmt.Sprint(ids(got)) != "[b]" {
		t.Fatalf("page 2 = %v total %d err %v", ids(got), total, err)
	}
}

func TestStore_InsertRejectsWholeBatch(t *testing.T) {
	s, _, box := testStore(t)
	ctx := context.Background()
	bad := validEvent(box, "bad")
	bad.TenantId = ""
	if err := s.Insert(ctx, []*pb.TraceEvent{validEvent(box, "good"), bad}); err == nil {
		t.Fatal("accepted an invalid event")
	}
	if _, total, _ := s.Query(ctx, Filter{ContainerName: box, SessionID: "s1", Limit: 10}); total != 0 {
		t.Fatalf("stored %d events from a rejected batch", total)
	}
}

// An aggregated file-open record keeps its identity, period, count and
// incomplete mark through the store, and storing it twice stores it once.
func TestStore_FileOpenRecordRoundTrip(t *testing.T) {
	s, _, box := testStore(t)
	ctx := context.Background()
	a := NewOpenAggregator(FileOpenWindow, 0)
	for _, sec := range []time.Duration{1, 5} {
		ev := open(sec*time.Second, withPrompt("s1", "p1"))
		ev.ContainerName = box
		if err := a.Add(ev); err != nil {
			t.Fatal(err)
		}
	}
	a.MarkLost()
	recs := a.Flush()
	for i := 0; i < 2; i++ {
		if err := s.Insert(ctx, recs); err != nil {
			t.Fatalf("Insert #%d: %v", i, err)
		}
	}
	got, total, err := s.Query(ctx, Filter{ContainerName: box, SessionID: "s1", Limit: 10})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if total != 1 || len(got) != 1 {
		t.Fatalf("total = %d, rows = %d, want 1", total, len(got))
	}
	r := got[0]
	if r.GetCount() != 2 || !r.GetIncomplete() || r.GetFile().GetInode() != 1001 ||
		!r.GetLastSeenAt().AsTime().Equal(openT0.Add(5*time.Second)) {
		t.Fatalf("record did not round-trip: %v", r)
	}
}

// Paging by cursor is not moved by rows filed or removed between two pages
// (#4424): a row filed behind the cursor is not returned again, and a row
// removed from a page already read does not make the next page skip one.
func TestStore_CursorPagingUnderInsertAndDelete(t *testing.T) {
	s, pool, box := testStore(t)
	ctx := context.Background()
	at := func(id string, d time.Duration) *pb.TraceEvent {
		e := validEvent(box, id)
		e.OccurredAt = timestamppb.New(t0.Add(d))
		return e
	}
	var evs []*pb.TraceEvent
	for i := range 6 {
		// Nanoseconds the column does not keep, and two events per
		// microsecond, so the cursor must compare at stored precision and
		// break ties by event_id.
		evs = append(evs, at(fmt.Sprintf("e%d", i), time.Duration(i/2)*time.Second+789*time.Nanosecond))
	}
	if err := s.Insert(ctx, evs); err != nil {
		t.Fatal(err)
	}
	f := Filter{ContainerName: box, SessionID: "s1", Limit: 2}
	page1, _, err := s.Query(ctx, f)
	if err != nil || fmt.Sprint(ids(page1)) != "[e0 e1]" {
		t.Fatalf("page 1 = %v, %v", ids(page1), err)
	}
	last := page1[len(page1)-1]
	f.After = &Cursor{OccurredAt: last.GetOccurredAt().AsTime(), EventID: last.GetEventId()}

	// Insert: a late record behind the cursor. Paging by offset 2 would
	// now return e1 again.
	if err := s.Insert(ctx, []*pb.TraceEvent{at("a-late", 0)}); err != nil {
		t.Fatal(err)
	}
	page2, total, err := s.Query(ctx, f)
	if err != nil || fmt.Sprint(ids(page2)) != "[e2 e3]" || total != 7 {
		t.Fatalf("after an insert, page 2 = %v total %d, %v; want [e2 e3] 7", ids(page2), total, err)
	}

	// Delete: retention removes the rows already read. Paging by offset 4
	// would now skip e4 and e5.
	if _, err := pool.Exec(ctx, `DELETE FROM trace_events WHERE container_name = $1 AND event_id IN ('e0', 'e1', 'a-late')`, box); err != nil {
		t.Fatal(err)
	}
	last = page2[len(page2)-1]
	f.After = &Cursor{OccurredAt: last.GetOccurredAt().AsTime(), EventID: last.GetEventId()}
	page3, total, err := s.Query(ctx, f)
	if err != nil || fmt.Sprint(ids(page3)) != "[e4 e5]" || total != 4 {
		t.Fatalf("after a delete, page 3 = %v total %d, %v; want [e4 e5] 4", ids(page3), total, err)
	}
}
