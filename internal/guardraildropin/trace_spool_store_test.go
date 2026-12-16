package guardraildropin

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/footprintai/containarium/internal/trace"
)

// The same spool read twice (a round that stored the rows and then failed to
// remove the file) leaves one copy of each row, filed under the box that was
// read and not the one a row names.
func TestTraceCollector_RealStore(t *testing.T) {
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
	// Unique per run so runs cannot see each other's rows.
	owner := fmt.Sprintf("t%d-%d", os.Getpid(), time.Now().UnixNano())
	name, other := owner+"-container", owner+"-other-container"
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, `DELETE FROM trace_events WHERE container_name LIKE $1`, owner+"%")
	})

	forged := strings.Replace(toolRow(rowID), `{`, `{"containerName":"`+other+`","tenantId":"someone-else",`, 1)
	box := &spoolBox{reads: map[string]string{owner: spoolOut(forged, toolRow(strings.Repeat("c", 32)))}}
	c := newTraceCollector(box, store, hookOnBox(name))
	c.clock = time.Now
	c.tick(ctx)
	c.tick(ctx)
	if st := c.Stats(name); st.LastError != "" {
		t.Fatalf("collect: %s", st.LastError)
	}

	events, total, err := store.Query(ctx, trace.Filter{ContainerName: name, SessionID: "s1", Limit: 10})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if total != 2 || len(events) != 2 {
		t.Fatalf("stored %d events for the box, want 2 (each row once)", total)
	}
	for _, ev := range events {
		if ev.GetTenantId() != owner || ev.GetContainerName() != name {
			t.Errorf("event filed under %q / %q, want %q / %q", ev.GetContainerName(), ev.GetTenantId(), name, owner)
		}
	}
	if _, total, err := store.Query(ctx, trace.Filter{ContainerName: other, SessionID: "s1", Limit: 10}); err != nil || total != 0 {
		t.Errorf("the box a row named got %d events (err %v), want none", total, err)
	}
}
