//go:build integration

package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/footprintai/containarium/internal/app"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// The Postgres VirtualPatchStore against a real database, and that its rows
// survive a restart:
//
//	CONTAINARIUM_TEST_DSN=postgres://... go test -tags=integration ./internal/server/
func TestVirtualPatchStore_Postgres(t *testing.T) {
	dsn := os.Getenv("CONTAINARIUM_TEST_DSN")
	if dsn == "" {
		t.Fatal("CONTAINARIUM_TEST_DSN is unset")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	st, err := NewPostgresVirtualPatchStore(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM virtual_patches`); err != nil {
		t.Fatal(err)
	}
	testVirtualPatchStore(t, st)

	// A second store over the same table, as after a restart.
	again, err := NewPostgresVirtualPatchStore(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	all, err := again.List(ctx, VirtualPatchFilter{})
	if err != nil || len(all) != 4 {
		t.Errorf("after a restart: %v, %v", patchIDs(all), err)
	}
}

// Concurrent creates for one host and CVE: each either stores its patch
// (replacing the one before) or fails with ErrVirtualPatchConflict, which the
// service returns as Aborted; never another error, and one row stays active.
func TestVirtualPatchStore_PostgresConcurrentCreates(t *testing.T) {
	dsn := os.Getenv("CONTAINARIUM_TEST_DSN")
	if dsn == "" {
		t.Fatal("CONTAINARIUM_TEST_DSN is unset")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	st, err := NewPostgresVirtualPatchStore(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM virtual_patches`); err != nil {
		t.Fatal(err)
	}
	created := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for round := range 5 {
		var wg sync.WaitGroup
		errs := make([]error, 8)
		for i := range errs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				p := storedPatch(fmt.Sprintf("r%d-%d", round, i), "alice", "race.example.com", "CVE-2021-44228", created)
				_, errs[i] = st.Create(ctx, p)
			}()
		}
		wg.Wait()
		for i, err := range errs {
			if err != nil && !errors.Is(err, ErrVirtualPatchConflict) {
				t.Errorf("round %d create %d: %v", round, i, err)
			}
		}
		active, err := st.List(ctx, VirtualPatchFilter{ActiveOnly: true})
		if err != nil || len(active) != 1 {
			t.Errorf("round %d: active = %v, %v; want one", round, patchIDs(active), err)
		}
	}
}

func freshVirtualPatchStore(t *testing.T) (*PostgresVirtualPatchStore, *pgxpool.Pool) {
	t.Helper()
	dsn := os.Getenv("CONTAINARIUM_TEST_DSN")
	if dsn == "" {
		t.Fatal("CONTAINARIUM_TEST_DSN is unset")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	st, err := NewPostgresVirtualPatchStore(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM virtual_patches`); err != nil {
		t.Fatal(err)
	}
	return st, pool
}

// The audit bookkeeping of #4113 against a real database.
func TestVirtualPatchStoreAudit_Postgres(t *testing.T) {
	st, _ := freshVirtualPatchStore(t)
	testVirtualPatchStoreAudit(t, st)
}

// A table created before #4113 gains the bookkeeping columns, and its rows
// read as nothing audited yet.
func TestVirtualPatchStore_PostgresUpgradesSchema(t *testing.T) {
	_, pool := freshVirtualPatchStore(t)
	ctx := context.Background()
	if _, err := pool.Exec(ctx, `DROP INDEX virtual_patches_unsettled;
		ALTER TABLE virtual_patches DROP COLUMN audited, DROP COLUMN audit_settled`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO virtual_patches (id, tenant, host, cve_id, active, created_at, patch)
		VALUES ('u0', 'alice', 'u.example.com', 'CVE-2021-44228', TRUE, now(), '{"id":"u0","host":"u.example.com"}')`); err != nil {
		t.Fatal(err)
	}
	upgraded, err := NewPostgresVirtualPatchStore(ctx, pool)
	if err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	if got := unsettledAudits(t, upgraded); len(got) != 1 || len(got["u0"]) != 0 {
		t.Errorf("after the upgrade: %v", got)
	}
}

// Each entry once across a daemon restart, against a real database: a second
// sweeper over a second store on the same table writes nothing again.
func TestVirtualPatchSweeper_PostgresRestart(t *testing.T) {
	st, pool := freshVirtualPatchStore(t)
	f := newVPFixture(t)
	f.srv.store.Store(st)
	log := &fakeAuditLog{}
	routes := routesWith(vpHost)
	p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost, Ttl: durationpb.New(time.Hour)})
	sweepPatches(t, f.sweeper(routes, log))
	f.now = p.GetExpiresAt().AsTime()
	sweepPatches(t, f.sweeper(routes, log))
	want := []string{actCreated, actExpiring, actExpired}
	if got := log.actions(p.GetId()); !slices.Equal(got, want) {
		t.Fatalf("actions = %v, want %v", got, want)
	}

	again, err := NewPostgresVirtualPatchStore(context.Background(), pool)
	if err != nil {
		t.Fatal(err)
	}
	f.srv.store.Store(again)
	sweepPatches(t, f.sweeper(routes, log))
	if got := log.actions(p.GetId()); !slices.Equal(got, want) {
		t.Errorf("after a restart = %v, want %v", got, want)
	}
	if rows, err := again.Unsettled(context.Background()); err != nil || len(rows) != 0 {
		t.Errorf("unsettled after a restart = %d, %v", len(rows), err)
	}
}

// Several daemons on one database (#4115): two sweepers releasing the same
// patch at once end it once; the other keeps the patch as it read it, and the
// next sweep sees it ended.
func TestVirtualPatchSweeper_PostgresConcurrentRelease(t *testing.T) {
	st, _ := freshVirtualPatchStore(t)
	f := newVPFixture(t)
	f.srv.store.Store(st)
	f.now = vpCreated
	// As stored, which is what a sweep reads (a read presents a state).
	p, err := st.Get(context.Background(), f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost}).GetId())
	if err != nil {
		t.Fatal(err)
	}
	now := vpCreated.Add(72 * time.Hour)
	routes := map[string]*app.RouteRecord{vpHost: vpRoute()}

	var ws []*virtualPatchSweeper
	for range 2 {
		h := newScanHistory()
		h.scan(1, nil)
		h.scan(2, nil)
		w := f.srv.newSweeper(nil, nil)
		w.evidence = h.read
		ws = append(ws, w)
	}
	var wg sync.WaitGroup
	results := make([]*pb.VirtualPatch, len(ws))
	for i, w := range ws {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = w.release(context.Background(), st, p, now, routes)
		}()
	}
	wg.Wait()
	won := 0
	for _, r := range results {
		if r.GetState() == pb.VirtualPatchState_VIRTUAL_PATCH_STATE_RELEASED {
			won++
		}
	}
	if won != 1 {
		t.Errorf("%d daemons released the patch, want exactly 1", won)
	}
	if got, err := st.Get(context.Background(), p.GetId()); err != nil || got.GetState() != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_RELEASED {
		t.Errorf("stored state = %v, %v", got.GetState(), err)
	}
}

// A release against a real database (#4115): RELEASED is stored, the patch
// leaves the active list the route sync reads, and virtual_patch.released is
// written once across a restart.
func TestVirtualPatchSweeper_PostgresRelease(t *testing.T) {
	st, pool := freshVirtualPatchStore(t)
	f := newVPFixture(t)
	f.srv.store.Store(st)
	f.now = vpCreated
	log := &fakeAuditLog{}
	h := newScanHistory()
	p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
	h.scan(1, nil)
	h.scan(2, nil)
	f.now = vpCreated.Add(72 * time.Hour)
	sweepPatches(t, f.releaseSweeper(h, log))

	again, err := NewPostgresVirtualPatchStore(context.Background(), pool)
	if err != nil {
		t.Fatal(err)
	}
	f.srv.store.Store(again)
	got, err := again.Get(context.Background(), p.GetId())
	if err != nil || got.GetState() != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_RELEASED {
		t.Fatalf("after a restart: %v, %v", got.GetState(), err)
	}
	if active, err := again.List(context.Background(), VirtualPatchFilter{ActiveOnly: true}); err != nil || len(active) != 0 {
		t.Errorf("active after release = %d, %v", len(active), err)
	}
	sweepPatches(t, f.releaseSweeper(h, log))
	if a := log.actions(p.GetId()); !slices.Equal(a, []string{actCreated, actRelease}) {
		t.Errorf("actions = %v, want [created released]", a)
	}
	if rows, err := again.Unsettled(context.Background()); err != nil || len(rows) != 0 {
		t.Errorf("unsettled = %d, %v", len(rows), err)
	}
}
