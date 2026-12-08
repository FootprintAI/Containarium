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
	"github.com/footprintai/containarium/internal/audit"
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
	p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost, Ttl: durationpb.New(time.Hour)})
	sweepPatches(t, f.sweeper(log))
	f.now = p.GetExpiresAt().AsTime()
	sweepPatches(t, f.sweeper(log))
	want := []string{actCreated, actExpiring, actExpired}
	if got := log.actions(p.GetId()); !slices.Equal(got, want) {
		t.Fatalf("actions = %v, want %v", got, want)
	}
	if d := log.detail(t, p.GetId(), actExpired); d.EndedAt == "" {
		t.Errorf("expired entry without ended_at: %+v", d)
	}

	again, err := NewPostgresVirtualPatchStore(context.Background(), pool)
	if err != nil {
		t.Fatal(err)
	}
	f.srv.store.Store(again)
	sweepPatches(t, f.sweeper(log))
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
	st, pool := freshVirtualPatchStore(t)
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
		w := f.srv.newSweeper(nil)
		w.evidence, w.routes, w.backend = h.read, &fakeRouteList{records: []*app.RouteRecord{vpRoute()}}, vpBackend
		ws = append(ws, w)
	}
	var wg sync.WaitGroup
	results := make([]SweptPatch, len(ws))
	for i, w := range ws {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = w.release(context.Background(), st, SweptPatch{Patch: p}, now, routes)
		}()
	}
	wg.Wait()
	won := 0
	for _, r := range results {
		if r.Patch.GetState() == pb.VirtualPatchState_VIRTUAL_PATCH_STATE_RELEASED {
			won++
		}
	}
	if won != 1 {
		t.Errorf("%d daemons released the patch, want exactly 1", won)
	}
	if got, err := st.Get(context.Background(), p.GetId()); err != nil || got.GetState() != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_RELEASED {
		t.Errorf("stored state = %v, %v", got.GetState(), err)
	}

	// Both daemons then sweep at once, each with its own audit writer on the
	// real audit store: virtual_patch.released is one row.
	for _, w := range ws {
		w.record = realAuditWriter(t)
		w.now = func() time.Time { return now }
	}
	start := make(chan struct{})
	for _, w := range ws {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			w.sweep(context.Background())
		}()
	}
	close(start)
	wg.Wait()
	if n := auditRows(t, pool, actRelease, []string{p.GetId()}); n != 1 {
		t.Errorf("released rows = %d, want 1", n)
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

// realAuditWriter is the daemon's audit writer over the real audit store, on
// a pool of its own as each daemon has.
func realAuditWriter(t *testing.T) patchAuditWriter {
	t.Helper()
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, os.Getenv("CONTAINARIUM_TEST_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	st, err := audit.NewStore(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	return auditStoreWriter(st)
}

// auditRows counts the audit rows of action for the patches ids.
func auditRows(t *testing.T, pool *pgxpool.Pool, action string, ids []string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM audit_logs
		WHERE action = $1 AND resource_type = 'virtual_patch' AND resource_id = ANY($2)`, action, ids).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Blocking item of the #4125 review, against Postgres and the real audit
// store: two daemons on one database, each with its own pools, sweeping at
// the same moment, write each entry once.
func TestVirtualPatchSweeper_PostgresTwoDaemons(t *testing.T) {
	st, pool := freshVirtualPatchStore(t)
	f := newVPFixture(t)
	f.srv.store.Store(st)
	var ids []string
	for i := range 40 {
		host := fmt.Sprintf("shop%d.example.com", i)
		f.routes[host] = &app.RouteRecord{FullDomain: host, ContainerName: vpContainer, Protocol: "http", Active: true}
		ids = append(ids, f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: host}).GetId())
	}
	other, err := pgxpool.New(context.Background(), os.Getenv("CONTAINARIUM_TEST_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	st2, err := NewPostgresVirtualPatchStore(context.Background(), other)
	if err != nil {
		t.Fatal(err)
	}
	f2 := newVPFixture(t)
	f2.srv.store.Store(st2)

	sweepers := []*virtualPatchSweeper{f.srv.newSweeper(realAuditWriter(t)), f2.srv.newSweeper(realAuditWriter(t))}
	var wg sync.WaitGroup
	start := make(chan struct{})
	for _, w := range sweepers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			w.sweep(context.Background())
		}()
	}
	close(start)
	wg.Wait()
	if n := auditRows(t, pool, actCreated, ids); n != len(ids) {
		t.Errorf("created rows = %d, want %d (one per patch)", n, len(ids))
	}
	if rows, err := st.Unsettled(context.Background()); err != nil {
		t.Fatal(err)
	} else {
		for _, r := range rows {
			if !r.audited(PatchAuditCreated) {
				t.Errorf("%s: created not marked", r.Patch.GetId())
			}
		}
	}
}

// Blocking item of the #4125 review, against Postgres and the real audit
// store: a stop between the write and its mark, then a restart, leaves one
// row.
func TestVirtualPatchSweeper_PostgresStopBetweenWriteAndMark(t *testing.T) {
	st, pool := freshVirtualPatchStore(t)
	f := newVPFixture(t)
	f.srv.store.Store(&markFailingStore{VirtualPatchStore: st, fail: 1})
	p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
	sweepPatches(t, f.srv.newSweeper(realAuditWriter(t)))
	if rows, _ := st.Unsettled(context.Background()); len(rows) != 1 || rows[0].audited(PatchAuditCreated) {
		t.Fatalf("the failed mark was recorded: %+v", rows)
	}
	f.srv.store.Store(st) // the restarted daemon
	sweepPatches(t, f.srv.newSweeper(realAuditWriter(t)))
	if n := auditRows(t, pool, actCreated, []string{p.GetId()}); n != 1 {
		t.Errorf("created rows = %d, want 1", n)
	}
	if rows, _ := st.Unsettled(context.Background()); len(rows) != 1 || !rows[0].audited(PatchAuditCreated) {
		t.Errorf("created not marked after the restart: %+v", rows)
	}
}
