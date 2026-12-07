//go:build integration

package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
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
