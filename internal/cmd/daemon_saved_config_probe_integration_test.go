//go:build integration && !windows && !containarium_client

package cmd

import (
	"context"
	"maps"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/footprintai/containarium/internal/app"
)

// The #4609 recovery against a real Postgres: the probe fails while Postgres
// is down, succeeds once it is back without changing the saved rows, and the
// start that follows loads them.
func TestE2E_SavedConfigProbe(t *testing.T) {
	dsn := os.Getenv("CONTAINARIUM_TEST_DSN")
	if dsn == "" {
		t.Fatal("CONTAINARIUM_TEST_DSN is unset. Failing rather than skipping: a skipped test and a passing one are indistinguishable.")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	store, err := app.NewDaemonConfigStore(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	saved := map[string]string{"base_domain": "apps.example.com", "http_port": "9000", "listen_address": "10.1.2.3"}
	if err := store.SetAll(ctx, saved); err != nil {
		t.Fatal(err)
	}

	down := newSavedConfigProbe("postgres://u:p@127.0.0.1:1/db?sslmode=disable", nil, readSavedDaemonConfig)
	if err := down(ctx); err == nil {
		t.Fatal("the probe succeeded with Postgres down")
	}
	back := newSavedConfigProbe(dsn, nil, readSavedDaemonConfig)
	if err := back(ctx); err != nil {
		t.Fatalf("the probe failed with Postgres back: %v", err)
	}
	got, err := store.GetAll(ctx)
	if err != nil || !maps.Equal(got, saved) {
		t.Fatalf("saved rows after the probe = %v, %v; want %v", got, err, saved)
	}

	start := daemonSettings{Address: "0.0.0.0", HTTPPort: 8080, BaseDomain: "example.org", BaseDomainSrc: baseDomainFromDefault}
	want := daemonSettings{Address: "10.1.2.3", HTTPPort: 9000, BaseDomain: "apps.example.com", BaseDomainSrc: baseDomainFromDB}
	if after, state := loadSavedInto(t, start, store, nil); after != want || state != savedConfigLoaded {
		t.Errorf("next start runs on %+v (state %d), want %+v", after, state, want)
	}
}
