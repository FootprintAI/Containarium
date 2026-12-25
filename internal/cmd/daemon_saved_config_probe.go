//go:build !windows && !containarium_client

package cmd

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/footprintai/containarium/internal/app"
	"github.com/footprintai/containarium/internal/server"
	"github.com/footprintai/containarium/pkg/core/incus"
)

// savedConfigProbeTimeout bounds the database part of one probe.
const savedConfigProbeTimeout = 10 * time.Second

// newSavedConfigProbe returns the check the opt-in self-restart polls when
// this start did not read the saved daemon config (#4609). It resolves the DSN
// and reads the config as the next start will, so nil means that a restart
// applies the saved settings. It changes none of the daemon's settings.
func newSavedConfigProbe(flagDSN string, host corePostgresHost, read func(ctx context.Context, dsn string) error) func(context.Context) error {
	quiet := func(string, ...any) {}
	return func(ctx context.Context) error {
		dsn, err := resolvePostgresDSN(flagDSN, host, server.ResolvePostgresPasswordQuiet, quiet)
		if err != nil {
			return err
		}
		if dsn == "" {
			return errors.New("no PostgreSQL connection string")
		}
		return read(ctx, dsn)
	}
}

// probePostgresHost is a client for the probe with a per-call timeout, so an
// Incus that stops answering cannot block it. It falls back to the shared
// client, and is nil on a runtime without Incus.
func probePostgresHost(shared *incus.Client) corePostgresHost {
	if shared == nil {
		return nil
	}
	if c, err := incus.NewWithSocketAndTimeout(incus.DefaultSocketPath, 15*time.Second); err == nil {
		return c
	}
	return shared
}

// readSavedDaemonConfig opens the daemon config store at dsn, reads it once
// and closes it.
func readSavedDaemonConfig(ctx context.Context, dsn string) error {
	ctx, cancel := context.WithTimeout(ctx, savedConfigProbeTimeout)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return err
	}
	defer pool.Close()
	store, err := app.NewDaemonConfigStore(ctx, pool)
	if err != nil {
		return err
	}
	_, err = store.GetAll(ctx)
	return err
}
