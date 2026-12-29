//go:build !windows && !containarium_client

package cmd

import (
	"fmt"
	"log"
	"time"

	"github.com/footprintai/containarium/internal/server"
	"github.com/footprintai/containarium/pkg/core/incus"
)

// openCorePostgresHost opens the Incus client used to look up this host's core
// Postgres. Calls time out so that an Incus that stops answering cannot hang a
// command. A variable so tests can stand in for Incus.
var openCorePostgresHost = func() (corePostgresHost, error) {
	c, err := incus.NewWithSocketAndTimeout(incus.DefaultSocketPath, 15*time.Second)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// postgresURLHint tells the operator how to name the database when it cannot
// be found on this host.
const postgresURLHint = "set CONTAINARIUM_POSTGRES_URL or CONTAINARIUM_POSTGRES_URL_FILE to the database's connection string"

// getPostgresConnString returns the PostgreSQL connection string a command
// uses: CONTAINARIUM_POSTGRES_URL_FILE, then CONTAINARIUM_POSTGRES_URL, then
// this host's core Postgres container, found as the daemon finds it
// (resolvePostgresDSN), with the password from the secret file, environment or
// dev default.
//
// There is no fallback address: when no database is found it returns an error,
// so credentials are never sent to whatever else holds an address (#4748).
func getPostgresConnString() (string, error) {
	dsn, source, err := server.ResolvePostgresURL()
	if err != nil {
		return "", fmt.Errorf("resolve postgres URL: %w", err)
	}
	if dsn != "" {
		log.Printf("[postgres] DSN source: %s", source)
		return dsn, nil
	}
	host, err := openCorePostgresHost()
	if err != nil {
		return "", fmt.Errorf("look up the core PostgreSQL container: %w; %s", err, postgresURLHint)
	}
	dsn, err = resolvePostgresDSN("", host, server.ResolvePostgresPassword, log.Printf)
	if err != nil {
		return "", fmt.Errorf("%w; %s", err, postgresURLHint)
	}
	return dsn, nil
}
