//go:build !containarium_client

package server

import (
	"errors"
	"fmt"
	"log"
)

// Which Postgres this start uses when nothing names one (#4769).
//
// There is no compiled-in address: the daemon used to dial one with the dev
// credentials, whatever held it. It now looks for this host's core Postgres
// container. When there is none to use, the start is treated as one whose
// Postgres is down: stores stay on their fail-closed stand-ins, and the
// late-install loops (#3326, #2483) repeat the lookup on every attempt. On a
// runtime without Incus there is nothing to look up, and an unset connection
// string means that no database is configured.

// errNoPostgresFound is the startup gate's answer when this start has no
// connection string to check.
var errNoPostgresFound = errors.New("no PostgreSQL found at startup; skipping database-backed stores")

// postgresSource is fixed once NewDualServer has settled on a database, or on
// looking for one; safe for concurrent use after that.
type postgresSource struct {
	dsn    string                 // known at startup, or ""
	lookup func() (string, error) // repeats the lookup; nil when no database is configured
}

// newPostgresSource settles the source for this start. known is the
// connection string found so far. Without one, and with expected set, it runs
// lookup once now and keeps it for the retries.
func newPostgresSource(known string, expected bool, lookup func() (string, error)) postgresSource {
	if known != "" || !expected {
		return postgresSource{dsn: known}
	}
	if lookup == nil {
		lookup = func() (string, error) {
			return "", fmt.Errorf("no PostgreSQL connection string; set %q or %q", envPostgresURL, envPostgresURLFile)
		}
	}
	dsn, err := lookup()
	if err == nil && dsn != "" {
		return postgresSource{dsn: dsn}
	}
	s := postgresSource{lookup: lookup}
	if err == nil {
		err = errNoPostgresFound
	}
	log.Printf("DEGRADED: no PostgreSQL to use: %v. Database-backed features are off; the lookup is repeated in-process, and features without in-process recovery need a daemon restart once a database is available", err)
	return s
}

// wanted reports whether this daemon has, or is still looking for, a
// database. Without one, the in-memory stores are the source of truth.
func (s postgresSource) wanted() bool { return s.dsn != "" || s.lookup != nil }

// resolve returns the connection string to dial now. A result of the lookup
// is not kept: until a store is installed the container may still change.
func (s postgresSource) resolve() (string, error) {
	if s.dsn != "" {
		return s.dsn, nil
	}
	if s.lookup == nil {
		return "", errNoPostgresFound
	}
	dsn, err := s.lookup()
	if err != nil {
		return "", err
	}
	if dsn == "" { // never handed to pgx, which would fall back to its own defaults
		return "", errNoPostgresFound
	}
	return dsn, nil
}
