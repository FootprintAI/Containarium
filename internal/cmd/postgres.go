//go:build !windows && !containarium_client

package cmd

import (
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/footprintai/containarium/internal/server"
	"github.com/footprintai/containarium/pkg/core/incus"
)

// openCorePostgresHost opens the Incus client used to look up this host's core
// Postgres. Each request times out, and getPostgresConnString bounds the whole
// lookup, so that an Incus that stops answering cannot hang a command. A
// variable so tests can stand in for Incus.
var openCorePostgresHost = func() (corePostgresHost, error) {
	c, err := incus.NewWithSocketAndTimeout(incus.DefaultSocketPath, 15*time.Second)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// corePostgresLookupTimeout bounds the whole core Postgres lookup: opening
// Incus and every request after it together. The client's own timeout only
// bounds each request, and the lookup makes several (#4775). A variable so
// tests can shorten it.
var corePostgresLookupTimeout = 15 * time.Second

// lookupBefore runs fn and returns its result, or a timeout error once deadline
// passes. A call still running then is left to finish (each Incus request has
// its own timeout); its result goes to a buffered channel nobody reads.
func lookupBefore[T any](deadline time.Time, timeout time.Duration, fn func() (T, error)) (T, error) {
	var zero T
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return zero, errCorePostgresLookupTimeout(timeout)
	}
	type result struct {
		v   T
		err error
	}
	ch := make(chan result, 1)
	go func() {
		v, err := fn()
		ch <- result{v, err}
	}()
	timer := time.NewTimer(remaining)
	defer timer.Stop()
	select {
	case r := <-ch:
		return r.v, r.err
	case <-timer.C:
		return zero, errCorePostgresLookupTimeout(timeout)
	}
}

// errCorePostgresLookupTimedOut marks the error lookupBefore returns when the
// deadline passes.
var errCorePostgresLookupTimedOut = errors.New("timed out")

func errCorePostgresLookupTimeout(timeout time.Duration) error {
	return fmt.Errorf("%w after %s looking up the core PostgreSQL container", errCorePostgresLookupTimedOut, timeout)
}

// deadlineHost answers each lookup call only while the overall deadline has
// not passed.
type deadlineHost struct {
	host     corePostgresHost
	deadline time.Time
	timeout  time.Duration
}

func (d deadlineHost) FindContainerByRole(role incus.Role) (*incus.ContainerInfo, error) {
	return lookupBefore(d.deadline, d.timeout, func() (*incus.ContainerInfo, error) {
		return d.host.FindContainerByRole(role)
	})
}

func (d deadlineHost) GetRawInstance(name string) (map[string]string, string, error) {
	type raw struct {
		config map[string]string
		etag   string
	}
	r, err := lookupBefore(d.deadline, d.timeout, func() (raw, error) {
		config, etag, err := d.host.GetRawInstance(name)
		return raw{config, etag}, err
	})
	return r.config, r.etag, err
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
	timeout := corePostgresLookupTimeout
	deadline := time.Now().Add(timeout)
	host, err := lookupBefore(deadline, timeout, openCorePostgresHost)
	if errors.Is(err, errCorePostgresLookupTimedOut) {
		return "", fmt.Errorf("%w; %s", err, postgresURLHint)
	}
	if err != nil {
		return "", fmt.Errorf("look up the core PostgreSQL container: %w; %s", err, postgresURLHint)
	}
	host = deadlineHost{host: host, deadline: deadline, timeout: timeout}
	return corePostgresDSN(host, server.ResolvePostgresPassword, log.Printf)
}

// corePostgresDSN is resolvePostgresDSN with an error that names the variables
// to set.
func corePostgresDSN(host corePostgresHost, password func() (string, string, error), logf func(string, ...any)) (string, error) {
	dsn, err := resolvePostgresDSN("", host, password, logf)
	if err != nil {
		return "", fmt.Errorf("%w; %s", err, postgresURLHint)
	}
	return dsn, nil
}

// newDaemonPostgresLookup is the lookup the server repeats while it has no
// connection string (#4769). It keeps one Incus client, and logs a line only
// when it differs from the last one, because it runs on every retry. For the
// same reason it warns about the compiled-in default password only the first
// time it uses it (#4827). nil on a runtime without Incus.
func newDaemonPostgresLookup(host corePostgresHost, logf func(string, ...any)) func() (string, error) {
	if host == nil {
		return nil
	}
	var mu sync.Mutex
	last := ""
	onChange := func(format string, args ...any) {
		line := fmt.Sprintf(format, args...)
		mu.Lock()
		defer mu.Unlock()
		if line != last {
			last = line
			logf("%s", line)
		}
	}
	warned := false
	password := func() (string, string, error) {
		mu.Lock()
		defer mu.Unlock()
		if warned {
			return server.ResolvePostgresPasswordQuiet()
		}
		pw, source, err := server.ResolvePostgresPassword()
		warned = err == nil && source == "default"
		return pw, source, err
	}
	return func() (string, error) {
		return corePostgresDSN(host, password, onChange)
	}
}
