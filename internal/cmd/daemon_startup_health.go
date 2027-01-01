//go:build !windows && !containarium_client

package cmd

import (
	"context"
	"log"
	"net"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/footprintai/containarium/internal/gateway"
)

// Reasons /health reports while the daemon is starting (#3130). Fixed
// phrases, never error text: /health is unauthenticated.
const (
	startupReasonStarting       = "starting"
	startupReasonCoreContainers = "waiting for core containers"
	startupReasonWaitPostgres   = "waiting for postgres"
	startupReasonPostgres       = "postgres unavailable"
	startupReasonInitialising   = "initialising daemon"
)

// startupHealth is the HTTP port bound before the startup waits, answering
// /health "degraded" until the gateway takes it over. A zero value (nothing
// bound) is valid: every method is a no-op.
type startupHealth struct {
	listener *gateway.StartupListener
}

// bindStartupHealth binds host:port for the startup health endpoint when REST
// is enabled. A bind failure is logged and startup carries on without it —
// the gateway then binds the port itself and reports the error as it always
// did.
func bindStartupHealth(enableREST bool, host string, port int) startupHealth {
	if !enableREST {
		return startupHealth{}
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	sl, err := gateway.ListenStartup(addr, startupReasonStarting)
	if err != nil {
		log.Printf("Warning: could not bind the HTTP port early for /health (%v); it opens once startup finishes", err)
		return startupHealth{}
	}
	log.Printf("HTTP port %s bound early: /health reports degraded until startup finishes", sl.Addr())
	return startupHealth{listener: sl}
}

// SetReason updates the degraded reason on /health.
func (s startupHealth) SetReason(reason string) {
	if s.listener != nil {
		s.listener.SetReason(reason)
	}
}

// Close releases the port.
func (s startupHealth) Close() {
	if s.listener != nil {
		_ = s.listener.Close()
	}
}

// moveTo follows the final config, which the persisted daemon config may have
// changed: it closes the bound port if REST is off, and moves to host:port if
// that is another one. The rest of the startup can take minutes, and must not
// leave the daemon without a port that says so (#4768).
func (s startupHealth) moveTo(enableREST bool, host string, port int) startupHealth {
	if s.listener != nil {
		bound := 0
		if tcp, ok := s.listener.Addr().(*net.TCPAddr); ok {
			bound = tcp.Port
		}
		if enableREST && bound == port {
			return s
		}
		log.Printf("Releasing the early-bound HTTP port %d (final config: rest=%v, http-port=%d)", bound, enableREST, port)
	}
	moved := bindStartupHealth(enableREST, host, port)
	moved.SetReason(startupReasonInitialising)
	s.Close()
	return moved
}

// waitForPostgres pings dsn until it answers or ctx ends, reporting
// startupReasonPostgres through setReason once a ping fails. It reports
// whether Postgres answered.
func waitForPostgres(ctx context.Context, dsn string, interval time.Duration, setReason func(string)) bool {
	return waitForPostgresWith(ctx, dsn, interval, setReason, pingPostgresOnce)
}

// pingPostgresOnce opens a throwaway pool and pings it, each attempt bounded
// so one hung dial cannot use up the whole wait.
func pingPostgresOnce(ctx context.Context, dsn string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return err
	}
	defer pool.Close()
	return pool.Ping(ctx)
}

func waitForPostgresWith(ctx context.Context, dsn string, interval time.Duration, setReason func(string), ping func(context.Context, string) error) bool {
	setReason(startupReasonWaitPostgres)
	for {
		if err := ping(ctx, dsn); err == nil {
			return true
		}
		setReason(startupReasonPostgres)
		select {
		case <-ctx.Done():
			return false
		case <-time.After(interval):
			log.Printf("  still waiting for PostgreSQL...")
		}
	}
}
