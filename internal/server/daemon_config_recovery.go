//go:build !containarium_client

package server

import (
	"context"
	"fmt"
	"log"

	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	"github.com/footprintai/containarium/internal/policyreadiness"
)

// Recovery of the daemon config store (#4609).
//
// The command opens the store and reads the saved config once, before
// NewDualServer, because ports and the listen address must be known by then.
// When that fails, or when the command found no Postgres to use and
// NewDualServer found one later, this start runs on flag values. Nothing
// installs the store in-process: the settings in it apply only at startup. So
// the state is reported, and the opt-in self-restart applies them.

// markDaemonConfigUnread sets config.DaemonConfigUnread when this start has a
// Postgres, or is still looking for one (#4769), but did not read the saved
// config from it, and reports whether that is so. The command alone cannot
// tell: when it skipped core Postgres it had no DSN. The flag keeps
// persistDaemonConfig from writing this start's flag defaults over the saved
// values.
func markDaemonConfigUnread(config *DualServerConfig, postgresWanted bool) bool {
	if postgresWanted && config.DaemonConfigStore == nil {
		config.DaemonConfigUnread = true
	}
	return config.DaemonConfigUnread
}

// reportDaemonConfigReadiness publishes the daemon config readiness entry and
// logs an unread config. A daemon with no Postgres does not report it.
func reportDaemonConfigReadiness(h *health.Server, postgresWanted bool, unread, willRestart bool) {
	if !postgresWanted {
		return
	}
	if !unread {
		h.SetServingStatus(policyreadiness.DaemonConfigService, healthpb.HealthCheckResponse_SERVING)
		return
	}
	h.SetServingStatus(policyreadiness.DaemonConfigService, healthpb.HealthCheckResponse_NOT_SERVING)
	next := "restart the daemon once Postgres is available, or set " + envRestartOnPostgresRecovery + "=1 to have it restart itself"
	if willRestart {
		next = "the daemon restarts itself once they can be read (" + envRestartOnPostgresRecovery + "=1)"
	}
	log.Printf("DEGRADED: the daemon config store was not available at startup, so the settings saved in PostgreSQL (base domain, ports, listen address, mTLS, REST, app hosting, alert webhook) are not applied and this start runs on its flag values; %s", next)
}

// postgresRecoveryCheck is what the self-restart watcher polls. Either part
// succeeding means a restart would bring something back.
type postgresRecoveryCheck struct {
	failedDSN string // the DSN whose startup check failed, or ""
	pingDSN   func(ctx context.Context, dsn string) error
	// configProbe repeats what the command does at startup to read the saved
	// config; nil when this start did read it. Restarting only after it
	// succeeds keeps a config that can never be read from this daemon (a
	// Postgres only the server finds, a missing privilege) from restarting it
	// over and over.
	configProbe  func(ctx context.Context) error
	holdsRestart func() bool // storeRecovery.holdsRestart

	dsnDown      bool
	probeFailure string // the last logged reason, or "" after a success
}

func (c *postgresRecoveryCheck) ping(ctx context.Context) error {
	var dsnErr error
	if c.failedDSN != "" {
		dsnErr = c.pingDSN(ctx, c.failedDSN)
		if c.dsnDown = dsnErr != nil; !c.dsnDown {
			return nil
		}
	}
	if c.configProbe == nil {
		return dsnErr
	}
	err := c.configProbe(ctx)
	if err == nil {
		c.probeFailure = ""
		return nil
	}
	if reason := err.Error(); reason != c.probeFailure {
		log.Printf("Postgres recovery watcher: the saved daemon config cannot be read yet: %v", err)
		c.probeFailure = reason
	}
	return fmt.Errorf("saved daemon config: %w", err)
}

// hold keeps the restart back while store families recover in-process, unless
// the DSN they dial is still down. That DSN can be an old address that
// never answers, while the next start would find Postgres elsewhere.
func (c *postgresRecoveryCheck) hold() bool {
	return !c.dsnDown && c.holdsRestart != nil && c.holdsRestart()
}
