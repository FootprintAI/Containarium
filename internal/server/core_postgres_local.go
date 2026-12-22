package server

import (
	"context"
	"log"

	"github.com/footprintai/containarium/pkg/core/incus"
)

// coreRoleFinder locates a running core container by its role.
type coreRoleFinder interface {
	FindContainerByRole(role incus.Role) (*incus.ContainerInfo, error)
}

// localPostgres returns the connection string of this host's core Postgres for
// a daemon without app hosting. A detected container that finished its setup is
// used as it is. A missing one is provisioned, and one still marked pending is
// set up again through EnsurePostgres (#4255). setupRan reports that
// EnsurePostgres ran. An error means the database is not ready.
func (cs *CoreServices) localPostgres(ctx context.Context, finder coreRoleFinder) (connString string, setupRan bool, err error) {
	info, ferr := finder.FindContainerByRole(incus.RolePostgres)
	if ferr == nil && info.IPAddress != "" {
		pending, err := cs.setupPending(info.Name)
		if err != nil {
			return "", false, err
		}
		if !pending {
			// The same password the app-hosting path resolves (secret
			// file, env, then the dev default), not the compiled-in
			// default unconditionally (#2091).
			pgPassword, _, pwErr := ResolvePostgresPassword()
			if pwErr != nil {
				log.Printf("ERROR: %v — using the compiled-in default for the detected Postgres", pwErr)
				pgPassword = DefaultPostgresPassword
			}
			log.Printf("Detected existing PostgreSQL at: %s", info.IPAddress)
			// Re-apply the systemd Restart=on-failure override: containers
			// provisioned before it existed, or rebuilt from an older
			// template, otherwise lack auto-restart on OOM. Idempotent.
			cs.ensurePostgresRestartPolicy()
			return PostgresDSN(DefaultPostgresUser, pgPassword,
				info.IPAddress, DefaultPostgresPort, DefaultPostgresDB), false, nil
		}
	} else {
		log.Printf("Provisioning core-postgres for local security scanning...")
	}
	connString, err = cs.EnsurePostgres(ctx)
	if err != nil {
		return "", false, err
	}
	log.Printf("Core PostgreSQL ready: %s", cs.GetPostgresIP())
	return connString, true, nil
}

// CorePostgresSetupPending reports whether the core Postgres container name
// still needs its first-time setup, so must not be used as a database yet. An
// error means that could not be read.
func CorePostgresSetupPending(backend rawInstanceReader, name string) (bool, error) {
	return coreSetupUnfinished(backend, name)
}
