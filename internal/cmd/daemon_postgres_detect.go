//go:build !windows && !containarium_client

package cmd

import (
	"errors"
	"fmt"

	"github.com/footprintai/containarium/internal/server"
	"github.com/footprintai/containarium/pkg/core/incus"
)

// corePostgresHost is what the startup auto-detect reads from Incus.
type corePostgresHost interface {
	FindContainerByRole(role incus.Role) (*incus.ContainerInfo, error)
	GetRawInstance(name string) (map[string]string, string, error)
}

// errNoReadyPostgres: nothing names a Postgres and this host's core Postgres
// cannot be used yet. The daemon then starts without a DSN.
var errNoReadyPostgres = errors.New("no PostgreSQL to use yet")

// resolvePostgresDSN returns the DSN a daemon start uses: flagDSN, else the
// environment or a secret file, else this host's core Postgres. host is nil on
// a runtime without Incus, and the DSN may then be "". The saved-config probe
// calls it too, so that it decides as the next start would (#4609).
func resolvePostgresDSN(flagDSN string, host corePostgresHost, password func() (string, string, error), logf func(string, ...any)) (string, error) {
	if flagDSN != "" {
		return flagDSN, nil
	}
	dsn, source, err := server.ResolvePostgresURL()
	if err != nil {
		return "", fmt.Errorf("resolve postgres URL: %w", err)
	}
	if dsn != "" {
		logf("[postgres] DSN source: %s", source)
		return dsn, nil
	}
	if host == nil {
		return "", nil
	}
	ip, err := detectReadyCorePostgres(host)
	if err != nil {
		return "", err
	}
	pw, pwSource, err := password()
	if err != nil {
		return "", fmt.Errorf("resolve postgres password: %w", err)
	}
	logf("Detected PostgreSQL at: %s (password source: %s)", ip, pwSource)
	return server.PostgresDSN(server.DefaultPostgresUser, pw, ip, server.DefaultPostgresPort, server.DefaultPostgresDB), nil
}

// detectReadyCorePostgres returns the IP of this host's core Postgres, or an
// errNoReadyPostgres when there is none to use. A container whose first-time
// setup is unfinished is skipped, which leaves the DSN unset so the server
// runs setup again (#4255).
func detectReadyCorePostgres(host corePostgresHost) (string, error) {
	info, err := host.FindContainerByRole(incus.RolePostgres)
	if err != nil {
		return "", fmt.Errorf("%w: look up core-postgres container: %w", errNoReadyPostgres, err)
	}
	if info == nil || info.IPAddress == "" {
		return "", fmt.Errorf("%w: no core-postgres container found or has no IP", errNoReadyPostgres)
	}
	pending, err := server.CoreSetupPending(host, info.Name)
	if err != nil {
		return "", fmt.Errorf("%w: %w; not using it until setup is confirmed", errNoReadyPostgres, err)
	}
	if pending {
		return "", fmt.Errorf("%w: %s has not finished its first-time setup", errNoReadyPostgres, info.Name)
	}
	return info.IPAddress, nil
}
