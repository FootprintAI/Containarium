//go:build !windows && !containarium_client

package cmd

import (
	"log"

	"github.com/footprintai/containarium/internal/server"
	"github.com/footprintai/containarium/pkg/core/incus"
)

// corePostgresHost is what the startup auto-detect reads from Incus.
type corePostgresHost interface {
	FindContainerByRole(role incus.Role) (*incus.ContainerInfo, error)
	GetRawInstance(name string) (map[string]string, string, error)
}

// detectReadyCorePostgres returns the IP of this host's core Postgres, or ""
// when there is none to use. A container whose first-time setup is unfinished
// is skipped, which leaves the DSN unset so the server runs setup again
// (#4255).
func detectReadyCorePostgres(host corePostgresHost) string {
	info, err := host.FindContainerByRole(incus.RolePostgres)
	if err != nil || info.IPAddress == "" {
		log.Printf("PostgreSQL auto-detect: no core-postgres container found or has no IP")
		return ""
	}
	pending, err := server.CorePostgresSetupPending(host, info.Name)
	if err != nil {
		log.Printf("Warning: PostgreSQL auto-detect: %v; not using it until setup is confirmed", err)
		return ""
	}
	if pending {
		log.Printf("PostgreSQL auto-detect: %s has not finished its first-time setup; it will be set up again", info.Name)
		return ""
	}
	return info.IPAddress
}
