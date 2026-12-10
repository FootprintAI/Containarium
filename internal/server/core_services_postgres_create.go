package server

import (
	"fmt"
	"strings"
)

// ensurePostgresRoleAndDB creates the platform role and database when they
// are missing. It probes first, so "already exists" is an answer and any
// other failure of the probe or the CREATE is returned instead of being
// logged as a duplicate (#4193).
func (cs *CoreServices) ensurePostgresRoleAndDB() error {
	user, pw, db := cs.config.PostgresUser, cs.config.PostgresPassword, cs.config.PostgresDB
	if err := cs.ensurePostgresObject("role", user,
		fmt.Sprintf("SELECT 1 FROM pg_roles WHERE rolname='%s'", user),
		fmt.Sprintf("CREATE USER %s WITH PASSWORD '%s';", user, pw)); err != nil {
		return err
	}
	return cs.ensurePostgresObject("database", db,
		fmt.Sprintf("SELECT 1 FROM pg_database WHERE datname='%s'", db),
		fmt.Sprintf("CREATE DATABASE %s OWNER %s;", db, user))
}

// ensurePostgresObject runs probeSQL; if it returns no row, runs createSQL.
func (cs *CoreServices) ensurePostgresObject(kind, name, probeSQL, createSQL string) error {
	out, _, err := cs.incusClient.ExecWithOutput(CorePostgresContainer, []string{
		"su", "-", "postgres", "-c", fmt.Sprintf("psql -tAc \"%s\"", probeSQL),
	})
	if err != nil {
		return fmt.Errorf("failed to check whether postgresql %s %q exists: %w", kind, name, err)
	}
	if strings.TrimSpace(out) == "1" {
		return nil
	}
	if err := cs.incusClient.Exec(CorePostgresContainer, []string{
		"su", "-", "postgres", "-c", fmt.Sprintf("psql -c \"%s\"", createSQL),
	}); err != nil {
		return fmt.Errorf("failed to create postgresql %s %q: %w", kind, name, err)
	}
	return nil
}
