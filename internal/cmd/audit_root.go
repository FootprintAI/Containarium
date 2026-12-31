package cmd

import "github.com/spf13/cobra"

// auditCmd is defined without build tags so that `audit trace`, a client of
// the daemon, is in every build; the subcommands that read Postgres directly
// are added only where their files build.
var auditCmd = &cobra.Command{
	Use:   "audit",
	Short: "Inspect and verify the audit log, and read agent task traces",
	Long: `Query historical audit-log entries and verify the tamper-evidence
hash chain, and read an agent session's task trace.

query, verify and verify-anchor read Postgres directly. On the daemon's host
they find the core PostgreSQL container by themselves. If they do not, or the
database is elsewhere, set CONTAINARIUM_POSTGRES_URL or
CONTAINARIUM_POSTGRES_URL_FILE to its connection string (see the operator
runbook for the DSN options).
trace talks to the daemon (--server).`,
}

func init() {
	rootCmd.AddCommand(auditCmd)
}
