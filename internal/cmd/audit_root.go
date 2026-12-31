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

query, verify and verify-anchor read Postgres directly. Without a connection
string they find the core PostgreSQL container on this host by themselves.
If the daemon is configured with a connection string or a password, give the
command the same one, or it can read another database or fail to log in. Set
CONTAINARIUM_POSTGRES_URL or CONTAINARIUM_POSTGRES_PASSWORD to it, or
CONTAINARIUM_POSTGRES_URL_FILE or CONTAINARIUM_POSTGRES_PASSWORD_FILE to a
file that holds it (see the operator runbook for the DSN options).
trace talks to the daemon (--server).`,
}

func init() {
	rootCmd.AddCommand(auditCmd)
}
