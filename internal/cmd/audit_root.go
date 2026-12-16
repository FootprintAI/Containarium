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

query, verify and verify-anchor read Postgres directly: they need
CONTAINARIUM_POSTGRES_URL / _URL_FILE / _PASSWORD_FILE configured the same
way the daemon reads it (see the operator runbook for the DSN options).
trace talks to the daemon (--server).`,
}

func init() {
	rootCmd.AddCommand(auditCmd)
}
