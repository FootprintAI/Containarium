package cmd

import (
	"fmt"
	"io"
	"time"

	"github.com/spf13/cobra"

	"github.com/footprintai/containarium/internal/credentials"
	"github.com/footprintai/containarium/internal/mcp"
)

// `containarium mcp doctor` (#3975): reports which token source the platform
// MCP server would use, whether it is expired, and whether the CLI's own
// credential is valid. Same mcp.Diagnose the server's 401 message points at.
// Prints no token value.

var mcpCmd = &cobra.Command{
	Use:   "mcp",
	Short: "Platform MCP server utilities",
}

var mcpDoctorCmd = &cobra.Command{
	Use:   "doctor",
	Short: "Diagnose which credential the platform MCP server uses and whether it is valid",
	Long: `Report the token source the platform MCP server (cmd/mcp-server) would use
from the current environment, in precedence order:

  1. CONTAINARIUM_JWT_TOKEN       fixed at MCP server start
  2. CONTAINARIUM_JWT_TOKEN_FILE  re-read on every request
  3. ~/.containarium/credentials.json entry for the server, re-read on every
     request (a new 'containarium login' takes effect without a restart)

Also reports whether that credential is expired and whether the CLI's own
credential (the credentials.json entry) is valid. Exits non-zero when the MCP
credential is missing, unreadable or expired. No token value is printed.

Run it with the same environment as the MCP server.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		path, err := credentials.DefaultPath()
		if err != nil {
			return err
		}
		d := mcp.Diagnose(mcp.LoadConfig(), path, time.Now())
		printMCPDiagnosis(cmd.OutOrStdout(), d, time.Now())
		if !d.Healthy() {
			return fmt.Errorf("the MCP server's credential is not usable")
		}
		return nil
	},
}

func init() {
	mcpCmd.AddCommand(mcpDoctorCmd)
	rootCmd.AddCommand(mcpCmd)
}

func credLine(c mcp.CredentialStatus, now time.Time) string {
	switch {
	case c.Error != "":
		return "unusable: " + c.Error
	case !c.Present:
		return "none"
	case c.Expiry == nil:
		return "present, no expiry recorded"
	case c.Expired:
		return fmt.Sprintf("EXPIRED at %s (%s ago)", c.Expiry.Format(time.RFC3339), now.Sub(*c.Expiry).Round(time.Second))
	default:
		return fmt.Sprintf("valid until %s", c.Expiry.Format(time.RFC3339))
	}
}

func printMCPDiagnosis(w io.Writer, d mcp.Diagnosis, now time.Time) {
	server := d.ServerURL
	if server == "" {
		server = "(unset)"
	}
	fmt.Fprintf(w, "Server:      %s\n", server)
	fmt.Fprintf(w, "MCP source:  %s\n", d.Source.Describe())
	fmt.Fprintf(w, "MCP token:   %s\n", credLine(d.MCP, now))
	fmt.Fprintf(w, "CLI token:   %s\n", credLine(d.CLI, now))
	switch {
	case d.SameCredential:
		fmt.Fprintln(w, "MCP and CLI use the same credential.")
	case d.MCP.Present && d.CLI.Present:
		fmt.Fprintln(w, "MCP and CLI use DIFFERENT credentials (the CLI may work while the MCP server gets 401).")
	}
	if !d.Healthy() || d.CLI.Expired {
		fmt.Fprintln(w, "Fix: run `containarium login` (credentials.json source takes effect on the next call),")
		fmt.Fprintln(w, "     or replace CONTAINARIUM_JWT_TOKEN / the CONTAINARIUM_JWT_TOKEN_FILE contents.")
	}
}
