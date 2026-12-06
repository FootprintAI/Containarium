// `containarium security zap status` — whether OWASP ZAP is installed in this
// host's security container, and which version (#3978). CLI-first: it calls
// the same mcp.Client.GetZapConfig the zap_status MCP tool wraps.
package cmd

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/footprintai/containarium/internal/mcp"
	"github.com/spf13/cobra"
)

var securityZapCmd = &cobra.Command{
	Use:   "zap",
	Short: "OWASP ZAP (DAST scanner) on this host",
}

var zapStatusJSONOut bool

var securityZapStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show whether ZAP is installed on this host, and its version",
	Long: `Show whether OWASP ZAP is installed in the daemon host's security
container, and which version. A ZAP scan on a host where it is not installed
is rejected; install it with 'containarium zap-install'.

zap_scanner_enabled: false means this daemon does not run the ZAP scanner, so
the install state is not checked.`,
	Args: cobra.NoArgs,
	RunE: runSecurityZapStatus,
}

func runSecurityZapStatus(cmd *cobra.Command, _ []string) error {
	c, err := newSecurityClient()
	if err != nil {
		return err
	}
	cfg, err := c.GetZapConfig()
	if err != nil {
		return err
	}
	w := cmd.OutOrStdout()
	if zapStatusJSONOut {
		out, err := json.MarshalIndent(cfg, "", "  ")
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(w, string(out))
		return err
	}
	printZapStatus(w, cfg)
	return nil
}

func printZapStatus(w io.Writer, cfg *mcp.ZapConfig) {
	version := cfg.ZapVersion
	if version == "" {
		version = "-"
	}
	fmt.Fprintf(w, "zap_scanner_enabled: %v\n", cfg.Enabled)
	fmt.Fprintf(w, "zap_installed: %v\n", cfg.ZapAvailable)
	fmt.Fprintf(w, "zap_version: %s\n", version)
}

func init() {
	securityZapStatusCmd.Flags().BoolVar(&zapStatusJSONOut, "json", false, "Output JSON (the zap_status MCP tool's message)")
	securityZapCmd.AddCommand(securityZapStatusCmd)
	securityCmd.AddCommand(securityZapCmd)
}
