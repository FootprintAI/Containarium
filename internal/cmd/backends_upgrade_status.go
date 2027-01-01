package cmd

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/footprintai/containarium/internal/coderun"
	"github.com/spf13/cobra"
)

var backendsUpgradeStatusCmd = &cobra.Command{
	Use:   "upgrade-status <job-id> [backend-id]",
	Short: "Show how an upgrade started by 'backends upgrade' is going",
	Long: `Show the state of an upgrade, by the job id that 'containarium backends upgrade'
printed. A failed upgrade is reported with its reason and a non-zero exit code.

With no backend-id it asks the local/primary daemon. For an upgrade of a peer,
add the peer's id: the daemon forwards the question to that peer. Without it, a
job on a peer is "unknown".

The daemon that runs the upgrade keeps the job in memory. After a successful
upgrade it restarts and forgets the job, so the state is then "unknown":
confirm the version with 'containarium backends versions'. Admin-only.
See #4797, #4824.

Requires --server pointing at the daemon's HTTP address.`,
	Args: cobra.RangeArgs(1, 2),
	RunE: runBackendsUpgradeStatus,
}

func init() {
	backendsCmd.AddCommand(backendsUpgradeStatusCmd)
}

// upgradeStatusResp mirrors the GetUpgradeStatus response (camelCase via the
// grpc-gateway JSON layer).
type upgradeStatusResp struct {
	Status         string `json:"status"`
	CurrentVersion string `json:"currentVersion"`
	Error          string `json:"error"`
	CompletedAt    string `json:"completedAt"`
	TargetVersion  string `json:"targetVersion"`
}

func runBackendsUpgradeStatus(cmd *cobra.Command, args []string) error {
	if isCloudTarget(serverAddr, authToken) {
		return errUnsupportedOnCloud("backends upgrade-status", "the platform operator owns control-plane upgrades")
	}
	if serverAddr == "" {
		return fmt.Errorf("--server is required (the platform daemon's HTTP address, e.g. http://host:8080)")
	}
	id := args[0]
	backendID := ""
	if len(args) == 2 {
		backendID = args[1]
	}
	endpoint := strings.TrimSuffix(serverAddr, "/") + "/v1/upgrades/" + url.PathEscape(id)
	if backendID != "" {
		endpoint += "?backend_id=" + url.QueryEscape(backendID)
	}
	var st upgradeStatusResp
	if err := getJSON(endpoint, &st); err != nil {
		return fmt.Errorf("fetch upgrade status: %w", err)
	}

	w := cmd.OutOrStdout()
	fmt.Fprintf(w, "Upgrade %s: %s\n", escapeControl(id), escapeControl(st.Status))
	if st.CurrentVersion != "" {
		label := "from version:"
		if st.Status == "unknown" {
			label = "running now:"
		}
		fmt.Fprintf(w, "  %s %s\n", label, escapeControl(st.CurrentVersion))
	}
	if st.TargetVersion != "" {
		fmt.Fprintf(w, "  to version:   %s\n", escapeControl(st.TargetVersion))
	}
	if st.CompletedAt != "" {
		fmt.Fprintf(w, "  finished at:  %s\n", escapeControl(st.CompletedAt))
	}
	switch st.Status {
	case "failed":
		return fmt.Errorf("upgrade failed: %s", escapeControl(st.Error))
	case "unknown":
		if backendID == "" {
			fmt.Fprintln(w, "  This daemon does not know the job: it restarted since, or the job is on a peer.")
		} else {
			fmt.Fprintf(w, "  Backend %s does not know the job: it restarted since, or the job is on another backend.\n", escapeControl(backendID))
		}
		fmt.Fprintf(w, "  Check the version with: containarium backends versions%s\n", serverFlagForHint(cmd))
	}
	return nil
}

// serverFlagForHint returns the --server flag for a suggested command when the
// operator used it for this one. Without it the copied command would ask another
// daemon, or none.
func serverFlagForHint(cmd *cobra.Command) string {
	if !cmd.Flags().Changed("server") {
		return ""
	}
	return " --server " + coderun.ShellQuoteSingle(serverAddr)
}
