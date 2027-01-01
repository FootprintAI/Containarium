package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/footprintai/containarium/internal/limitio"
	"net/http"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

var upgradeForce bool
var upgradeGithubTag string
var upgradeAllowDowngrade bool

var backendsUpgradeCmd = &cobra.Command{
	Use:   "upgrade [backend-id]",
	Short: "Upgrade a backend's daemon to the sentinel-served binary now",
	Long: `Trigger a daemon upgrade on a backend immediately, instead of waiting for the
periodic auto-update tick. By default the daemon pulls the binary the sentinel
currently serves, SHA-verifies it, smoke-tests it (runs 'version'), swaps it in
atomically (keeping the previous binary as .old), and restarts.

With no backend-id it upgrades the local/primary daemon; with a peer id it
forwards to that peer (which upgrades its own daemon). Admin-only.

--github-tag pulls a specific GitHub release tag (e.g. "v0.82.0") directly
from GitHub Releases instead — same verify/smoke-test/swap sequence, but no
sentinel involved. Opt-in; omit it for the default sentinel-served upgrade.
See #1028.

A --github-tag older than the running daemon version is refused unless you
also pass --allow-downgrade (a deliberate rollback). Only a tag and a running
version that both parse as semver can be refused; dev builds are not blocked.
"latest" follows the same rule, using the tag it resolves to. See #3059.

A release that was installed on this host before and rolled back is not
installed again: the command says so and changes nothing. --force installs it
anyway. See #4767.

The upgrade is asynchronous: on a successful swap the daemon restarts, so this
command returns an upgrade id immediately. 'containarium backends
upgrade-status <id> [backend-id]' shows whether it failed, and why; give it the
same backend-id as this command. Confirm a successful one with
'containarium backends versions' once the daemon is back. See #354.

Requires --server pointing at the daemon's HTTP address.`,
	Args: cobra.MaximumNArgs(1),
	RunE: runBackendsUpgrade,
}

func init() {
	backendsCmd.AddCommand(backendsUpgradeCmd)
	backendsUpgradeCmd.Flags().BoolVar(&upgradeForce, "force", false,
		"Upgrade even if the sentinel-served binary already matches the running one, or the release was rolled back on this host.")
	backendsUpgradeCmd.Flags().StringVar(&upgradeGithubTag, "github-tag", "",
		"Pull this GitHub release tag directly from GitHub Releases instead of the sentinel-served binary (e.g. v0.82.0).")
	backendsUpgradeCmd.Flags().BoolVar(&upgradeAllowDowngrade, "allow-downgrade", false,
		"Allow --github-tag to name a release older than the running version (a deliberate rollback). Without it such a tag is refused.")
}

// triggerUpgradeReq is the typed /v1/backends/upgrade request body. snake_case
// tags match the daemon's grpc-gateway field names.
type triggerUpgradeReq struct {
	BackendID string `json:"backend_id,omitempty"`
	Force     bool   `json:"force,omitempty"`
	GithubTag string `json:"github_tag,omitempty"`
	// AllowDowngrade permits a github_tag older than the running version (#3059).
	AllowDowngrade bool `json:"allow_downgrade,omitempty"`
}

// triggerUpgradeResp mirrors the TriggerUpgrade response (camelCase via the
// grpc-gateway JSON layer).
type triggerUpgradeResp struct {
	UpgradeID      string `json:"upgradeId"`
	Status         string `json:"status"`
	CurrentVersion string `json:"currentVersion"`
	Message        string `json:"message"`
	BackendID      string `json:"backendId"`
	TargetVersion  string `json:"targetVersion"` // #2171
}

func runBackendsUpgrade(cmd *cobra.Command, args []string) error {
	// Control-plane upgrades are operator-owned; not a tenant op on the
	// hosted control plane (#456).
	if isCloudTarget(serverAddr, authToken) {
		return errUnsupportedOnCloud("backends upgrade", "the platform operator owns control-plane upgrades")
	}
	if serverAddr == "" {
		return fmt.Errorf("--server is required (the platform daemon's HTTP address, e.g. http://host:8080)")
	}
	backendID := ""
	if len(args) == 1 {
		backendID = args[0]
	}

	reqBody, _ := json.Marshal(triggerUpgradeReq{BackendID: backendID, Force: upgradeForce, GithubTag: upgradeGithubTag, AllowDowngrade: upgradeAllowDowngrade})
	url := strings.TrimSuffix(serverAddr, "/") + "/v1/backends/upgrade"

	req, err := http.NewRequest("POST", url, bytes.NewReader(reqBody))
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if authToken != "" {
		req.Header.Set("Authorization", "Bearer "+authToken)
	}

	httpClient := tokenHTTPClient(60 * time.Second)
	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("request %s: %w", url, err)
	}
	defer resp.Body.Close()
	body, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var out triggerUpgradeResp
	if err := json.Unmarshal(body, &out); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}

	target := out.BackendID
	if target == "" {
		target = "(local)"
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Upgrade %s on %s (job %s)\n", out.Status, target, out.UpgradeID)
	if out.CurrentVersion != "" {
		fmt.Fprintf(cmd.OutOrStdout(), "  from version: %s\n", out.CurrentVersion)
	}
	if out.TargetVersion != "" {
		fmt.Fprintf(cmd.OutOrStdout(), "  to version:   %s\n", out.TargetVersion)
	}
	if out.Message != "" {
		fmt.Fprintf(cmd.OutOrStdout(), "  %s\n", out.Message)
	}
	if out.Status == "in_progress" {
		// A peer keeps its own jobs, so the status command has to name it.
		job := out.UpgradeID
		if backendID != "" {
			job += " " + backendID
		}
		fmt.Fprintf(cmd.OutOrStdout(), "  Check it with: containarium backends upgrade-status %s%s\n", job, serverFlagForHint(cmd))
	}
	return nil
}
