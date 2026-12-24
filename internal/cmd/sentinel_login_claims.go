//go:build !windows && !containarium_client

package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/config"
	"github.com/footprintai/containarium/internal/limitio"
	"github.com/footprintai/containarium/internal/sentinel"
	"github.com/spf13/cobra"
)

var (
	sentinelLoginClaimsURL     string
	sentinelLoginClaimsSecret  string
	sentinelLoginClaimsBackend string
	sentinelLoginClaimsLogin   string
)

var sentinelLoginClaimsCmd = &cobra.Command{
	Use:   "login-claims",
	Short: "List or release which backend holds each SSH login on a sentinel",
	Long: `A sentinel binds each SSH login to one backend, its holder: the first
equally trusted backend to list the login (a more trusted backend always takes
it). The binding is kept across sentinel restarts and across a holder's
disconnects. While a holder is disconnected, or has not synced since it
connected, nobody serves its logins: SSH to them fails until it is back.

A claim ends by itself when its holder stops listing the login (the box moved
or was deleted). A holder that is gone for good
never does that, so its claims stay until an operator releases them. (A claim
also ends by itself only after the holder has omitted the login on three
successful syncs over five minutes, so a moved box is served by its new
backend five to eight minutes later; a release is the way to do it at once.)

  list     show every claim, whether it is served, and the backends that list
           the login without being served it
  release  remove claims by --backend and/or --login; the next backend to list
           each login holds it (the lowest id when several already do). The
           SSH routes are rewritten in the same step.

Releasing the claims of a backend that is still connected and lists the login
does not move it unless another backend with a lower id lists it too.

Requests are signed with the admin secret, CONTAINARIUM_SENTINEL_ADMIN_SECRET.

Examples:

  containarium sentinel login-claims list --url http://sentinel.example.com:8888
  containarium sentinel login-claims release --url http://sentinel.example.com:8888 \
      --backend tunnel-<spot id>`,
}

var sentinelLoginClaimsListCmd = &cobra.Command{
	Use:   "list",
	Short: "Show the claims (optionally of one --backend) and the store's condition",
	RunE: func(cmd *cobra.Command, args []string) error {
		query := ""
		if sentinelLoginClaimsBackend != "" {
			query = "?backend_id=" + url.QueryEscape(sentinelLoginClaimsBackend)
		}
		raw, err := sentinelLoginClaimsDo(http.MethodGet, query, nil)
		if err != nil {
			return err
		}
		var snap sentinel.LoginClaimSnapshot
		if err := json.Unmarshal(raw, &snap); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
		out := cmd.OutOrStdout()
		fmt.Fprintf(out, "claims: %d\nsettling: %v\nunsaved: %v\ncontested: %d\nholder changes: %d\nwrite failures: %d\n",
			len(snap.Claims), snap.Settling, snap.Unsaved, snap.Stats.Contested, snap.Stats.HolderChanges, snap.Stats.WriteFailures)
		if snap.LoadError != "" {
			fmt.Fprintf(out, "load error: %s\n", snap.LoadError)
		}
		for _, c := range snap.Claims {
			line := fmt.Sprintf("%-32s %-40s %s", c.Login, c.BackendID, c.State)
			if len(c.Contenders) > 0 {
				line += "  also listed by: " + strings.Join(c.Contenders, ",")
			}
			fmt.Fprintln(out, line)
		}
		return nil
	},
}

var sentinelLoginClaimsReleaseCmd = &cobra.Command{
	Use:   "release",
	Short: "Remove claims by --backend and/or --login",
	RunE: func(cmd *cobra.Command, args []string) error {
		if sentinelLoginClaimsBackend == "" && sentinelLoginClaimsLogin == "" {
			return fmt.Errorf("pass at least one of --backend, --login")
		}
		raw, err := sentinelLoginClaimsDo(http.MethodDelete, "", sentinel.LoginClaimReleaseRequest{
			BackendID: sentinelLoginClaimsBackend, Login: sentinelLoginClaimsLogin,
		})
		if err != nil {
			return err
		}
		var resp sentinel.LoginClaimReleaseResponse
		if err := json.Unmarshal(raw, &resp); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
		fmt.Fprintf(cmd.OutOrStdout(), "released %d claim(s)\n", resp.Released)
		if resp.RoutesError != "" {
			fmt.Fprintf(cmd.OutOrStdout(), "WARNING: the SSH routes were not rewritten (%s); the next key sync retries\n", resp.RoutesError)
		}
		return nil
	},
}

// sentinelLoginClaimsDo sends one signed request to /sentinel/login-claims and
// returns the body of a 200 answer.
func sentinelLoginClaimsDo(method, query string, body any) ([]byte, error) {
	if sentinelLoginClaimsSecret == "" {
		return nil, fmt.Errorf("sentinel admin secret is required — pass --secret or set CONTAINARIUM_SENTINEL_ADMIN_SECRET")
	}
	var raw []byte
	if body != nil {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			return nil, err
		}
	}
	endpoint := strings.TrimRight(sentinelLoginClaimsURL, "/") + "/sentinel/login-claims" + query
	req, err := http.NewRequest(method, endpoint, bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	auth.SignSentinelRequest(req, []byte(sentinelLoginClaimsSecret))

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, endpoint, err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("sentinel returned %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return respBody, nil
}

func init() {
	sentinelCmd.AddCommand(sentinelLoginClaimsCmd)
	sentinelLoginClaimsCmd.AddCommand(sentinelLoginClaimsListCmd, sentinelLoginClaimsReleaseCmd)

	pf := sentinelLoginClaimsCmd.PersistentFlags()
	pf.StringVar(&sentinelLoginClaimsURL, "url", "", "Sentinel binary-server base URL, e.g. http://sentinel.example.com:8888 (required)")
	secretEnvFlag(pf, &sentinelLoginClaimsSecret, "secret", config.EnvSentinelAdminSecret, "Sentinel admin secret (defaults to $CONTAINARIUM_SENTINEL_ADMIN_SECRET)")
	_ = sentinelLoginClaimsCmd.MarkPersistentFlagRequired("url")

	sentinelLoginClaimsListCmd.Flags().StringVar(&sentinelLoginClaimsBackend, "backend", "", "Only the claims this backend id holds")
	sentinelLoginClaimsReleaseCmd.Flags().StringVar(&sentinelLoginClaimsBackend, "backend", "", "Release every claim this backend id holds")
	sentinelLoginClaimsReleaseCmd.Flags().StringVar(&sentinelLoginClaimsLogin, "login", "", "Release this login (only if --backend holds it, when both are given)")
}
