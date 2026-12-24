//go:build !windows && !containarium_client

package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"time"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/config"
	"github.com/footprintai/containarium/internal/limitio"
	"github.com/footprintai/containarium/internal/sentinel"
	"github.com/spf13/cobra"
)

var (
	sentinelTunnelClaimsURL    string
	sentinelTunnelClaimsSecret string
	sentinelTunnelClaimsOwner  string
	sentinelTunnelClaimsSpotID string
	sentinelTunnelClaimsName   string
	sentinelTunnelClaimsSpots  []string
	sentinelTunnelClaimsNames  []string
	sentinelTunnelClaimsBases  []string
)

var sentinelTunnelClaimsCmd = &cobra.Command{
	Use:   "tunnel-claims",
	Short: "List, release or set which owner holds each tunnel spot id and public name on a sentinel",
	Long: `A sentinel binds each tunnel spot id and each public name (hostname, alias,
base domain) to the first owner that claims it, and keeps the binding across
disconnects and restarts. Another owner that asks for the same spot id or
name, or for a name that overlaps it, is refused.

An owner is "host:<host-id>" for a host whose tokens are "<host-id>.<secret>",
"token:<id>" for a token without a host id, and "pool:<pool>" for a primary
that registers over HTTP.

  list     show the bindings, the mode and whether the store is read-only
  release  remove bindings, so the next claim binds them again
  bind     assign spot ids and names to an owner directly (pre-seed a host,
           move a name, or allow a layout the overlap rule refuses)

Requests are signed with the admin secret, CONTAINARIUM_SENTINEL_ADMIN_SECRET.`,
}

var sentinelTunnelClaimsListCmd = &cobra.Command{
	Use:   "list",
	Short: "Show every binding and the store's condition",
	RunE: func(cmd *cobra.Command, args []string) error {
		raw, err := sentinelTunnelClaimsDo(http.MethodGet, nil)
		if err != nil {
			return err
		}
		var snap sentinel.TunnelClaimSnapshot
		if err := json.Unmarshal(raw, &snap); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
		out := cmd.OutOrStdout()
		fmt.Fprintf(out, "mode: %s\nread-only: %v\n", snap.Mode, snap.ReadOnly)
		if snap.Error != "" {
			fmt.Fprintf(out, "error: %s\n", snap.Error)
		}
		for _, sec := range []struct {
			kind string
			m    map[string]string
		}{{"spot", snap.Spots}, {"name", snap.Exact}, {"base-domain", snap.Base}} {
			keys := make([]string, 0, len(sec.m))
			for k := range sec.m {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				fmt.Fprintf(out, "%-12s %-40s %s\n", sec.kind, k, sec.m[k])
				if sec.kind == "base-domain" {
					// Pools that register over HTTP can hold one base domain together.
					for _, o := range snap.BaseShared[k] {
						fmt.Fprintf(out, "%-12s %-40s %s\n", sec.kind, k, o)
					}
				}
			}
		}
		return nil
	},
}

var sentinelTunnelClaimsReleaseCmd = &cobra.Command{
	Use:   "release",
	Short: "Remove bindings by --owner, --spot-id and/or --name",
	RunE: func(cmd *cobra.Command, args []string) error {
		if sentinelTunnelClaimsOwner == "" && sentinelTunnelClaimsSpotID == "" && sentinelTunnelClaimsName == "" {
			return fmt.Errorf("pass at least one of --owner, --spot-id, --name")
		}
		raw, err := sentinelTunnelClaimsDo(http.MethodDelete, sentinel.TunnelClaimReleaseRequest{
			Owner: sentinelTunnelClaimsOwner, SpotID: sentinelTunnelClaimsSpotID, Name: sentinelTunnelClaimsName,
		})
		if err != nil {
			return err
		}
		var resp sentinel.TunnelClaimReleaseResponse
		if err := json.Unmarshal(raw, &resp); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
		fmt.Fprintf(cmd.OutOrStdout(), "released %d binding(s)\n", resp.Released)
		return nil
	},
}

var sentinelTunnelClaimsBindCmd = &cobra.Command{
	Use:   "bind",
	Short: "Assign spot ids, names and base domains to --owner",
	RunE: func(cmd *cobra.Command, args []string) error {
		if sentinelTunnelClaimsOwner == "" {
			return fmt.Errorf("--owner is required")
		}
		if len(sentinelTunnelClaimsSpots)+len(sentinelTunnelClaimsNames)+len(sentinelTunnelClaimsBases) == 0 {
			return fmt.Errorf("pass at least one of --spot-id, --name, --base-domain")
		}
		if _, err := sentinelTunnelClaimsDo(http.MethodPost, sentinel.TunnelClaimBindRequest{
			Owner: sentinelTunnelClaimsOwner, SpotIDs: sentinelTunnelClaimsSpots, Names: sentinelTunnelClaimsNames, BaseDomains: sentinelTunnelClaimsBases,
		}); err != nil {
			return err
		}
		fmt.Fprintln(cmd.OutOrStdout(), "bound")
		return nil
	},
}

// sentinelTunnelClaimsDo sends one signed request to /sentinel/tunnel-claims
// and returns the response body of a 2xx answer.
func sentinelTunnelClaimsDo(method string, body any) ([]byte, error) {
	if sentinelTunnelClaimsSecret == "" {
		return nil, fmt.Errorf("sentinel admin secret is required — pass --secret or set CONTAINARIUM_SENTINEL_ADMIN_SECRET")
	}
	var raw []byte
	if body != nil {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			return nil, err
		}
	}
	endpoint := sentinelTunnelClaimsURL + "/sentinel/tunnel-claims"
	req, err := http.NewRequest(method, endpoint, bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	auth.SignSentinelRequest(req, []byte(sentinelTunnelClaimsSecret))
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, endpoint, err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("sentinel returned %d: %s", resp.StatusCode, string(respBody))
	}
	return respBody, nil
}

func init() {
	sentinelCmd.AddCommand(sentinelTunnelClaimsCmd)
	sentinelTunnelClaimsCmd.AddCommand(sentinelTunnelClaimsListCmd, sentinelTunnelClaimsReleaseCmd, sentinelTunnelClaimsBindCmd)
	pf := sentinelTunnelClaimsCmd.PersistentFlags()
	pf.StringVar(&sentinelTunnelClaimsURL, "url", "", "Sentinel binary-server base URL, e.g. http://sentinel.example.com:8888 (required)")
	secretEnvFlag(pf, &sentinelTunnelClaimsSecret, "secret", config.EnvSentinelAdminSecret, "Sentinel admin secret (defaults to $CONTAINARIUM_SENTINEL_ADMIN_SECRET)")
	_ = sentinelTunnelClaimsCmd.MarkPersistentFlagRequired("url")

	rf := sentinelTunnelClaimsReleaseCmd.Flags()
	rf.StringVar(&sentinelTunnelClaimsOwner, "owner", "", `Release everything this owner holds, e.g. "host:<host-id>"`)
	rf.StringVar(&sentinelTunnelClaimsSpotID, "spot-id", "", "Release this spot id")
	rf.StringVar(&sentinelTunnelClaimsName, "name", "", "Release this name (as hostname, alias and base domain)")

	bf := sentinelTunnelClaimsBindCmd.Flags()
	bf.StringVar(&sentinelTunnelClaimsOwner, "owner", "", `Owner to bind to, e.g. "host:<host-id>" (required)`)
	bf.StringSliceVar(&sentinelTunnelClaimsSpots, "spot-id", nil, "Spot id to bind (repeatable)")
	bf.StringSliceVar(&sentinelTunnelClaimsNames, "name", nil, "Hostname or alias to bind (repeatable)")
	bf.StringSliceVar(&sentinelTunnelClaimsBases, "base-domain", nil, "Base domain to bind (repeatable)")
}
