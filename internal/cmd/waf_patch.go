package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/footprintai/containarium/internal/client"
	"github.com/footprintai/containarium/internal/wafpolicy"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// newWafPatchCmd builds `containarium waf patch` (#4105): virtual patches,
// temporary ingress WAF rules for one CVE on one route hostname.
func newWafPatchCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "patch",
		Short: "Manage virtual patches: temporary ingress rules for one CVE on one host (admin)",
		Long: `Manage virtual patches (#4105). A virtual patch blocks the exploit of one CVE
on one route hostname at the ingress proxy, until it expires, while the box is
upgraded. Its rules come from a catalog reviewed in the Containarium repository;
a CVE with no entry has no virtual patch, and 'add' says so.

A patch runs ahead of the tenant's WAF policy and blocks even when that policy
is off or detect. On a host whose enforce switch is not armed
(CONTAINARIUM_NETWORK_POLICY_ENFORCE) it only records matches: DETECTING.

` + wafpolicy.PatchScopeNotice,
	}
	root.AddCommand(newWafPatchAddCmd(), newWafPatchListCmd(), newWafPatchGetCmd(), newWafPatchRmCmd())
	return root
}

// withPatchClient dials the daemon over the transport the global flags selected.
func withPatchClient(fn func(client.VirtualPatchClient) error) error {
	if serverAddr == "" {
		return fmt.Errorf("--server is required for waf patch (the daemon holds the patches)")
	}
	var c client.VirtualPatchClient
	var err error
	if httpMode {
		c, err = client.NewHTTPClient(serverAddr, authToken)
	} else {
		c, err = client.NewGRPCClient(serverAddr, certsDir, insecure)
	}
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	return fn(c)
}

func printPatch(cmd *cobra.Command, p *pb.VirtualPatch, asJSON bool) error {
	if asJSON {
		return printWafJSON(cmd.OutOrStdout(), p)
	}
	return wafpolicy.PrintPatch(cmd.OutOrStdout(), p)
}

func newWafPatchAddCmd() *cobra.Command {
	var (
		finding       int64
		host, expires string
		keep, asJSON  bool
	)
	cmd := &cobra.Command{
		Use:   "add --finding <id> --host <host> [--expires 14d] [--keep-until-expiry]",
		Short: "Create a virtual patch from a scan finding",
		Long: `Create a virtual patch for the CVE of a pentest finding on one route hostname.

Refused, with the reason, when the host does not run the ingress WAF, the route
is TLS passthrough or gRPC, the host is exempt from the tenant's ingress WAF, the
finding's CVE has no catalog entry (or it names several that have one), or the
host does not route to the container the finding is about.

The patch expires after --expires (14d by default, 90d at most). Adding a patch
for the same host and CVE replaces the earlier one, which is how one is extended.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ttl, err := wafpolicy.ParsePatchLifetime(expires)
			if err != nil {
				return err
			}
			req := &pb.CreateVirtualPatchRequest{FindingId: finding, Host: host, KeepUntilExpiry: keep}
			if ttl > 0 {
				req.Ttl = durationpb.New(ttl)
			}
			return withPatchClient(func(c client.VirtualPatchClient) error {
				resp, err := c.CreateVirtualPatch(req)
				if err != nil {
					return fmt.Errorf("add virtual patch: %w", err)
				}
				return printPatch(cmd, resp.GetPatch(), asJSON)
			})
		},
	}
	cmd.Flags().Int64Var(&finding, "finding", 0, "Required: id of the pentest finding")
	cmd.Flags().StringVar(&host, "host", "", "Required: route hostname to patch")
	cmd.Flags().StringVar(&expires, "expires", "", "Lifetime, whole days (14d) or a duration (36h); default 14d, at most 90d")
	cmd.Flags().BoolVar(&keep, "keep-until-expiry", false, "Do not release the patch early when package scans confirm the fix")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Print the patch as JSON")
	_ = cmd.MarkFlagRequired("finding")
	_ = cmd.MarkFlagRequired("host")
	return cmd
}

func newWafPatchListCmd() *cobra.Command {
	var (
		tenant      string
		all, asJSON bool
	)
	cmd := &cobra.Command{
		Use:   "list [--tenant <t>] [--all]",
		Short: "List virtual patches",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return withPatchClient(func(c client.VirtualPatchClient) error {
				resp, err := c.ListVirtualPatches(&pb.ListVirtualPatchesRequest{Tenant: tenant, IncludeInactive: all})
				if err != nil {
					return fmt.Errorf("list virtual patches: %w", err)
				}
				if asJSON {
					return printWafJSON(cmd.OutOrStdout(), resp)
				}
				return wafpolicy.PrintPatches(cmd.OutOrStdout(), resp.GetPatches())
			})
		},
	}
	cmd.Flags().StringVar(&tenant, "tenant", "", "Only this tenant's patches")
	cmd.Flags().BoolVar(&all, "all", false, "Also list expired, released and removed patches")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Print the patches as JSON")
	return cmd
}

func newWafPatchGetCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "get <id>",
		Short: "Show one virtual patch, its state and its scope",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return withPatchClient(func(c client.VirtualPatchClient) error {
				resp, err := c.GetVirtualPatch(&pb.GetVirtualPatchRequest{Id: args[0]})
				if err != nil {
					return fmt.Errorf("get virtual patch: %w", err)
				}
				return printPatch(cmd, resp.GetPatch(), asJSON)
			})
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Print the patch as JSON")
	return cmd
}

func newWafPatchRmCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "rm <id>",
		Short: "Stop enforcing a virtual patch (the record is kept as REMOVED)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return withPatchClient(func(c client.VirtualPatchClient) error {
				resp, err := c.DeleteVirtualPatch(&pb.DeleteVirtualPatchRequest{Id: args[0]})
				if err != nil {
					return fmt.Errorf("remove virtual patch: %w", err)
				}
				return printPatch(cmd, resp.GetPatch(), asJSON)
			})
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Print the patch as JSON")
	return cmd
}
