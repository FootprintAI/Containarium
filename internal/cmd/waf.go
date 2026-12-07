package cmd

import (
	"fmt"
	"io"

	"github.com/spf13/cobra"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/footprintai/containarium/internal/client"
	"github.com/footprintai/containarium/internal/wafpolicy"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func init() { rootCmd.AddCommand(newWafCmd()) }

// newWafCmd builds `containarium waf` (#662). A constructor, so each test gets
// its own flag values.
func newWafCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "waf",
		Short: "Manage per-tenant WAF policies (admin)",
		Long: `Manage the per-tenant WAF policy (Tier 3 virtual patching, #662).

With --ingress, the ingress proxy applies the policy to the tenant's HTTP
routes on the next route sync, on a host started with CONTAINARIUM_WAF_INGRESS=1.
With --intra-port, new box-to-box connections within the tenant to those ports
are inspected by 'waf serve' on the host. That needs the network-policy enforcer
and a running 'waf serve'; with --failure-mode closed on a blocking tenant, those
connections are refused while it is not running. 'waf status' says what is in
effect.

This is separate from network-policy: it never changes a tenant's own
NetworkPolicy. The policy subcommands are admin-only and require --server;
serve is the process that runs on a host.`,
	}
	root.AddCommand(newWafSetCmd(), newWafGetCmd(), newWafListCmd(), newWafStatusCmd(), newWafDeleteCmd(), newWafPatchCmd())
	addWafServeCmd(root)
	return root
}

// withWafClient dials the daemon over the transport the global flags selected.
func withWafClient(fn func(client.WafAPI) error) error {
	if serverAddr == "" {
		return fmt.Errorf("--server is required for waf (the daemon holds the policy)")
	}
	var c client.WafAPI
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

func printWafJSON(w io.Writer, m proto.Message) error {
	b, err := protojson.MarshalOptions{Multiline: true}.Marshal(m)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(w, string(b))
	return err
}

func newWafSetCmd() *cobra.Command {
	var (
		mode, failureMode string
		ingress, asJSON   bool
		ports, excluded   []uint
		exempt            []string
		paranoia          uint32
	)
	cmd := &cobra.Command{
		Use:   "set <tenant> --mode off|detect|block",
		Short: "Create or replace a tenant's WAF policy",
		Long: `Create or replace a tenant's WAF policy. The whole policy is replaced: a flag
left out takes its default, not the previously stored value.

BLOCK blocks only on a host whose enforce switch is armed
(CONTAINARIUM_NETWORK_POLICY_ENFORCE=1) and otherwise behaves as detect; start
with --mode detect.

A gRPC route cannot be inspected, so it answers 503 when the tenant is blocking,
whatever --failure-mode is. Another route that cannot be inspected (a Caddy
without the WAF module, a host that does not enable the WAF) follows
--failure-mode: open serves it uninspected, closed answers 503 when the tenant
is blocking. --exempt-host is the only way to leave a route uninspected on
purpose; its protocol is not.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			m, err := wafpolicy.ParseMode(mode)
			if err != nil {
				return err
			}
			f, err := wafpolicy.ParseFailureMode(failureMode)
			if err != nil {
				return err
			}
			p := &pb.TenantWafPolicy{Tenant: args[0], Mode: m, FailureMode: f, Ingress: ingress, ParanoiaLevel: paranoia, IngressExemptHosts: exempt}
			if p.IntraTenantPorts, err = toUint32s("--intra-port", ports); err != nil {
				return err
			}
			if p.ExcludedRuleIds, err = toUint32s("--exclude-rule", excluded); err != nil {
				return err
			}
			return withWafClient(func(c client.WafAPI) error {
				stored, err := wafpolicy.Set(c, p)
				if err != nil {
					return err
				}
				if asJSON {
					return printWafJSON(cmd.OutOrStdout(), stored)
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "✓ WAF policy stored for %s: mode %s (%s)\n",
					stored.GetTenant(), wafpolicy.ModeName(stored.GetMode()), wafpolicy.StoredNotice)
				return err
			})
		},
	}
	// No default: the mode is an explicit choice.
	cmd.Flags().StringVar(&mode, "mode", "", "Required: off | detect (record) | block (reject)")
	_ = cmd.MarkFlagRequired("mode")
	cmd.Flags().StringVar(&failureMode, "failure-mode", "", "When traffic cannot be inspected: open (pass, the default) | closed (refuse)")
	cmd.Flags().BoolVar(&ingress, "ingress", false, "Select the tenant's HTTP routes at the ingress proxy")
	cmd.Flags().UintSliceVar(&ports, "intra-port", nil, "Cleartext HTTP port to inspect for box-to-box traffic within the tenant (repeatable)")
	cmd.Flags().Uint32Var(&paranoia, "paranoia", 0, "Rule set paranoia level 1-4 (0 = default 1)")
	cmd.Flags().UintSliceVar(&excluded, "exclude-rule", nil, "Rule id not to evaluate for this tenant (repeatable)")
	cmd.Flags().StringArrayVar(&exempt, "exempt-host", nil, "Route hostname of this tenant to serve WITHOUT inspection (repeatable)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Print the stored policy as JSON")
	return cmd
}

// toUint32s refuses a value that would silently wrap.
func toUint32s(flag string, in []uint) ([]uint32, error) {
	var out []uint32
	for _, v := range in {
		if uint64(v) > uint64(^uint32(0)) {
			return nil, fmt.Errorf("%s: %d is out of range", flag, v)
		}
		out = append(out, uint32(v))
	}
	return out, nil
}

func newWafGetCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "get <tenant>",
		Short: "Show a tenant's stored WAF policy",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return withWafClient(func(c client.WafAPI) error {
				resp, err := wafpolicy.Get(c, args[0])
				if err != nil {
					return err
				}
				if asJSON {
					return printWafJSON(cmd.OutOrStdout(), resp)
				}
				return wafpolicy.WritePolicy(cmd.OutOrStdout(), resp.GetPolicy())
			})
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Print the response as JSON")
	return cmd
}

func newWafListCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List every tenant's WAF policy",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return withWafClient(func(c client.WafAPI) error {
				resp, err := wafpolicy.List(c)
				if err != nil {
					return err
				}
				if asJSON {
					return printWafJSON(cmd.OutOrStdout(), resp)
				}
				return wafpolicy.WriteList(cmd.OutOrStdout(), resp.GetPolicies())
			})
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Print the response as JSON")
	return cmd
}

func newWafStatusCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "status <tenant>",
		Short: "Show whether a tenant's WAF policy is applied",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return withWafClient(func(c client.WafAPI) error {
				resp, err := wafpolicy.GetStatus(c, args[0])
				if err != nil {
					return err
				}
				if asJSON {
					return printWafJSON(cmd.OutOrStdout(), resp)
				}
				return wafpolicy.WriteStatus(cmd.OutOrStdout(), resp.GetStatus())
			})
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Print the response as JSON")
	return cmd
}

func newWafDeleteCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "delete <tenant>",
		Aliases: []string{"rm"},
		Short:   "Remove a tenant's WAF policy",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return withWafClient(func(c client.WafAPI) error {
				if err := wafpolicy.Delete(c, args[0]); err != nil {
					return err
				}
				_, err := fmt.Fprintf(cmd.OutOrStdout(), "✓ WAF policy removed for %s\n", args[0])
				return err
			})
		},
	}
}
