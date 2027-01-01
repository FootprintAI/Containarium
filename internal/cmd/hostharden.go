//go:build !windows && !containarium_client

package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/footprintai/containarium/internal/hostharden"
)

// hostharden is internal plumbing (#1103 fix 3), not a documented top-level
// workflow: `cloud enroll`, `cloud login`, `pool join` and `service install`
// invoke BlockMetadataFromBridge directly, and the persistent systemd unit InstallPersistentUnit writes
// shells out to THIS subcommand (rather than duplicating the iptables/incus
// invocation inline) so the unit and the enrollment-time call can never
// drift apart. Hidden from `containarium --help`; still fully usable if an
// operator needs to re-run it by hand.
var hostHardenCmd = &cobra.Command{
	Use:    "hostharden",
	Short:  "Narrow host-hardening mutations, applied by cloud enroll / cloud login / pool join / service install and the reboot unit they install",
	Hidden: true,
}

var hostHardenBlockMetadataCmd = &cobra.Command{
	Use:   "block-metadata <bridge>",
	Short: "Idempotently drop FORWARDED traffic from <bridge>'s subnet to the cloud metadata endpoint",
	Long: `Inserts (if not already present) an iptables FORWARD rule dropping traffic
from <bridge>'s configured subnet to 169.254.169.254 — the cloud metadata
endpoint every major provider serves at that link-local address. IPv4 only:
it adds no ip6tables rule. Scoped to
FORWARDED (container-bridge) traffic only; the host's own OUTPUT-originated
requests are untouched, so cloud-provider tooling running on the host itself
keeps working. See internal/hostharden and #1103.

--persist also installs and enables the systemd unit that re-applies the
rule on every boot — what ` + "`cloud enroll`" + `, ` + "`cloud login`" + `, ` + "`pool join`" + ` and
` + "`service install`" + ` do — so one command
restores both halves the host posture check looks for (#2298). The unit
itself runs this command WITHOUT --persist.`,
	Args: cobra.ExactArgs(1),
	RunE: runHostHardenBlockMetadata,
}

// tenantBlock is what block-tenant-loopback does to the host. Tests replace it,
// so they need neither root nor a firewall.
var tenantBlock = tenantBlockOps{
	disable:        hostharden.DisableTenantLoopbackBlock,
	enable:         hostharden.EnableTenantLoopbackBlock,
	optedOut:       hostharden.TenantLoopbackOptedOut,
	block:          hostharden.BlockTenantLoopback,
	installUnit:    hostharden.InstallTenantLoopbackUnit,
	undoIfOptedOut: hostharden.UndoTenantLoopbackBlockIfOptedOut,
}

type tenantBlockOps struct {
	disable        func() error
	enable         func() error
	optedOut       func() (bool, error)
	block          func(xtWait int) (hostharden.BlockResult, error)
	installUnit    func(bin string) error
	undoIfOptedOut func() (bool, error)
}

var hostHardenBlockTenantLoopbackCmd = &cobra.Command{
	Use:   "block-tenant-loopback",
	Short: "Reject connections a tenant account opens to the host's loopback or the cloud metadata address (SSH port forwarding)",
	Long: `Puts every tenant SSH account on this host in the ` + hostharden.TenantGroup + ` group and
inserts an OUTPUT rule rejecting new TCP connections to the loopback opened by
that group, and rules rejecting new TCP connections by that group to the
cloud metadata address: ` + hostharden.MetadataIP + ` with iptables and, when IPv6
is on for lo, ` + strings.Join(hostharden.MetadataIPv6, " and ") + ` with ip6tables
(the loopback rule is inserted for IPv6 under the same test). A tenant can only open such a connection through
SSH port forwarding (-L), and the host's loopback and metadata endpoint hold
services and credentials that are not meant for tenants. The existing
block-metadata command covers traffic from containers; this covers a
forward opened by sshd on the host. Only connection attempts match (a SYN without ACK), so the
replies a tenant's own ssh -R listener sends to a connection the daemon opened
still flow; UDP and ProxyJump to container addresses are not affected.
Unix-socket forwarding (streamlocal) is outside an IP rule and not covered.

Sessions that logged in before their account joined the group are covered once
they reconnect. This is ON BY DEFAULT: the daemon applies it at every start and
installs the boot unit.

--disable opts this host out: it writes ` + hostharden.TenantLoopbackOptOutPath + `,
removes the rules and the boot unit, and the daemon leaves them off. While that
file exists this command changes nothing. --enable removes it and applies the
block again.
If the ` + hostharden.TenantGroup + ` group was deleted, --disable cannot tell the
rules from another group's: it leaves them in place, lists them and exits
non-zero. Remove the right ones by hand; a later --disable that succeeds does
not show they are gone.
A metadata rule that cannot be inserted, or IPv6 on lo that cannot be covered
(loopback or metadata), is a WARNING and a non-zero exit; the rules that did
go in stay in place and every account still joins the group. Hosts that ran
an earlier version need a re-run to pick up the metadata rules.
--persist also installs a boot unit ordered before sshd, whenever the IPv4
rule is in place.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		if hostHardenDisable {
			if err := tenantBlock.disable(); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "✓ tenant loopback and metadata block disabled on this host (%s)\n", hostharden.TenantLoopbackOptOutPath)
			return nil
		}
		if hostHardenEnable {
			if err := tenantBlock.enable(); err != nil {
				return err
			}
		}
		optedOut, err := tenantBlock.optedOut()
		if err != nil {
			return err
		}
		if optedOut {
			fmt.Fprintf(cmd.OutOrStdout(), "note: this host has opted out (%s); nothing changed. Use --enable to turn the block back on.\n", hostharden.TenantLoopbackOptOutPath)
			return nil
		}
		block := func() (hostharden.BlockResult, error) { return tenantBlock.block(hostHardenXtablesWait) }
		// --enable restores the default, which includes the boot unit.
		err = runBlockTenantLoopback(cmd.OutOrStdout(), hostHardenPersist || hostHardenEnable, block, func() error {
			bin, err := os.Executable()
			if err != nil {
				return fmt.Errorf("resolve this binary's path for the boot unit: %w", err)
			}
			return tenantBlock.installUnit(bin)
		})
		undone, uerr := tenantBlock.undoIfOptedOut()
		if undone && uerr == nil {
			fmt.Fprintln(cmd.OutOrStdout(), "note: the host was opted out while the block was being applied; removed it again.")
		}
		return errors.Join(err, uerr)
	},
}

// runBlockTenantLoopback prints the report (a check mark only for a step that
// was done) and, with persist, installs the boot unit whenever the IPv4 rule is
// in place, even if a later step failed, so the rule that is there now is
// also there after a reboot. The failure is still returned.
func runBlockTenantLoopback(out io.Writer, persist bool, block func() (hostharden.BlockResult, error), install func() error) error {
	res, err := block()
	printHardenDetails(out, res.Details)
	if persist && res.RuleInPlace {
		if ierr := install(); ierr != nil {
			return errors.Join(err, ierr)
		}
		fmt.Fprintf(out, "✓ boot unit %s installed and enabled\n", hostharden.TenantLoopbackUnitPath)
	}
	return err
}

func printHardenDetails(out io.Writer, details []hostharden.Detail) {
	for _, d := range details {
		switch d.Kind {
		case hostharden.DetailDone:
			fmt.Fprintln(out, "✓", d.Text)
		case hostharden.DetailWarning:
			fmt.Fprintln(out, "WARNING:", d.Text)
		default:
			fmt.Fprintln(out, "note:", d.Text)
		}
	}
}

var hostHardenLimitBridgeCmd = &cobra.Command{
	Use:   "limit-bridge <bridge>",
	Short: "Let boxes on <bridge> reach only DHCP and the model gateway port on this host",
	Long: `For a dedicated host whose boxes should reach the model gateway and nothing
else on the host. Puts a firewall chain on <bridge> that accepts, from the
bridge to any address of this host, DHCP, --gateway-port and replies to
connections the host opened, and drops the rest. All IPv6 from the bridge to
the host or through it is dropped.

Boxes can no longer resolve names through the host, so set the box up first;
a recipe that installs packages fails on a box created later. The limit covers
everything on the bridge, including the daemon's own service containers, so do
not use it on a host that serves public routes or other tenants. Two things are
not touched: IPv4 to other hosts, which is the egress policy's job
(containarium network-policy), and traffic between two boxes on the bridge.

Needs iptables and ip6tables, and Incus's nftables firewall driver.
Running it again replaces its own rules and moves them back to the top.
--persist also installs a boot unit that applies the limit before Incus
starts. --remove takes out the rules and the unit.`,
	Example: `  sudo containarium hostharden limit-bridge --gateway-port 8080 --persist incusbr0
  sudo containarium hostharden limit-bridge --remove incusbr0`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		out, bridge := cmd.OutOrStdout(), args[0]
		wait := hostharden.DefaultXtablesWait
		if hostHardenAtBoot {
			wait = hostharden.BootXtablesWait
		}
		if hostHardenRemove {
			// The unit goes first, so a failure cannot leave one that brings
			// the rules back at the next boot.
			if err := hostharden.RemoveBridgeLimitUnit(bridge); err != nil {
				return err
			}
			res, err := hostharden.UnlimitBridge(bridge, wait)
			printHardenDetails(out, res.Details)
			return err
		}
		if hostHardenGatewayPort == 0 {
			return errors.New("--gateway-port is required: the port in the gateway URL that boxes use")
		}
		if !hostHardenAtBoot {
			if err := hostharden.CheckBridgeLimitHost(bridge); err != nil {
				return err
			}
		}
		res, err := hostharden.LimitBridge(bridge, hostHardenGatewayPort, wait)
		printHardenDetails(out, res.Details)
		if !hostHardenPersist || !res.RuleInPlace {
			return err
		}
		bin, berr := os.Executable()
		if berr != nil {
			return errors.Join(err, fmt.Errorf("resolve this binary's path for the boot unit: %w", berr))
		}
		if ierr := hostharden.InstallBridgeLimitUnit(bin, bridge, hostHardenGatewayPort); ierr != nil {
			return errors.Join(err, ierr)
		}
		fmt.Fprintf(out, "✓ boot unit %s installed and enabled\n", hostharden.BridgeLimitUnitPath(bridge))
		return err
	},
}

var (
	hostHardenRemove      bool
	hostHardenAtBoot      bool
	hostHardenGatewayPort int
	hostHardenPersist     bool
	hostHardenDisable     bool
	hostHardenEnable      bool
	hostHardenXtablesWait int
)

func init() {
	rootCmd.AddCommand(hostHardenCmd)
	hostHardenCmd.AddCommand(hostHardenBlockMetadataCmd)
	hostHardenCmd.AddCommand(hostHardenBlockTenantLoopbackCmd)
	hostHardenCmd.AddCommand(hostHardenLimitBridgeCmd)
	hostHardenLimitBridgeCmd.Flags().IntVar(&hostHardenGatewayPort, "gateway-port", 0,
		"the daemon port that serves the model gateway (required unless --remove)")
	hostHardenLimitBridgeCmd.Flags().BoolVar(&hostHardenPersist, "persist", false,
		"also install and enable the boot unit that re-applies the limit after a reboot")
	hostHardenLimitBridgeCmd.Flags().BoolVar(&hostHardenRemove, "remove", false,
		"remove the rules and the boot unit")
	hostHardenLimitBridgeCmd.Flags().BoolVar(&hostHardenAtBoot, "at-boot", false,
		"used by the boot unit: skip the checks that need Incus and wait longer for the xtables lock")
	_ = hostHardenLimitBridgeCmd.Flags().MarkHidden("at-boot")
	hostHardenLimitBridgeCmd.MarkFlagsMutuallyExclusive("remove", "persist")
	hostHardenLimitBridgeCmd.MarkFlagsMutuallyExclusive("remove", "gateway-port")
	hostHardenLimitBridgeCmd.MarkFlagsMutuallyExclusive("at-boot", "persist")
	hostHardenBlockTenantLoopbackCmd.Flags().BoolVar(&hostHardenPersist, "persist", false,
		"also install and enable the boot unit that re-applies the loopback and metadata rules after a reboot")
	hostHardenBlockTenantLoopbackCmd.Flags().BoolVar(&hostHardenDisable, "disable", false,
		"opt this host out: remove the rules and boot unit and keep the daemon from re-applying them")
	hostHardenBlockTenantLoopbackCmd.Flags().BoolVar(&hostHardenEnable, "enable", false,
		"undo --disable and apply the block again")
	hostHardenBlockTenantLoopbackCmd.MarkFlagsMutuallyExclusive("disable", "enable")
	hostHardenBlockTenantLoopbackCmd.MarkFlagsMutuallyExclusive("disable", "persist")
	hostHardenBlockTenantLoopbackCmd.Flags().IntVar(&hostHardenXtablesWait, "xtables-wait", hostharden.DefaultXtablesWait,
		"seconds each iptables call waits for the xtables lock (the boot unit passes a longer wait)")
	hostHardenBlockMetadataCmd.Flags().BoolVar(&hostHardenPersist, "persist", false,
		"also install and enable the boot unit that re-applies the rule after a reboot")
}

func runHostHardenBlockMetadata(cmd *cobra.Command, args []string) error {
	applied, detail, err := hostharden.BlockMetadataFromBridge(args[0])
	if err != nil {
		return err
	}
	mark := "="
	if applied {
		mark = "✓"
	}
	fmt.Fprintf(cmd.OutOrStdout(), "%s %s\n", mark, detail)
	if !hostHardenPersist {
		return nil
	}
	bin, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve this binary's path for the boot unit: %w", err)
	}
	if err := hostharden.InstallPersistentUnit(bin, args[0]); err != nil {
		return err
	}
	fmt.Fprintf(cmd.OutOrStdout(), "✓ boot unit %s installed and enabled\n", hostharden.ImdsBlockUnitPath)
	return nil
}
