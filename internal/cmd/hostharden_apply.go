//go:build !containarium_client

package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/footprintai/containarium/internal/hostharden"
)

// metadataBlock is what every command that makes this host run other
// people's containers calls (`cloud enroll`, `cloud login`, `pool join` and
// `service install`). A var only so tests can see the call without touching
// the host's firewall.
var metadataBlock = applyMetadataBlock

// blockMetadataFromBridge and installMetadataBlockUnit are the two
// host-changing steps of applyMetadataBlock; vars only so a test can run the
// helper without touching the firewall or systemd.
var (
	blockMetadataFromBridge  = hostharden.BlockMetadataFromBridge
	installMetadataBlockUnit = hostharden.InstallPersistentUnit
)

// applyMetadataBlock is the #1103 fix-3 mitigation shared by `cloud enroll`,
// `cloud login`, `pool join` and `service install`: block the container bridge's FORWARDED traffic to the
// cloud metadata endpoint, then install a systemd unit so the rule survives
// a reboot. The rule is IPv4 only (iptables, 169.254.169.254); the IPv6
// metadata addresses are not covered by it.
//
// Deliberately has no opt-out. This is the control that stops a tenant
// workload from pivoting through the bridge to the host's cloud identity
// (GCP/AWS/Azure instance credentials) — a flag letting an operator
// consciously disable it would hand that same escape hatch to whoever runs
// `cloud enroll`/`pool join` on a shared or misconfigured host, which is
// exactly the class of breach #1103 exists to close. `service install` has
// no opt-out either, on any self-hosted host, single-tenant ones included
// (maintainer decision on #4585; stated in changelog.d/4585.upgrading.md).
// A GENUINE failure
// (missing iptables, bridge not yet created, nftables-only host) is still
// only a printed warning, never a returned error — that's an environment
// gap, not a policy choice, and must not turn a successful join/enroll
// into a reported failure. The two are not the same thing: one is "we
// couldn't", the other would have been "you told us not to".
//
// No !windows tag: this file has the same build constraint as cloud.go (the
// only caller that also builds on Windows), and on Windows the resulting
// exec.Command calls simply fail fast (no iptables/incus binaries) and get
// reported the same non-fatal way.
func applyMetadataBlock(cmd *cobra.Command, bridge string) {
	bin, err := os.Executable()
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "⚠ could not resolve this binary's path (%v); skipping the metadata-endpoint block (#1103)\n", err)
		return
	}
	applied, detail, err := blockMetadataFromBridge(bridge)
	if err != nil {
		// The unit is not installed on this path, so the command named here
		// must carry --persist to restore both halves.
		fmt.Fprintf(cmd.ErrOrStderr(),
			"⚠ could not block the cloud metadata endpoint (IPv4) from the container bridge (%v)\n"+
				"  a tenant workload that escapes its container may be able to reach instance credentials via %s\n"+
				"  this is NOT skippable — fix the environment, then as root on this host re-run\n"+
				"  `containarium hostharden block-metadata %s --persist` (the rule and the unit that re-applies it at boot)\n",
			err, hostharden.MetadataIP, bridge)
		return
	}
	mark := "="
	if applied {
		mark = "✓"
	}
	fmt.Fprintf(cmd.OutOrStdout(), "%s metadata-endpoint block (#1103): %s\n", mark, detail)
	if err := installMetadataBlockUnit(bin, bridge); err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "⚠ metadata block applied but the reboot-persistence unit failed to install (%v)\n  the rule will NOT survive a reboot until this is fixed\n", err)
	}
}
