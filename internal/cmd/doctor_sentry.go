//go:build !windows && !containarium_client

package cmd

import (
	"fmt"
	"io"

	appconfig "github.com/footprintai/containarium/internal/config"
	"github.com/footprintai/containarium/internal/server"
)

// printSentryObjectAdvisory warns when the threat sentry is armed with no eBPF
// object to load (#3940). It prints nothing otherwise, and like the rest of
// doctor's advisory sections it never changes the exit code.
func printSentryObjectAdvisory(w io.Writer, sentryArmed bool, bpfObject string) {
	gap := appconfig.SentryObjectGap(sentryArmed, bpfObject)
	if gap == "" {
		return
	}
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintln(w, "Threat sentry (advisory — does not affect the exit code):")
	_, _ = fmt.Fprintf(w, "  ! %s.\n", gap)
	_, _ = fmt.Fprintln(w, "    (Read from this shell's environment; run doctor under the daemon's unit to see its settings.)")
}

// printDoctorSentryAdvisory reads the settings the way the daemon does,
// including the implied default: an armed sentry with the object unset uses the
// bundled objects when this binary has them, so that is not a gap.
func printDoctorSentryAdvisory(w io.Writer) {
	armed := appconfig.LoadThreatDetect().SentryEnabled
	printSentryObjectAdvisory(w, armed, server.EffectiveNetworkPolicyBPFObject(appconfig.LoadNetwork().PolicyBPFObject, armed))
}
