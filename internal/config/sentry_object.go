package config

import "strings"

// SentryObjectGap reports why an armed threat sentry cannot run, from the two
// settings alone: CONTAINARIUM_THREAT_SENTRY on, with no eBPF object named by
// CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT. In that state nothing loads: no
// sentry, no exec or file-open telemetry, no network-policy accounting, and
// nothing else says so (#3940). Returns "" when there is no gap to report: the
// sentry is not armed, or an object is named. Whether a named object actually
// loads is the daemon's to report; this only catches the unset case, which is
// the one an operator can fix with one line.
//
// The daemon logs the result at startup and `containarium doctor` prints it,
// so both name the same fault in the same words.
func SentryObjectGap(sentryArmed bool, bpfObject string) string {
	if !sentryArmed || strings.TrimSpace(bpfObject) != "" {
		return ""
	}
	return EnvThreatSentry + "=1 is set but " + EnvNetworkPolicyBPFObject +
		" is not, so no eBPF object is loaded: the threat sentry, exec and file-open telemetry and network-policy accounting are not running. " +
		"Set " + EnvNetworkPolicyBPFObject + "=embedded to use the object bundled in this binary (or a path to a netpolicy.bpf.o)"
}
