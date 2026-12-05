package server

import (
	"log"
	"strings"

	appconfig "github.com/footprintai/containarium/internal/config"
	"github.com/footprintai/containarium/internal/netbpf"
)

// EffectiveNetworkPolicyBPFObject is the CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT
// value the daemon acts on. With the sentry armed and the setting unset, a
// binary that bundles the eBPF objects uses them: the flag then does what it
// says instead of running nothing (#3940). Observation-only network-policy
// logging comes with the object; enforcement stays opt-in through
// CONTAINARIUM_NETWORK_POLICY_ENFORCE.
func EffectiveNetworkPolicyBPFObject(raw string, sentryArmed bool) string {
	if strings.TrimSpace(raw) == "" && sentryArmed && len(netbpf.EmbeddedObject()) > 0 {
		return "embedded"
	}
	return raw
}

// sentryUnavailableReasonFor says why an armed sentry cannot run, or "" when
// every prerequisite is met. The eBPF-object reasons name what was looked for
// and where: a daemon with CONTAINARIUM_THREAT_SENTRY=1 and no object used to
// run for days reporting nothing (#3940).
//
// objValue is the raw CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT value.
func sentryUnavailableReasonFor(enforcerBuilt bool, objValue string, incusOK, auditOK bool) string {
	if !enforcerBuilt {
		obj := strings.TrimSpace(objValue)
		switch {
		case obj == "":
			return "eBPF object not loaded: " + appconfig.EnvNetworkPolicyBPFObject + " is unset, so no object was looked for " +
				"and this build bundles no embedded object; set " + appconfig.EnvNetworkPolicyBPFObject + " to the path of a netpolicy.bpf.o"
		case !incusOK:
			return "eBPF object not loaded: " + appconfig.EnvNetworkPolicyBPFObject + "=" + obj +
				" is set but the Incus client the network-policy enforcer needs is unavailable"
		default:
			return "eBPF object not loaded: the enforcer for " + appconfig.EnvNetworkPolicyBPFObject + "=" + obj + " was not built"
		}
	}
	if !auditOK {
		return "audit store unavailable (every finding must ride the audit hash chain; requires Postgres)"
	}
	return ""
}

// warnSentryUnavailableAtStartup logs one WARN when the operator armed the
// sentry (CONTAINARIUM_THREAT_SENTRY=1) but a prerequisite is missing, so the
// misconfiguration is visible in the daemon log at start instead of only in
// `containarium security sentry status` (which needs an admin token). Unarmed
// is a choice and logs nothing.
func warnSentryUnavailableAtStartup(armed bool, reason string) {
	if !armed || reason == "" {
		return
	}
	log.Printf("WARN: %s=1 but the threat-detection sentry is NOT running (state UNAVAILABLE): %s", appconfig.EnvThreatSentry, reason)
}
