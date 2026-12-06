package server

import (
	"strings"

	"github.com/footprintai/containarium/internal/netbpf"
)

// EffectiveNetworkPolicyBPFObject is the CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT
// value the daemon acts on. With the sentry armed and the setting unset, a
// binary that bundles the eBPF objects uses them: the flag then does what it
// says instead of running nothing (#3940). Observation-only network-policy
// logging comes with the object; enforcement stays opt-in through
// CONTAINARIUM_NETWORK_POLICY_ENFORCE.
func EffectiveNetworkPolicyBPFObject(raw string, sentryArmed bool) string {
	return effectiveBPFObject(raw, sentryArmed, len(netbpf.EmbeddedObject()) > 0)
}

func effectiveBPFObject(raw string, sentryArmed, bundled bool) string {
	if strings.TrimSpace(raw) == "" && sentryArmed && bundled {
		return "embedded"
	}
	return raw
}
