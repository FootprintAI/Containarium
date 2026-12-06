//go:build !windows && !containarium_client

package cmd

import (
	"bytes"
	"strings"
	"testing"

	appconfig "github.com/footprintai/containarium/internal/config"
	"github.com/footprintai/containarium/internal/netbpf"
)

func TestDoctorSentryAdvisory(t *testing.T) {
	if len(netbpf.EmbeddedObject()) > 0 {
		t.Skip("this build bundles the objects; an unset setting is implied, see TestDoctorSentryAdvisory_BundledBuildImpliesTheObject")
	}
	t.Setenv(appconfig.EnvThreatSentry, "1")
	t.Setenv(appconfig.EnvNetworkPolicyBPFObject, "")
	var out bytes.Buffer
	printDoctorSentryAdvisory(&out)
	for _, want := range []string{"does not affect the exit code", "CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT=embedded"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("advisory missing %q:\n%s", want, out.String())
		}
	}

	t.Setenv(appconfig.EnvNetworkPolicyBPFObject, "embedded")
	out.Reset()
	printDoctorSentryAdvisory(&out)
	if out.Len() != 0 {
		t.Errorf("expected no output, got:\n%s", out.String())
	}
}

// On a binary that bundles the eBPF objects an armed sentry with the setting
// unset loads them (#3940), so doctor must not call that a gap.
func TestDoctorSentryAdvisory_BundledBuildImpliesTheObject(t *testing.T) {
	if len(netbpf.EmbeddedObject()) == 0 {
		t.Skip("this build bundles no eBPF object; run with -tags embed_bpf after make build-bpf")
	}
	t.Setenv(appconfig.EnvThreatSentry, "1")
	t.Setenv(appconfig.EnvNetworkPolicyBPFObject, "")
	var out bytes.Buffer
	printDoctorSentryAdvisory(&out)
	if out.Len() != 0 {
		t.Errorf("bundled binary, unset object: want no advisory, got:\n%s", out.String())
	}
}
