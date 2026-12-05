//go:build !windows && !containarium_client

package cmd

import (
	"bytes"
	"strings"
	"testing"

	appconfig "github.com/footprintai/containarium/internal/config"
)

func TestDoctorSentryAdvisory(t *testing.T) {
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
