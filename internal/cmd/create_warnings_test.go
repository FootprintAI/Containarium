package cmd

import (
	"bytes"
	"strings"
	"testing"

	"github.com/footprintai/containarium/pkg/core/incus"
)

// --wait replaces the create response with the polled box, which carries no
// warnings; the create response's must survive (#4171).
func TestSettledInfo_KeepsCreateWarnings(t *testing.T) {
	created := &incus.ContainerInfo{Name: "a", Warnings: []string{"step 1 failed"}}
	final := &incus.ContainerInfo{Name: "a", IPAddress: "10.0.0.5"}
	got := settledInfo(created, final)
	if got.IPAddress != "10.0.0.5" {
		t.Errorf("settled state not used: %+v", got)
	}
	if len(got.Warnings) != 1 || got.Warnings[0] != "step 1 failed" {
		t.Errorf("warnings dropped: %v", got.Warnings)
	}
	if got := settledInfo(created, nil); got != created {
		t.Error("a nil poll result must keep the create response")
	}
}

func TestPrintCreateWarnings(t *testing.T) {
	var none bytes.Buffer
	printCreateWarnings(&none, nil)
	if none.Len() != 0 {
		t.Errorf("no warnings must print nothing, got %q", none.String())
	}
	var b bytes.Buffer
	printCreateWarnings(&b, []string{`stack "x" pre-install step 7 of 11 failed (wget): exit status 8`})
	for _, want := range []string{"WARNING", "pre-install step 7", "exit status 8"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("output %q missing %q", b.String(), want)
		}
	}
}
