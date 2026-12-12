package cmd

import (
	"bytes"
	"strings"
	"testing"

	"github.com/footprintai/containarium/pkg/core/incus"
)

// #4236: a remote create returns CREATING and the daemon provisions in the
// background, however long the stack takes. When provisioning outlasts what
// the CLI waits for, the CLI says the box is still provisioning and how to
// wait for it: never a transport deadline, never "failed".

// Provisioning outlasts --wait-timeout: the error names the box as still
// provisioning, says the daemon carries on, and says how to keep waiting.
func TestWaitForContainerReady_OutlastedTimeoutReportsStillProvisioning(t *testing.T) {
	polls := 0
	getFn := func(string) (*incus.ContainerInfo, error) {
		polls++
		return &incus.ContainerInfo{Name: "alice-container", State: "CONTAINER_STATE_PROVISIONING"}, nil
	}
	_, err := waitForContainerReady(getFn, "alice", 0)
	if err == nil {
		t.Fatal("a box still provisioning at the deadline was reported ready")
	}
	if polls == 0 {
		t.Error("the deadline was reported without polling the daemon once")
	}
	msg := err.Error()
	for _, want := range []string{"still provisioning", "PROVISIONING", "containarium get alice", "--wait-timeout"} {
		if !strings.Contains(msg, want) {
			t.Errorf("timeout message %q does not mention %q", msg, want)
		}
	}
	for _, bad := range []string{"deadline exceeded", "failed"} {
		if strings.Contains(msg, bad) {
			t.Errorf("timeout message %q says %q about a box that is fine", msg, bad)
		}
	}
}

// Without --wait the create returns as soon as the daemon has accepted it; the
// summary must say the box is still provisioning and how to wait for it.
func TestPrintProvisioningHint(t *testing.T) {
	var b bytes.Buffer
	printProvisioningHint(&b, "alice", &incus.ContainerInfo{State: "CONTAINER_STATE_CREATING"})
	out := b.String()
	for _, want := range []string{"still provisioning", "--wait", "containarium get alice"} {
		if !strings.Contains(out, want) {
			t.Errorf("hint %q does not mention %q", out, want)
		}
	}

	for _, settled := range []string{"CONTAINER_STATE_RUNNING", "Running", "CONTAINER_STATE_STOPPED"} {
		var none bytes.Buffer
		printProvisioningHint(&none, "alice", &incus.ContainerInfo{State: settled})
		if none.Len() != 0 {
			t.Errorf("a settled box (%s) got a provisioning hint: %q", settled, none.String())
		}
	}
}
