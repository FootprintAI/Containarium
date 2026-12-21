package cmd

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/footprintai/containarium/pkg/core/incus"
)

const createFailure = `image pull failed: remote "images" has no image "ubuntu/99.04"`

// #4250: `create --wait` fails with the daemon's cause for a failed create.
func TestWaitForContainerReady_FailedCreatePrintsTheCause(t *testing.T) {
	getFn := func(string) (*incus.ContainerInfo, error) {
		return &incus.ContainerInfo{Name: "alice-container", State: "CONTAINER_STATE_ERROR", ProvisioningError: createFailure}, nil
	}
	_, err := waitForContainerReady(getFn, "alice", time.Minute)
	if err == nil {
		t.Fatal("a failed create was reported ready")
	}
	if !strings.Contains(err.Error(), createFailure) {
		t.Errorf("error %q does not carry the cause %q", err, createFailure)
	}
	if strings.Contains(err.Error(), "see the daemon log") {
		t.Errorf("error %q sends the user to a log when the cause is known", err)
	}
}

// A daemon that predates the field answers ERROR with no cause: --wait still
// fails, and says where the cause is.
func TestWaitForContainerReady_FailedCreateWithoutACause(t *testing.T) {
	getFn := func(string) (*incus.ContainerInfo, error) {
		return &incus.ContainerInfo{Name: "alice-container", State: "CONTAINER_STATE_ERROR"}, nil
	}
	_, err := waitForContainerReady(getFn, "alice", time.Minute)
	if err == nil || !strings.Contains(err.Error(), "daemon log") {
		t.Fatalf("err = %v, want a failure that points at the daemon log", err)
	}
}

// `containarium get` shows the cause, escaped like every line from the daemon,
// and nothing for a box without one.
func TestPrintProvisioningError(t *testing.T) {
	var none bytes.Buffer
	printProvisioningError(&none, &incus.ContainerInfo{State: "CONTAINER_STATE_RUNNING"})
	if none.Len() != 0 {
		t.Errorf("a box with no failure printed %q", none.String())
	}

	var b bytes.Buffer
	printProvisioningError(&b, &incus.ContainerInfo{State: "CONTAINER_STATE_ERROR", ProvisioningError: createFailure + "\x1b[2J"})
	out := b.String()
	for _, want := range []string{"Provisioning failed", createFailure} {
		if !strings.Contains(out, want) {
			t.Errorf("output %q missing %q", out, want)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Errorf("a control sequence reached the terminal: %q", out)
	}
}
