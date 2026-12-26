package server

import (
	"errors"
	"strings"
	"testing"

	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

const onBtrfs = pb.FilePolicyBoxUnavailableReason_FILE_POLICY_BOX_UNAVAILABLE_REASON_BTRFS

// twoBoxes runs alice's box (pid 1) on btrfs and bob's (pid 2) on another file
// system.
func twoBoxes(t *testing.T) *fpFixture {
	t.Helper()
	f := newFPFixture(t, true)
	f.boxes = []incus.ContainerInfo{
		{Name: "alice-container", State: "Running", Pid: 1},
		{Name: "bob-container", State: "Running", Pid: 2},
	}
	f.w.boxReason = func(pid int64) (pb.FilePolicyBoxUnavailableReason, error) {
		if pid == 1 {
			return onBtrfs, nil
		}
		return boxAvailable, nil
	}
	return f
}

func unavailableNames(w *FilePolicyWatcher) string {
	var names []string
	for _, b := range w.UnavailableBoxes() {
		names = append(names, b.GetContainer())
	}
	return strings.Join(names, ",")
}

// The report does not wait for a policy: an operator sees it before setting
// one. Core containers are never policed and never listed.
func TestFilePolicyWatcher_BtrfsBoxIsReportedWithoutAPolicy(t *testing.T) {
	f := twoBoxes(t)
	f.boxes = append(f.boxes, incus.ContainerInfo{Name: "core", State: "Running", Pid: 1, Role: incus.RolePostgres})
	f.pass()
	if got := unavailableNames(f.w); got != "alice-container" {
		t.Fatalf("unavailable = %q", got)
	}
}

func TestFilePolicyWatcher_UnavailableBoxesFollowTheBoxes(t *testing.T) {
	f := twoBoxes(t)
	f.setPolicy(t, pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE, sshKeyEntry())
	f.pass()

	// A failed lookup keeps the last answer and leaves the policy alone.
	was := f.w.boxReason
	f.w.boxReason = func(int64) (pb.FilePolicyBoxUnavailableReason, error) {
		return boxAvailable, errors.New("statfs failed")
	}
	f.pass()
	if got := unavailableNames(f.w); got != "alice-container" {
		t.Errorf("after a failed lookup: unavailable = %q", got)
	}
	if len(f.kernel.boxes[10].Deny) != 1 || len(f.kernel.boxes[20].Deny) != 1 {
		t.Errorf("after a failed lookup a box lost its policy: %+v", f.kernel.boxes)
	}
	if note := f.w.rootNoted["bob-container"]; !strings.Contains(note, "statfs failed") {
		t.Errorf("after a failed lookup: note = %q", note)
	}
	f.w.boxReason = was

	// The box comes back on another pool.
	f.boxes[0].Pid = 3
	f.pass()
	if got := unavailableNames(f.w); got != "" || len(f.w.rootNoted) != 0 {
		t.Errorf("after the move: unavailable = %q, notes = %v", got, f.w.rootNoted)
	}
	if len(f.kernel.boxes[30].Deny) != 1 {
		t.Error("after the move the box is not policed")
	}

	// And back; then it stops, and a stopped box is not listed.
	f.boxes[0].Pid = 1
	f.pass()
	if got := unavailableNames(f.w); got != "alice-container" {
		t.Errorf("back on btrfs: unavailable = %q", got)
	}
	f.boxes = f.boxes[1:]
	f.pass()
	if got := unavailableNames(f.w); got != "" || len(f.w.rootNoted) != 0 {
		t.Errorf("after the stop: unavailable = %q, notes = %v", got, f.w.rootNoted)
	}
}
