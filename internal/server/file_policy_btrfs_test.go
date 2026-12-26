package server

import (
	"context"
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

// A box on btrfs is reported as unavailable and gets nothing in the kernel,
// neither its deny list nor an exec allow list that would refuse every
// program; a box beside it is policed as before (#4144).
func TestFilePolicyWatcher_BtrfsBoxIsUnavailable(t *testing.T) {
	f := twoBoxes(t)
	f.setPolicy(t, pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE, sshKeyEntry())
	if err := f.store.SetOverride(context.Background(), "alice-container", &pb.FilePolicy{
		Mode:      pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE,
		Entries:   []*pb.FilePolicyEntry{sshKeyEntry()},
		ExecMode:  pb.FilePolicyExecMode_FILE_POLICY_EXEC_MODE_ALLOW_LIST,
		ExecAllow: []*pb.FilePolicyExecAdmit{{Path: "/usr/bin/ssh", Sha256: strings.Repeat("a", 64)}},
	}); err != nil {
		t.Fatal(err)
	}
	f.pass()

	if st, ok := f.kernel.boxes[10]; ok {
		t.Errorf("the btrfs box was applied: %+v", st)
	}
	if st := f.kernel.boxes[20]; len(st.Deny) != 1 {
		t.Errorf("the other box is not policed: %+v", st)
	}
	boxes := f.w.UnavailableBoxes()
	if len(boxes) != 1 || boxes[0].GetContainer() != "alice-container" || boxes[0].GetReason() != onBtrfs {
		t.Fatalf("unavailable boxes = %v", boxes)
	}
	if note := f.w.noted["alice-container"]; !strings.Contains(note, "unavailable") || !strings.Contains(note, "btrfs") {
		t.Errorf("note = %q", note)
	}
	if f.w.Status() != "ok" {
		t.Errorf("backend status = %q: one box does not make it unavailable", f.w.Status())
	}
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

	// A failed lookup keeps the last answer and writes nothing.
	was := f.w.boxReason
	f.w.boxReason = func(int64) (pb.FilePolicyBoxUnavailableReason, error) {
		return boxAvailable, errors.New("statfs failed")
	}
	f.pass()
	if got := unavailableNames(f.w); got != "alice-container" {
		t.Errorf("after a failed lookup: unavailable = %q", got)
	}
	if _, ok := f.kernel.boxes[10]; ok {
		t.Error("after a failed lookup the btrfs box was applied")
	}
	if len(f.kernel.boxes[20].Deny) != 1 {
		t.Error("after a failed lookup the other box lost its policy")
	}
	f.w.boxReason = was

	// The box comes back on another pool.
	f.boxes[0].Pid = 3
	f.pass()
	if got := unavailableNames(f.w); got != "" {
		t.Errorf("after the move: unavailable = %q", got)
	}
	if len(f.kernel.boxes[30].Deny) != 1 {
		t.Error("after the move the box is not policed")
	}

	// And back: what the kernel held for it is removed.
	f.boxes[0].Pid = 1
	f.pass()
	if len(f.kernel.boxes) != 1 || unavailableNames(f.w) != "alice-container" {
		t.Errorf("back on btrfs: kernel = %v, unavailable = %q", f.kernel.boxes, unavailableNames(f.w))
	}

	// A stopped box is not listed.
	f.boxes = f.boxes[1:]
	f.pass()
	if got := unavailableNames(f.w); got != "" {
		t.Errorf("after the stop: unavailable = %q", got)
	}
}
