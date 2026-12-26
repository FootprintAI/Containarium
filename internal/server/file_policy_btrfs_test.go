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

// A box on btrfs is reported as unavailable, but its policy goes to the kernel
// like any other box's: above all, an armed exec allow list stays armed there
// and fails closed, whatever the box's root turns out to be on (#4144).
func TestFilePolicyWatcher_BtrfsBoxIsUnavailableAndStaysArmed(t *testing.T) {
	procRoot, _, _ := fakeBox(t)
	c := newDigestCache(procRoot)
	_, sum, err := c.digest(7, "/usr/bin/true")
	if err != nil {
		t.Fatal(err)
	}
	f := twoBoxes(t)
	f.w.digests = c
	f.boxes[0].Pid = 7
	reason := boxAvailable
	f.w.boxReason = func(pid int64) (pb.FilePolicyBoxUnavailableReason, error) {
		if pid == 7 {
			return reason, nil
		}
		return boxAvailable, nil
	}
	f.setPolicy(t, pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE, sshKeyEntry())
	if err := f.store.SetOverride(context.Background(), "alice-container", &pb.FilePolicy{
		Mode:      pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE,
		Entries:   []*pb.FilePolicyEntry{sshKeyEntry()},
		ExecMode:  pb.FilePolicyExecMode_FILE_POLICY_EXEC_MODE_ALLOW_LIST,
		ExecAllow: []*pb.FilePolicyExecAdmit{{Path: "/usr/bin/true", Sha256: sum}},
	}); err != nil {
		t.Fatal(err)
	}

	// Armed while the box is on another file system, and still when it is seen
	// on btrfs: that must not be a way to disarm the list.
	for _, reason = range []pb.FilePolicyBoxUnavailableReason{boxAvailable, onBtrfs} {
		f.pass()
		if st := f.kernel.boxes[70]; st.Mode != FileModeDeny || !st.ExecAllowList || len(st.Admit) != 1 || len(st.Deny) != 1 {
			t.Errorf("reason %v: the box holds %+v, want its list armed", reason, st)
		}
	}
	if len(f.kernel.removes) != 0 {
		t.Errorf("removed %v from the kernel", f.kernel.removes)
	}
	if st := f.kernel.boxes[20]; len(st.Deny) != 1 {
		t.Errorf("the other box is not policed: %+v", st)
	}
	boxes := f.w.UnavailableBoxes()
	if len(boxes) != 1 || boxes[0].GetContainer() != "alice-container" || boxes[0].GetReason() != onBtrfs {
		t.Fatalf("unavailable boxes = %v", boxes)
	}
	if note := f.w.rootNoted["alice-container"]; !strings.Contains(note, "btrfs") || !strings.Contains(note, "expected to refuse every program") {
		t.Errorf("note = %q", note)
	}
	if f.w.Status() != "ok" {
		t.Errorf("backend status = %q: one box does not make it unavailable", f.w.Status())
	}
}

// A box armed for the first time while already on btrfs is armed too.
func TestFilePolicyWatcher_BtrfsBoxIsArmedOnAFreshWatcher(t *testing.T) {
	procRoot, _, _ := fakeBox(t)
	c := newDigestCache(procRoot)
	_, sum, err := c.digest(7, "/usr/bin/true")
	if err != nil {
		t.Fatal(err)
	}
	for name, probeErr := range map[string]error{"on btrfs": nil, "file system unknown": errors.New("statfs failed")} {
		t.Run(name, func(t *testing.T) {
			f := newFPFixture(t, true)
			f.w.digests = c
			f.w.boxReason = func(int64) (pb.FilePolicyBoxUnavailableReason, error) { return onBtrfs, probeErr }
			f.boxes[0].Pid = 7
			if err := f.store.SetOverride(context.Background(), "alice-container", &pb.FilePolicy{
				Mode:      pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE,
				ExecMode:  pb.FilePolicyExecMode_FILE_POLICY_EXEC_MODE_ALLOW_LIST,
				ExecAllow: []*pb.FilePolicyExecAdmit{{Path: "/usr/bin/true", Sha256: sum}},
			}); err != nil {
				t.Fatal(err)
			}
			f.pass()
			if st := f.kernel.boxes[70]; !st.ExecAllowList || st.Mode != FileModeDeny {
				t.Errorf("applied %+v, want the list armed", st)
			}
		})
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
