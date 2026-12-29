//go:build linux && !containarium_client

// Tagged like exec_allow_pin_test.go, whose fakeBox these tests use.

package server

import (
	"context"
	"errors"
	"strings"
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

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
