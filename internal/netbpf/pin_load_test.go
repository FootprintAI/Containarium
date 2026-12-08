//go:build ebpf_load

package netbpf

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

const pinLoadDir = "/sys/fs/bpf/containarium-test-pins"

// pinnedProgram is the program the link pinned for a veth runs, and the veth.
func pinnedProgram(t *testing.T, hook string, ifindex int) (ebpf.ProgramID, int) {
	t.Helper()
	lnk, err := link.LoadPinnedLink(filepath.Join(pinLoadDir, linkPinName(hook, ifindex)), nil)
	if err != nil {
		t.Fatalf("pinned %s link of ifindex %d: %v", hook, ifindex, err)
	}
	defer func() { _ = lnk.Close() }()
	info, err := lnk.Info()
	if err != nil || info.TCX() == nil {
		t.Fatalf("link info: %v", err)
	}
	return info.Program, int(info.TCX().Ifindex)
}

func pinLoad(t *testing.T) *Loader {
	t.Helper()
	l, err := LoadWithOptions(ebpfLoadObjPath, Options{PinDir: pinLoadDir})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if err := l.PinError(); err != nil {
		t.Fatalf("pinning: %v", err)
	}
	return l
}

// The programs outlive the loader that attached them, and the next loader
// replaces them in place (#4099).
func TestPin_ProgramsOutliveTheLoaderAndAreTakenOver(t *testing.T) {
	unpin := func() { _, _ = RemovePins(pinLoadDir) }
	unpin()
	t.Cleanup(unpin)
	ifindex, err := VethIndex(ebpfLoadHostVeth)
	if err != nil {
		t.Fatal(err)
	}

	first := pinLoad(t)
	if err := first.AttachVeth(ifindex); err != nil {
		t.Fatal(err)
	}
	ingressPin := filepath.Join(pinLoadDir, linkPinName(pinHookIngress, ifindex))
	if _, err := os.Stat(ingressPin); !os.IsNotExist(err) {
		t.Fatalf("pinned before pinning was switched on: %v", err)
	}
	first.SetPinning(true) // pins what is attached, and what is attached from here on
	if err := first.AttachVethEgress(ifindex); err != nil {
		t.Fatal(err)
	}
	// Off and on again, and a pin someone removed, are put right.
	first.SetPinning(false)
	if entries, _ := os.ReadDir(pinLoadDir); len(entries) != 0 {
		t.Fatalf("%d pins left with pinning off", len(entries))
	}
	first.SetPinning(true)
	if err := os.Remove(ingressPin); err != nil {
		t.Fatal(err)
	}
	first.SetPinning(true)
	if err := first.PinError(); err != nil {
		t.Fatalf("pinning: %v", err)
	}
	if err := first.CloseKeepingPins(); err != nil {
		t.Fatal(err)
	}
	firstProg, on := pinnedProgram(t, pinHookIngress, ifindex)
	if on != ifindex {
		t.Fatalf("after the loader closed, the link is on ifindex %d, want %d: the program was detached", on, ifindex)
	}
	// A pin whose name is not its link's veth is not taken for that veth.
	stale := filepath.Join(pinLoadDir, linkPinName(pinHookIngress, ifindex+1000))
	if lnk, err := link.LoadPinnedLink(filepath.Join(pinLoadDir, linkPinName(pinHookEgress, ifindex)), nil); err != nil {
		t.Fatal(err)
	} else if err := lnk.Pin(stale); err != nil { // moves the egress pin
		t.Fatal(err)
	} else {
		_ = lnk.Close()
	}

	second := pinLoad(t)
	if got := second.Inherited(); got != 1 || !second.InheritedVeth(ifindex) {
		t.Fatalf("the next loader inherited %d veths, want the one", got)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("the misnamed pin is still there: %v", err)
	}
	if err := second.AttachVeth(ifindex); err != nil {
		t.Fatal(err)
	}
	if prog, _ := pinnedProgram(t, pinHookIngress, ifindex); prog != firstProg {
		t.Fatal("AttachVeth replaced the earlier program before TakeOver")
	}
	if err := second.TakeOver(); err != nil {
		t.Fatalf("TakeOver: %v", err)
	}
	secondProg, on := pinnedProgram(t, pinHookIngress, ifindex)
	if secondProg == firstProg || on != ifindex || second.Inherited() != 0 {
		t.Fatalf("after TakeOver: program %d (was %d) on ifindex %d, %d still inherited", secondProg, firstProg, on, second.Inherited())
	}
	if err := second.CloseKeepingPins(); err != nil {
		t.Fatal(err)
	}

	// A veth the next loader is not asked to attach keeps the earlier program
	// while it exists: the loader's maps know nothing of it.
	third := pinLoad(t)
	if third.Inherited() != 1 {
		t.Fatalf("inherited %d veths, want 1", third.Inherited())
	}
	if err := third.TakeOver(); err != nil {
		t.Fatal(err)
	}
	if prog, on := pinnedProgram(t, pinHookIngress, ifindex); prog != secondProg || on != ifindex || third.Inherited() != 1 || third.InheritedUnclaimed() != 1 {
		t.Fatalf("an unclaimed veth: program %d (was %d) on ifindex %d, %d inherited", prog, secondProg, on, third.Inherited())
	}
	// Asked for and let go again, it still keeps it.
	if err := third.AttachVeth(ifindex); err != nil {
		t.Fatal(err)
	}
	if err := third.DetachVeth(ifindex); err != nil {
		t.Fatal(err)
	}
	if err := third.TakeOver(); err != nil {
		t.Fatal(err)
	}
	if prog, _ := pinnedProgram(t, pinHookIngress, ifindex); prog != secondProg {
		t.Fatal("DetachVeth of a veth still on the earlier program replaced or detached it")
	}
	// Close detaches what is pinned, too.
	if err := third.AttachVeth(ifindex); err != nil {
		t.Fatal(err)
	}
	if err := third.TakeOver(); err != nil {
		t.Fatal(err)
	}
	if prog, _ := pinnedProgram(t, pinHookIngress, ifindex); prog == secondProg || third.Inherited() != 0 {
		t.Fatal("a claimed veth was not taken over")
	}
	if err := third.Close(); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(pinLoadDir); len(entries) != 0 {
		t.Fatalf("%d pins left after Close", len(entries))
	}
}
