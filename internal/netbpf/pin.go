package netbpf

// Keeping the programs attached across a daemon stop or restart (#4099).
//
// With Options.PinDir set, every TCX link is pinned there as it is attached, so
// the program on a veth outlives the process that put it there, and goes on
// deciding with the maps as that process left them. The next process loads its
// own programs and maps, fills them, and only then moves each pinned link over
// to its program (TakeOver). That is one atomic replacement per veth: no packet
// crosses a veth with no program on it.
//
// Nothing of the earlier process's maps is read, so its version does not matter,
// with one exception: waf_flows, the steered connections, is pinned too and is
// reused when its layout is the one this object declares. Otherwise this object
// starts with an empty one and the connections steered so far are reset.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// DefaultPinDir is where the daemon pins. bpffs: gone with a reboot.
const DefaultPinDir = "/sys/fs/bpf/containarium/netpolicy"

// Options are what a Loader can be asked for beyond the object itself.
type Options struct {
	// PinDir is a directory on bpffs to pin the veth links and waf_flows in.
	// Empty: nothing is pinned, and the programs go with the process.
	PinDir string
}

const (
	pinHookIngress = "ingress"
	pinHookEgress  = "egress"
)

// linkPinName is the file a veth's link is pinned as.
func linkPinName(hook string, ifindex int) string { return hook + "-" + strconv.Itoa(ifindex) }

// parseLinkPinName is the inverse of linkPinName.
func parseLinkPinName(name string) (hook string, ifindex int, ok bool) {
	hook, num, found := strings.Cut(name, "-")
	if !found || (hook != pinHookIngress && hook != pinHookEgress) {
		return "", 0, false
	}
	ifindex, err := strconv.Atoi(num)
	if err != nil || ifindex <= 0 || linkPinName(hook, ifindex) != name {
		return "", 0, false
	}
	return hook, ifindex, true
}

// RemovePins detaches whatever a daemon left pinned in dir, for a start with
// the network-policy enforcer switched off. It reports whether there was
// anything.
func RemovePins(dir string) (bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) == 0 {
		return false, nil // nothing pinned, or no bpffs
	}
	return true, os.RemoveAll(dir)
}

// adoptPinnedMap opens the map pinned at path if it has spec's layout.
func adoptPinnedMap(path string, spec *ebpf.MapSpec) *ebpf.Map {
	m, err := ebpf.LoadPinnedMap(path, nil)
	if err != nil {
		return nil
	}
	if spec.Compatible(m) != nil {
		_ = m.Close()
		return nil
	}
	return m
}

// preparePins makes the pin directory, pins waf_flows and opens the links an
// earlier process left. A failure is kept for PinError: the loader works, but
// its programs will go with the process.
func (l *Loader) preparePins() {
	if l.pinDir == "" {
		return
	}
	if err := os.MkdirAll(l.pinDir, 0o700); err != nil {
		l.notePinError(fmt.Errorf("create %s (is bpffs mounted?): %w", l.pinDir, err))
		l.pinDir = "" // nothing can be pinned
		return
	}
	if m := l.coll.Maps[mapWAFFlows]; m != nil {
		// This loader's map, which is the earlier process's when it was reused.
		path := filepath.Join(l.pinDir, mapWAFFlows)
		_ = os.Remove(path)
		if err := m.Pin(path); err != nil {
			l.notePinError(fmt.Errorf("pin %s: %w", path, err))
		}
	}
	entries, err := os.ReadDir(l.pinDir)
	if err != nil {
		l.notePinError(err)
		return
	}
	for _, entry := range entries {
		hook, ifindex, ok := parseLinkPinName(entry.Name())
		if !ok {
			continue
		}
		path := filepath.Join(l.pinDir, entry.Name())
		lnk, err := link.LoadPinnedLink(path, nil)
		if err != nil {
			_ = os.Remove(path)
			continue
		}
		// A link whose veth is gone reports ifindex 0, and the number may be
		// another veth's by now.
		info, err := lnk.Info()
		want := map[string]ebpf.AttachType{pinHookIngress: ebpf.AttachTCXIngress, pinHookEgress: ebpf.AttachTCXEgress}[hook]
		if err != nil || info.TCX() == nil || int(info.TCX().Ifindex) != ifindex || ebpf.AttachType(info.TCX().AttachType) != want {
			_ = lnk.Unpin()
			_ = lnk.Close()
			continue
		}
		if hook == pinHookIngress {
			l.inherited[ifindex] = lnk
		} else {
			l.inheritedEgress[ifindex] = lnk
		}
	}
}

func (l *Loader) notePinError(err error) {
	if l.pinErr == nil {
		l.pinErr = err
	}
}

// PinError is why something could not be pinned, or nil. With an error, a stop
// or restart of this process detaches the programs it could not pin.
func (l *Loader) PinError() error { return l.pinErr }

// Pinned reports whether the loader pins what it attaches. False when the pin
// directory could not be made.
func (l *Loader) Pinned() bool { return l.pinDir != "" }

// Inherited is how many veths still run a program an earlier process attached.
func (l *Loader) Inherited() int { return len(l.inherited) }

// InheritedVeth reports whether ifindex still runs an earlier process's program.
func (l *Loader) InheritedVeth(ifindex int) bool { return l.inherited[ifindex] != nil }

func (l *Loader) pinLink(lnk link.Link, hook string, ifindex int) {
	if l.pinDir == "" {
		return
	}
	path := filepath.Join(l.pinDir, linkPinName(hook, ifindex))
	_ = os.Remove(path) // a leftover that preparePins could not open
	if err := lnk.Pin(path); err != nil {
		l.notePinError(fmt.Errorf("pin %s: %w", path, err))
	}
}

// dropLink detaches a link for good.
func dropLink(lnk link.Link) error {
	return errors.Join(lnk.Unpin(), lnk.Close())
}

// TakeOver moves every veth an earlier process left attached over to this
// loader's programs, each in one atomic replacement. Call it once this loader's
// maps hold what its programs need. A veth AttachVeth was not asked for since
// the load is detached instead, as is one whose link cannot be moved; the
// latter is then attached afresh.
func (l *Loader) TakeOver() error {
	var errs []error
	for ifindex, lnk := range l.inherited {
		delete(l.inherited, ifindex)
		if !l.claimed[ifindex] {
			errs = append(errs, dropLink(lnk))
			continue
		}
		if err := lnk.Update(l.coll.Programs[progNetpolicy]); err != nil {
			errs = append(errs, fmt.Errorf("netbpf: take over ifindex %d: %w", ifindex, err), dropLink(lnk), l.AttachVeth(ifindex))
			continue
		}
		l.links[ifindex] = lnk
	}
	for ifindex, lnk := range l.inheritedEgress {
		delete(l.inheritedEgress, ifindex)
		if !l.claimedEgress[ifindex] || !l.hasEgressProgram() {
			errs = append(errs, dropLink(lnk))
			continue
		}
		if err := lnk.Update(l.coll.Programs[progNetpolicyEgress]); err != nil {
			errs = append(errs, fmt.Errorf("netbpf: take over egress ifindex %d: %w", ifindex, err), dropLink(lnk), l.AttachVethEgress(ifindex))
			continue
		}
		l.egressLinks[ifindex] = lnk
	}
	return errors.Join(errs...)
}

// CloseKeepingPins frees the loader and leaves what it pinned attached, for
// the next process to take over. Without a pin directory it is Close.
func (l *Loader) CloseKeepingPins() error {
	if l.pinDir == "" {
		return l.Close()
	}
	var errs []error
	for _, links := range []map[int]link.Link{l.links, l.egressLinks, l.inherited, l.inheritedEgress} {
		for _, lnk := range links {
			errs = append(errs, lnk.Close()) // the descriptor; the pin holds the link
		}
	}
	l.links, l.egressLinks, l.inherited, l.inheritedEgress = nil, nil, nil, nil
	if l.coll != nil {
		l.coll.Close()
		l.coll = nil
	}
	return errors.Join(errs...)
}
