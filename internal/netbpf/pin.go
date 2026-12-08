package netbpf

// Keeping the programs attached across a daemon stop or restart (#4099).
//
// With Options.PinDir set and SetPinning(true), every TCX link is pinned there,
// so the program on a veth outlives the process that put it there, and goes on
// deciding with the maps as that process left them. The next process loads its
// own programs and maps, fills them, and only then moves each pinned link over
// to its program (TakeOver). That is one atomic replacement per veth: a veth
// that had a program is never without one while it exists.
//
// Nothing of the earlier process's maps is read, so its version does not matter,
// with one exception: waf_flows, the steered connections, is pinned too and is
// reused when its layout is the one this object declares. Otherwise this object
// starts with an empty one and the connections steered so far are reset.

import (
	"errors"
	"fmt"
	"maps"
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

// HasPins reports whether a daemon left anything pinned in dir.
func HasPins(dir string) bool {
	entries, err := os.ReadDir(dir)
	return err == nil && len(entries) > 0
}

// RemovePins detaches whatever a daemon left pinned in dir, for a start with
// the network-policy enforcer switched off. It reports whether there was
// anything.
func RemovePins(dir string) (bool, error) {
	if !HasPins(dir) {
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

// preparePins makes the pin directory and opens the links an earlier process
// left. If the directory cannot be made nothing can be pinned, and nothing can
// have been left in it.
func (l *Loader) preparePins() {
	if l.pinDir == "" {
		return
	}
	if err := os.MkdirAll(l.pinDir, 0o700); err != nil {
		l.notePinError(fmt.Errorf("create %s (is bpffs mounted?): %w", l.pinDir, err))
		l.pinDir = "" // nothing can be pinned
		return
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
		if !linkOn(lnk, hook, ifindex) {
			_ = dropLink(lnk)
			continue
		}
		if hook == pinHookIngress {
			l.inherited[ifindex] = lnk
		} else {
			l.inheritedEgress[ifindex] = lnk
		}
	}
}

// linkOn reports whether lnk is still attached to that hook of that veth. A
// link whose veth is gone reports ifindex 0, and the number may be another
// veth's by now.
func linkOn(lnk link.Link, hook string, ifindex int) bool {
	info, err := lnk.Info()
	want := map[string]ebpf.AttachType{pinHookIngress: ebpf.AttachTCXIngress, pinHookEgress: ebpf.AttachTCXEgress}[hook]
	return err == nil && info.TCX() != nil && int(info.TCX().Ifindex) == ifindex && ebpf.AttachType(info.TCX().AttachType) == want
}

func (l *Loader) notePinError(err error) {
	if l.pinErr == nil {
		l.pinErr = err
	}
}

// PinError is why something could not be pinned at the load or in the latest
// SetPinning(true), or nil. With an error, a stop or restart of this process
// detaches the programs it could not pin.
func (l *Loader) PinError() error { return l.pinErr }

// Pinned reports whether the loader pins what it attaches. False when the pin
// directory could not be made.
func (l *Loader) Pinned() bool { return l.pinDir != "" }

// Inherited is how many veths still run a program an earlier process attached.
func (l *Loader) Inherited() int { return len(l.inherited) }

// InheritedUnclaimed is how many of them AttachVeth has not been asked for.
func (l *Loader) InheritedUnclaimed() int {
	n := 0
	for ifindex := range l.inherited {
		if !l.claimed[ifindex] {
			n++
		}
	}
	return n
}

// InheritedVeth reports whether ifindex still runs an earlier process's program.
func (l *Loader) InheritedVeth(ifindex int) bool { return l.inherited[ifindex] != nil }

// SetPinning switches pinning of this loader's own links and of waf_flows on or
// off. On, it also pins again whatever is not pinned, so call it every pass:
// PinError is then what failed in the latest one. Off leaves the links
// attached, to go with the process. Links still on an earlier process's
// programs are not touched either way.
func (l *Loader) SetPinning(on bool) {
	if l.pinDir == "" || l.coll == nil {
		return
	}
	l.pinning, l.pinErr = on, nil
	flows := l.coll.Maps[mapWAFFlows]
	if !on {
		for _, links := range []map[int]link.Link{l.links, l.egressLinks} {
			for _, lnk := range links {
				_ = lnk.Unpin()
			}
		}
		if flows != nil {
			_ = flows.Unpin()
		}
		_ = os.Remove(filepath.Join(l.pinDir, mapWAFFlows)) // an earlier process's
		return
	}
	if err := os.MkdirAll(l.pinDir, 0o700); err != nil {
		l.notePinError(err)
		return
	}
	if flows != nil {
		// This loader's map, which is the earlier process's when it was reused.
		path := filepath.Join(l.pinDir, mapWAFFlows)
		if !flows.IsPinned() || !exists(path) {
			_ = flows.Unpin()
			_ = os.Remove(path)
			if err := flows.Pin(path); err != nil {
				l.notePinError(fmt.Errorf("pin %s: %w", path, err))
			}
		}
	}
	for ifindex, lnk := range l.links {
		l.pinLink(lnk, pinHookIngress, ifindex)
	}
	for ifindex, lnk := range l.egressLinks {
		l.pinLink(lnk, pinHookEgress, ifindex)
	}
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// pinLink pins a link of this loader's while pinning is on. A pin someone
// removed is put back.
func (l *Loader) pinLink(lnk link.Link, hook string, ifindex int) {
	if !l.pinning {
		return
	}
	path := filepath.Join(l.pinDir, linkPinName(hook, ifindex))
	if exists(path) {
		return // this link's: preparePins and TakeOver leave no other there
	}
	_ = lnk.Unpin() // forget a pin someone removed
	if err := lnk.Pin(path); err != nil {
		l.notePinError(fmt.Errorf("pin %s: %w", path, err))
	}
}

// dropLink detaches a link for good.
func dropLink(lnk link.Link) error {
	return errors.Join(lnk.Unpin(), lnk.Close())
}

// TakeOver moves the veths an earlier process left attached over to this
// loader's programs, each in one atomic replacement. Call it once this loader's
// maps hold what its programs need, and again while Inherited is not 0: a veth
// AttachVeth was not asked for stays on the earlier program for as long as the
// veth exists, since this loader's maps know nothing of it. A link that cannot
// be moved is replaced by a fresh attachment, made before the old one goes.
func (l *Loader) TakeOver() error {
	ingress := l.takeOver(pinHookIngress, l.inherited, l.claimed, l.links, l.coll.Programs[progNetpolicy], ebpf.AttachTCXIngress,
		func(int) bool { return true })
	// An egress program follows its veth's ingress one: it stays the earlier
	// process's only while that does.
	egress := l.takeOver(pinHookEgress, l.inheritedEgress, l.claimedEgress, l.egressLinks, l.coll.Programs[progNetpolicyEgress], ebpf.AttachTCXEgress,
		func(ifindex int) bool { return l.inherited[ifindex] != nil })
	return errors.Join(ingress, egress)
}

func (l *Loader) takeOver(hook string, inherited map[int]link.Link, claimed map[int]bool, own map[int]link.Link, prog *ebpf.Program, at ebpf.AttachType, keepUnclaimed func(ifindex int) bool) error {
	var errs []error
	kept := map[int]link.Link{} // put back after the loop: could not be replaced
	defer func() { maps.Copy(inherited, kept) }()
	for ifindex, lnk := range inherited {
		switch {
		case !linkOn(lnk, hook, ifindex) || (prog == nil && claimed[ifindex]) || (!claimed[ifindex] && !keepUnclaimed(ifindex)):
			// The veth is gone, or this object has no program for the hook.
			delete(inherited, ifindex)
			errs = append(errs, dropLink(lnk))
		case !claimed[ifindex]:
			// Stays on the earlier program.
		default:
			delete(inherited, ifindex)
			if err := lnk.Update(prog); err == nil {
				own[ifindex] = lnk
				continue
			} else {
				errs = append(errs, fmt.Errorf("netbpf: take over %s ifindex %d: %w", hook, ifindex, err))
			}
			fresh, err := link.AttachTCX(link.TCXOptions{Interface: ifindex, Program: prog, Attach: at})
			if err != nil {
				// Better the earlier program than none.
				kept[ifindex] = lnk
				errs = append(errs, fmt.Errorf("netbpf: attach %s on ifindex %d: %w", hook, ifindex, err))
				continue
			}
			errs = append(errs, dropLink(lnk))
			own[ifindex] = fresh
			l.pinLink(fresh, hook, ifindex)
		}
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
