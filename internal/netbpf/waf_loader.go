package netbpf

import (
	"errors"
	"fmt"
	"path/filepath"

	"github.com/cilium/ebpf"
)

const (
	mapWAFOn        = "waf_on"
	mapWAFSteer     = "waf_steer"
	mapWAFSender    = "waf_sender"
	mapWAFFlows     = "waf_flows"
	mapWAFHeartbeat = "waf_heartbeat"
	mapWAFStats     = "waf_stats"
)

func specSupportsWAFSteering(spec *ebpf.CollectionSpec) bool {
	for _, name := range []string{mapWAFOn, mapWAFSteer, mapWAFSender, mapWAFFlows, mapWAFHeartbeat, mapWAFStats} {
		if spec.Maps[name] == nil {
			return false
		}
	}
	return true
}

// newCollection instantiates spec, with the map pinned at WAFHeartbeatPin in
// place of the object's own so the program reads what the WAF process writes. When
// the pin cannot be opened the object loads with a private map, which stays 0:
// the program then treats the WAF as down, and hbErr says why. With a pin
// directory, the steered connections an earlier process pinned there carry over
// if their map has this object's layout (#4099).
func newCollection(spec *ebpf.CollectionSpec, pinDir string) (coll *ebpf.Collection, hbErr, err error) {
	opts := ebpf.CollectionOptions{MapReplacements: map[string]*ebpf.Map{}}
	if specSupportsWAFSteering(spec) {
		if pinDir != "" {
			if flows := adoptPinnedMap(filepath.Join(pinDir, mapWAFFlows), spec.Maps[mapWAFFlows]); flows != nil {
				defer func() { _ = flows.Close() }()
				opts.MapReplacements[mapWAFFlows] = flows
			}
		}
		hb, openErr := OpenWAFHeartbeat(WAFHeartbeatPin)
		if openErr != nil {
			hbErr = openErr
		} else {
			defer func() { _ = hb.Close() }() // the collection keeps its own descriptor
			opts.MapReplacements[mapWAFHeartbeat] = hb.m
		}
	}
	coll, err = ebpf.NewCollectionWithOptions(spec, opts)
	if err != nil && opts.MapReplacements[mapWAFFlows] != nil {
		// Never fail a start over an earlier process's map.
		delete(opts.MapReplacements, mapWAFFlows)
		coll, err = ebpf.NewCollectionWithOptions(spec, opts)
	}
	return coll, hbErr, err
}

// SupportsWAFSteering reports whether the loaded object can steer traffic to
// the in-host WAF (#4084).
func (l *Loader) SupportsWAFSteering() bool { return l.wafSteering }

// WAFHeartbeatError is why the WAF process's heartbeat is not visible to the
// program, or nil.
func (l *Loader) WAFHeartbeatError() error { return l.wafHeartbeatErr }

func (l *Loader) wafMap(name string) (*ebpf.Map, error) {
	if !l.wafSteering || l.coll == nil {
		return nil, fmt.Errorf("netbpf: map %q is not available (object without WAF steering, or closed)", name)
	}
	return l.coll.Maps[name], nil
}

func (l *Loader) wafPut(name string, key, value any) error {
	m, err := l.wafMap(name)
	if err != nil {
		return err
	}
	if err := m.Update(key, value, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("netbpf: update %s: %w", name, err)
	}
	return nil
}

func (l *Loader) wafDelete(name string, key any) error {
	m, err := l.wafMap(name)
	if err != nil {
		return err
	}
	if err := m.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("netbpf: delete from %s: %w", name, err)
	}
	return nil
}

// EnableWAFSteering lets the program look at the steering maps at all.
func (l *Loader) EnableWAFSteering() error { return l.wafPut(mapWAFOn, uint32(0), uint32(1)) }

// SetWAFSteer flags a destination, or changes its flags.
func (l *Loader) SetWAFSteer(e WAFSteerEntry) error {
	return l.wafPut(mapWAFSteer, wafSteerKeyBytes(e.Key()), wafSteerValueBytes(e))
}

// DeleteWAFSteer unflags a destination; a missing key is not an error.
// Connections already steered to it stay steered.
func (l *Loader) DeleteWAFSteer(k WAFSteerKey) error {
	return l.wafDelete(mapWAFSteer, wafSteerKeyBytes(k))
}

// SetWAFSender records how the box on a veth reaches the host.
func (l *Loader) SetWAFSender(ifindex int, s WAFSender) error {
	return l.wafPut(mapWAFSender, uint32(ifindex), wafSenderBytes(s)) // #nosec G115 -- an ifindex
}

// DeleteWAFSender forgets a veth; a missing key is not an error.
func (l *Loader) DeleteWAFSender(ifindex int) error {
	return l.wafDelete(mapWAFSender, uint32(ifindex)) // #nosec G115 -- an ifindex
}

// LastWAFHeartbeat is the CLOCK_MONOTONIC time in nanoseconds of the WAF
// process's last beat, as the program sees it; 0 means none.
func (l *Loader) LastWAFHeartbeat() (uint64, error) {
	m, err := l.wafMap(mapWAFHeartbeat)
	if err != nil {
		return 0, err
	}
	var v uint64
	if err := m.Lookup(uint32(0), &v); err != nil {
		return 0, fmt.Errorf("netbpf: read %s: %w", mapWAFHeartbeat, err)
	}
	return v, nil
}

// WAFStats reads the steering counters.
func (l *Loader) WAFStats() (WAFStats, error) {
	m, err := l.wafMap(mapWAFStats)
	if err != nil {
		return WAFStats{}, err
	}
	var out WAFStats
	for i, p := range []*uint64{&out.Steered, &out.Bypassed, &out.Dropped} {
		if err := m.Lookup(uint32(i), p); err != nil { // #nosec G115 -- 0..2
			return WAFStats{}, fmt.Errorf("netbpf: read %s[%d]: %w", mapWAFStats, i, err)
		}
	}
	return out, nil
}
