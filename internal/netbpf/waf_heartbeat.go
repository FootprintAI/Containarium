package netbpf

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/cilium/ebpf"
)

// WAFHeartbeatPin is where the in-host WAF process pins its liveness map, for
// the datapath to read: one entry, key 0, holding the CLOCK_MONOTONIC time in
// nanoseconds (the clock of bpf_ktime_get_ns) of the last healthy beat, or 0.
const WAFHeartbeatPin = "/sys/fs/bpf/containarium/waf_heartbeat"

func wafHeartbeatSpec() *ebpf.MapSpec {
	return &ebpf.MapSpec{Name: "waf_heartbeat", Type: ebpf.Array, KeySize: 4, ValueSize: 8, MaxEntries: 1}
}

// WAFHeartbeat is an open liveness map.
type WAFHeartbeat struct{ m *ebpf.Map }

// OpenWAFHeartbeat opens the map pinned at path, creating and pinning it first
// if there is none. The map outlives the process, so a datapath that already
// holds it keeps seeing a restarted process.
func OpenWAFHeartbeat(path string) (*WAFHeartbeat, error) {
	m, err := ebpf.LoadPinnedMap(path, nil)
	switch {
	case err == nil:
		if err := wafHeartbeatSpec().Compatible(m); err != nil {
			_ = m.Close()
			return nil, fmt.Errorf("map pinned at %s: %w", path, err)
		}
		return &WAFHeartbeat{m: m}, nil
	case !errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("open map pinned at %s: %w", path, err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create %s (is bpffs mounted?): %w", filepath.Dir(path), err)
	}
	if m, err = ebpf.NewMap(wafHeartbeatSpec()); err != nil {
		return nil, fmt.Errorf("create heartbeat map: %w", err)
	}
	if err := m.Pin(path); err != nil {
		_ = m.Close()
		return nil, fmt.Errorf("pin heartbeat map at %s: %w", path, err)
	}
	return &WAFHeartbeat{m: m}, nil
}

// Beat records a time, or 0 for "stopped".
func (h *WAFHeartbeat) Beat(monotonicNanos uint64) error {
	return h.m.Put(uint32(0), monotonicNanos)
}

// Last returns the recorded time.
func (h *WAFHeartbeat) Last() (uint64, error) {
	var v uint64
	err := h.m.Lookup(uint32(0), &v)
	return v, err
}

// Close releases the descriptor; the pin stays.
func (h *WAFHeartbeat) Close() error { return h.m.Close() }
