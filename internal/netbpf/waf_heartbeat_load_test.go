//go:build ebpf_load

package netbpf

import (
	"os"
	"testing"

	"github.com/cilium/ebpf"
)

// The in-host WAF process creates the liveness map; a restarted one has to
// reuse it, because a datapath that holds the old map would never see a new one.
func TestWAFHeartbeatMapSurvivesReopen(t *testing.T) {
	dir := "/sys/fs/bpf/containarium-test"
	path := dir + "/waf_heartbeat"
	_ = os.Remove(path)
	t.Cleanup(func() { _ = os.Remove(path); _ = os.Remove(dir) })

	first, err := OpenWAFHeartbeat(path)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := first.Beat(42); err != nil {
		t.Fatalf("beat: %v", err)
	}
	// What the datapath would hold.
	reader, err := ebpf.LoadPinnedMap(path, nil)
	if err != nil {
		t.Fatalf("load pin: %v", err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	second, err := OpenWAFHeartbeat(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	t.Cleanup(func() { _ = second.Close() })
	if v, err := second.Last(); err != nil || v != 42 {
		t.Fatalf("after reopen: %d %v, want 42", v, err)
	}
	if err := second.Beat(43); err != nil {
		t.Fatal(err)
	}
	var v uint64
	if err := reader.Lookup(uint32(0), &v); err != nil || v != 43 {
		t.Fatalf("the holder of the first map reads %d %v, want 43", v, err)
	}

	// Something else pinned at the path is not silently written to.
	other := dir + "/other"
	m, err := ebpf.NewMap(&ebpf.MapSpec{Name: "other", Type: ebpf.Hash, KeySize: 4, ValueSize: 4, MaxEntries: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close(); _ = os.Remove(other) })
	if err := m.Pin(other); err != nil {
		t.Fatal(err)
	}
	if h, err := OpenWAFHeartbeat(other); err == nil {
		_ = h.Close()
		t.Fatal("opened a map of the wrong shape")
	}
}
