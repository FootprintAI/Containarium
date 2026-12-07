package netbpf

import (
	"encoding/binary"
	"os"
	"regexp"
	"strconv"
	"testing"
	"time"
)

func TestWAFSteerEntryLayout(t *testing.T) {
	e := WAFSteerEntry{Addr: [4]byte{10, 0, 0, 7}, Port: 8080, TenantID: 5, Block: true}
	key := wafSteerKeyBytes(e.Key())
	if got := [4]byte(key[:4]); got != e.Addr {
		t.Errorf("address = %v, want the 4 wire bytes %v", got, e.Addr)
	}
	// The program compares the port with the ntoh'd one, so it is host order.
	if got := binary.NativeEndian.Uint16(key[4:6]); got != 8080 {
		t.Errorf("port = %d, want 8080", got)
	}
	if key[6] != 0 || key[7] != 0 {
		t.Errorf("padding = %v, want zero", key[6:])
	}
	for _, tc := range []struct {
		block, closed bool
		flags         byte
	}{{false, false, 0}, {true, false, 1}, {true, true, 3}} {
		e.Block, e.FailClosed = tc.block, tc.closed
		val := wafSteerValueBytes(e)
		if got := binary.NativeEndian.Uint32(val[:4]); got != 5 {
			t.Errorf("tenant = %d, want 5", got)
		}
		if val[4] != tc.flags {
			t.Errorf("block=%v closed=%v: flags = %d, want %d", tc.block, tc.closed, val[4], tc.flags)
		}
	}
}

func TestWAFSenderLayout(t *testing.T) {
	s := WAFSender{BridgeIfindex: 9, BridgeMAC: [6]byte{1, 2, 3, 4, 5, 6}, BoxMAC: [6]byte{7, 8, 9, 10, 11, 12}}
	b := wafSenderBytes(s)
	if got := binary.NativeEndian.Uint32(b[:4]); got != 9 {
		t.Errorf("ifindex = %d, want 9", got)
	}
	if [6]byte(b[4:10]) != s.BridgeMAC || [6]byte(b[10:16]) != s.BoxMAC {
		t.Errorf("MACs = %v, want bridge then box", b[4:])
	}
}

// The C object and the Go side must agree on the steer mark, which nft and the
// fwmark rule match, and on how old a heartbeat may be.
func TestWAFConstantsMatchTheProgram(t *testing.T) {
	src, err := os.ReadFile("../../experimental/ebpf-phaseA/netpolicy.bpf.c")
	if err != nil {
		t.Fatal(err)
	}
	mark := regexp.MustCompile(`#define NETPOLICY_MARK_WAF_STEER (0x[0-9a-f]+)u`).FindSubmatch(src)
	if mark == nil {
		t.Fatal("NETPOLICY_MARK_WAF_STEER not found")
	}
	if got, err := strconv.ParseUint(string(mark[1]), 0, 32); err != nil || got != uint64(WAFSteerMark) {
		t.Errorf("program mark = %s (%v), Go = %#x", mark[1], err, WAFSteerMark)
	}
	stale := regexp.MustCompile(`#define WAF_HEARTBEAT_STALE_NS \((\d+)ULL \* 1000000000ULL\)`).FindSubmatch(src)
	if stale == nil {
		t.Fatal("WAF_HEARTBEAT_STALE_NS not found")
	}
	if secs, err := strconv.Atoi(string(stale[1])); err != nil || time.Duration(secs)*time.Second != WAFHeartbeatStale {
		t.Errorf("program staleness = %ss (%v), Go = %s", stale[1], err, WAFHeartbeatStale)
	}
}
