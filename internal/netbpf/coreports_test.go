package netbpf

import "testing"

func TestCorePortKeyBytes(t *testing.T) {
	got := corePortKeyBytes(CorePortEntry{Addr: [4]byte{10, 0, 3, 7}, Port: 443, Proto: 6})
	if want := [8]byte{10, 0, 3, 7, 0xbb, 0x01, 6, 0}; got != want {
		t.Fatalf("key = %v, want %v", got, want)
	}
}
