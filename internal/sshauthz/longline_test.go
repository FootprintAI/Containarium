package sshauthz

import (
	"strings"
	"testing"
)

// One oversized line in an account's authorized_keys must not make the whole
// account unreadable: the keys on the other lines are still read.
func TestScanAuthorizedKeys_OversizedLineIsSkipped(t *testing.T) {
	root := t.TempDir()
	key := strings.TrimSpace(testKey(t))
	huge := strings.Repeat("A", 2*1024*1024)
	writeHome(t, root, "alice", key+"\n"+huge+"\n"+strings.TrimSpace(testKey(t)))
	res, err := ScanAuthorizedKeys(root, caseNow)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Unreadable) != 0 {
		t.Fatalf("account reported unreadable: %v", res.Unreadable)
	}
	if len(res.Records) != 2 {
		t.Fatalf("records = %d, want 2 (the keys either side of the long line)", len(res.Records))
	}
}

func TestScanAuthorizedKeys_LastLineWithoutNewline(t *testing.T) {
	root := t.TempDir()
	writeHome(t, root, "bob", strings.TrimSpace(testKey(t)))
	res, err := ScanAuthorizedKeys(root, caseNow)
	if err != nil || len(res.Records) != 1 {
		t.Fatalf("records=%d err=%v, want 1 nil", len(res.Records), err)
	}
}
