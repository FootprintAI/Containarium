package sshauthz

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// paddedKey returns a valid authorized_keys line exactly n bytes long: a key
// followed by a comment of filler.
func paddedKey(t *testing.T, n int) string {
	t.Helper()
	key := strings.TrimSpace(testKey(t)) + " "
	if n < len(key)+1 {
		t.Fatalf("cannot pad a %d-byte key line to %d", len(key), n)
	}
	return key + strings.Repeat("c", n-len(key))
}

// unreadableErr returns the error the scan reported for username, or nil.
func unreadableErr(res ScanResult, username string) error {
	for _, u := range res.Unreadable {
		if u.Username == username {
			return u.Err
		}
	}
	return nil
}

// One oversized line in an account's authorized_keys must not hide the keys
// on its other lines (the backfill still registers them), but the account is
// not fully read: it is reported in Unreadable, so a revoke path never
// treats a key that may sit on the skipped line as held by nobody (#3241).
func TestScanAuthorizedKeys_OversizedLineMarksAccountUnreadable(t *testing.T) {
	root := t.TempDir()
	key := strings.TrimSpace(testKey(t))
	huge := strings.Repeat("A", 2*1024*1024)
	writeHome(t, root, "alice", key+"\n"+huge+"\n"+strings.TrimSpace(testKey(t)))
	res, err := ScanAuthorizedKeys(root, caseNow)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Records) != 2 {
		t.Fatalf("records = %d, want 2 (the keys either side of the long line)", len(res.Records))
	}
	if uerr := unreadableErr(res, "alice"); !errors.Is(uerr, ErrLineTooLong) {
		t.Fatalf("alice unreadable err = %v, want ErrLineTooLong", uerr)
	}
}

// The line bound is inclusive: a line of exactly maxAuthorizedKeysLine bytes
// is read, one byte more is not, and a long final line with no newline is
// treated the same as one with.
func TestScanAuthorizedKeys_LineBoundary(t *testing.T) {
	tests := []struct {
		name        string
		n           int
		noNewline   bool
		wantRecords int
		wantPartial bool
	}{
		{"exactly the bound is read", maxAuthorizedKeysLine, false, 2, false},
		{"one byte past the bound is skipped", maxAuthorizedKeysLine + 1, false, 1, true},
		{"exactly the bound, final line, no newline", maxAuthorizedKeysLine, true, 2, false},
		{"past the bound, final line, no newline", maxAuthorizedKeysLine + 1, true, 1, true},
		// The reader hands lines over in 64 KiB chunks: a final line that is
		// an exact multiple ends on a chunk boundary, then a bare EOF.
		{"twice the bound, final line, no newline", 2 * maxAuthorizedKeysLine, true, 1, true},
		{"three times the bound, final line, no newline", 3 * maxAuthorizedKeysLine, true, 1, true},
		{"twice the bound, with newline", 2 * maxAuthorizedKeysLine, false, 1, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			body := testKey(t) + paddedKey(t, tt.n)
			if !tt.noNewline {
				body += "\n"
			}
			writeHome(t, root, "alice", body)
			res, err := ScanAuthorizedKeys(root, caseNow)
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Records) != tt.wantRecords {
				t.Errorf("records = %d, want %d", len(res.Records), tt.wantRecords)
			}
			if got := unreadableErr(res, "alice") != nil; got != tt.wantPartial {
				t.Errorf("alice unreadable = %v, want %v (%v)", got, tt.wantPartial, res.Unreadable)
			}
		})
	}
}

// An oversized line right after the sentinel marker is the line the marker
// refers to: it consumes the skip, so the next user key is still read.
func TestScanAuthorizedKeys_OversizedLineAfterSentinelMarker(t *testing.T) {
	root := t.TempDir()
	user := strings.TrimSpace(testKey(t))
	huge := strings.Repeat("A", maxAuthorizedKeysLine+1)
	writeHome(t, root, "alice", SentinelKeyMarker+"\n"+huge+"\n"+user+"\n")
	res, err := ScanAuthorizedKeys(root, caseNow)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Records) != 1 || res.Records[0].Fingerprint != mustRecordT(t, user).Fingerprint {
		t.Fatalf("records = %+v, want the user key after the skipped sentinel line", res.Records)
	}
}

func TestScanAuthorizedKeys_LastLineWithoutNewline(t *testing.T) {
	root := t.TempDir()
	writeHome(t, root, "bob", strings.TrimSpace(testKey(t)))
	res, err := ScanAuthorizedKeys(root, caseNow)
	if err != nil || len(res.Records) != 1 || len(res.Unreadable) != 0 {
		t.Fatalf("records=%d unreadable=%v err=%v, want 1 none nil", len(res.Records), res.Unreadable, err)
	}
}

// Reconcile must not revoke a row whose key may be on a skipped line: that
// account's holdings are unknown, not none.
func TestReconcile_OversizedLineRevokesNothing(t *testing.T) {
	home := t.TempDir()
	keys := newReconcileKeys()
	long := paddedKey(t, maxAuthorizedKeysLine+1)
	row := keys.seed(t, long, "alice")
	writeHome(t, home, "alice", testKey(t)+long+"\n")

	got, err := Reconcile(context.Background(), keys, home, caseNow)
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if got.Revoked != 0 || got.Unresolved != 1 {
		t.Errorf("Reconcile = %+v, want 0 revoked, 1 unresolved", got)
	}
	if !keys.rows[row.Fingerprint].RevokedAt.IsZero() {
		t.Error("row revoked while its key may be on the account's skipped line")
	}
}

// Another account with a skipped line might hold the key, so the revoke
// fails closed instead of answering "no other holder".
func TestFileHolders_OversizedLineFailsClosed(t *testing.T) {
	home := t.TempDir()
	long := paddedKey(t, maxAuthorizedKeysLine+1)
	writeHome(t, home, "alice", long+"\n")
	writeHome(t, home, "bob", testKey(t)+long+"\n")
	fp := mustRecordT(t, long).Fingerprint

	held, err := (FileHolders{HomeRoot: home}).OtherAccountHolds(t.Context(), fp, "alice")
	if !errors.Is(err, ErrHolderUnknown) {
		t.Fatalf("OtherAccountHolds = %v, %v; want ErrHolderUnknown", held, err)
	}
}

// The backfill still registers the keys it could read from a partly read
// account.
func TestBackfill_RegistersReadableKeysOfPartlyReadAccount(t *testing.T) {
	home := t.TempDir()
	writeHome(t, home, "alice", testKey(t)+strings.Repeat("A", maxAuthorizedKeysLine+1)+"\n"+testKey(t))
	store := newReconcileKeys()
	n, err := Backfill(t.Context(), backfillInto{store}, home, caseNow)
	if err != nil || n != 2 {
		t.Fatalf("Backfill = %d, %v; want 2 rows", n, err)
	}
}

// backfillInto adapts the in-memory registry to BackfillStore.
type backfillInto struct{ m *reconcileKeys }

func (b backfillInto) InsertIfAbsent(_ context.Context, rec KeyRecord) (bool, error) {
	if _, ok := b.m.rows[rec.Fingerprint]; ok {
		return false, nil
	}
	b.m.rows[rec.Fingerprint] = rec
	return true, nil
}
