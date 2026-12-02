package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var epochTestNow = time.Date(2026, 12, 2, 10, 30, 0, 0, time.UTC)

func epochOpts() EpochOptions {
	return EpochOptions{Actor: "operator@host", Reason: "audit database recreated", Now: func() time.Time { return epochTestNow }}
}

// newEpochSink returns a sink at <tmp>/audit-anchors.jsonl holding anchors at
// the given checkpoints (root "r<cp>").
func newEpochSink(t *testing.T, cps ...int64) (*FileSink, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit-anchors.jsonl")
	s, err := NewFileSink(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, cp := range cps {
		if err := s.PublishRoot(context.Background(), cp, "r"+itoa(cp)); err != nil {
			t.Fatal(err)
		}
	}
	return s, path
}

func itoa(n int64) string {
	b := []byte{}
	if n == 0 {
		return "0"
	}
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

// #3772: NewEpoch archives the anchor file (never deletes it), records its
// sha256, and starts a new file whose first line is a break record.
func TestNewEpoch_ArchivesTheOldFileAndWritesTheBreak(t *testing.T) {
	s, path := newEpochSink(t, 10, 20, 1036)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	b, err := s.NewEpoch(epochOpts())
	if err != nil {
		t.Fatalf("NewEpoch: %v", err)
	}

	archived, err := os.ReadFile(b.ArchivedTo)
	if err != nil {
		t.Fatalf("the archive is missing: %v", err)
	}
	if string(archived) != string(before) {
		t.Errorf("archive differs from the old anchor file")
	}
	sum := sha256.Sum256(before)
	if b.ArchivedSHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("recorded sha256 = %s, want %x", b.ArchivedSHA256, sum)
	}
	if filepath.Dir(b.ArchivedTo) != filepath.Dir(path) || b.ArchivedTo == path {
		t.Errorf("archive path %q must be a different file beside %q", b.ArchivedTo, path)
	}
	if info, err := os.Stat(b.ArchivedTo); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("archive mode = %v (err %v), want 0600", info.Mode().Perm(), err)
	}
	if b.LastCheckpoint != 1036 || b.LastRoot != "r1036" {
		t.Errorf("break records last anchor %d/%q, want 1036/r1036", b.LastCheckpoint, b.LastRoot)
	}
	if b.Actor != "operator@host" || b.Reason != "audit database recreated" || b.At != epochTestNow.Format(time.RFC3339Nano) || b.Kind != "epoch_break" {
		t.Errorf("break = %+v, want actor, reason, time and kind recorded", b)
	}

	// The new file's first line is the break.
	cur, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if lines := strings.Split(strings.TrimSpace(string(cur)), "\n"); len(lines) != 1 || !strings.Contains(lines[0], `"kind":"epoch_break"`) {
		t.Errorf("new anchor file = %q, want exactly the break record", cur)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Errorf("new anchor file mode = %v, want 0600", info.Mode().Perm())
	}
	breaks, err := s.Breaks()
	if err != nil || len(breaks) != 1 || breaks[0] != b {
		t.Errorf("Breaks() = %+v, %v; want the one recorded break", breaks, err)
	}
}

// After a break the sink anchors the reset chain from its low checkpoint, and
// rollback protection holds again inside the new epoch.
func TestNewEpoch_NextTickPublishesAndRollbackProtectionStillHolds(t *testing.T) {
	s, _ := newEpochSink(t, 1036)
	ctx := context.Background()
	if err := s.PublishRoot(ctx, 106, "x"); err == nil {
		t.Fatal("setup: the reset chain must be refused before the break")
	}
	if _, err := s.NewEpoch(epochOpts()); err != nil {
		t.Fatal(err)
	}
	if _, _, ok, err := s.LastPublished(ctx); err != nil || ok {
		t.Fatalf("LastPublished right after a break = ok %v err %v, want nothing anchored yet", ok, err)
	}
	if err := s.PublishRoot(ctx, 106, "r106"); err != nil {
		t.Fatalf("publish at the reset chain's checkpoint: %v", err)
	}
	if cp, root, ok, _ := s.LastPublished(ctx); !ok || cp != 106 || root != "r106" {
		t.Errorf("LastPublished = %d %q %v, want 106 r106 (the break line is never the last anchor)", cp, root, ok)
	}
	var behind *AnchorBehindError
	if err := s.PublishRoot(ctx, 105, "r105"); !errors.As(err, &behind) {
		t.Errorf("publish below the new epoch's last anchor: err = %v, want AnchorBehindError", err)
	}
}

// Every reader of the file skips the break: it is never an anchor at
// checkpoint 0 with an empty root.
func TestNewEpoch_CheckpointsNeverIncludeTheBreak(t *testing.T) {
	s, _ := newEpochSink(t, 5, 6)
	if _, err := s.NewEpoch(epochOpts()); err != nil {
		t.Fatal(err)
	}
	if err := s.PublishRoot(context.Background(), 2, "r2"); err != nil {
		t.Fatal(err)
	}
	cps, err := s.Checkpoints()
	if err != nil {
		t.Fatal(err)
	}
	if len(cps) != 1 || cps[0].Checkpoint != 2 || cps[0].Root != "r2" {
		t.Errorf("Checkpoints() = %+v, want only the new epoch's anchor at 2", cps)
	}
}

// Nothing is destroyed or half-done when the break cannot be recorded.
func TestNewEpoch_Refusals(t *testing.T) {
	t.Run("an actor and a reason are required", func(t *testing.T) {
		s, path := newEpochSink(t, 1)
		for _, o := range []EpochOptions{{Reason: "r"}, {Actor: "a"}, {Actor: "  ", Reason: "r"}, {Actor: "a", Reason: "\t"}} {
			before, _ := os.ReadFile(path)
			if _, err := s.NewEpoch(o); err == nil {
				t.Errorf("NewEpoch(%+v) succeeded, want a refusal", o)
			}
			if after, _ := os.ReadFile(path); string(after) != string(before) {
				t.Errorf("NewEpoch(%+v) changed the anchor file despite refusing", o)
			}
		}
	})
	t.Run("no anchored history means nothing to break", func(t *testing.T) {
		s, path := newEpochSink(t)
		if _, err := s.NewEpoch(epochOpts()); err == nil {
			t.Error("NewEpoch on a sink that never anchored succeeded, want a refusal")
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("a refused NewEpoch created %q", path)
		}
	})
	t.Run("an existing archive is never overwritten", func(t *testing.T) {
		s, path := newEpochSink(t, 7)
		before, _ := os.ReadFile(path)
		planned := path + ".archived-" + epochTestNow.Format("20060102T150405Z")
		if err := os.WriteFile(planned, []byte("precious"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := s.NewEpoch(epochOpts()); err == nil {
			t.Fatal("NewEpoch over an existing archive succeeded, want a refusal")
		}
		if got, _ := os.ReadFile(planned); string(got) != "precious" {
			t.Errorf("the existing archive was overwritten: %q", got)
		}
		if after, _ := os.ReadFile(path); string(after) != string(before) {
			t.Error("the anchor file changed although the archive could not be written")
		}
	})
}

// A second break archives the first epoch's file under its own name, so the
// history is a chain of archives, none lost.
func TestNewEpoch_TwiceKeepsEveryArchive(t *testing.T) {
	s, path := newEpochSink(t, 9)
	first := epochOpts()
	if _, err := s.NewEpoch(first); err != nil {
		t.Fatal(err)
	}
	if err := s.PublishRoot(context.Background(), 3, "r3"); err != nil {
		t.Fatal(err)
	}
	second := epochOpts()
	second.Now = func() time.Time { return epochTestNow.Add(time.Hour) }
	if _, err := s.NewEpoch(second); err != nil {
		t.Fatal(err)
	}
	archives, _ := filepath.Glob(path + ".archived-*")
	if len(archives) != 2 {
		t.Errorf("archives = %v, want two", archives)
	}
}

// A publish landing while the break is being made would be missing from the
// archive: the break aborts and changes nothing.
func TestNewEpoch_AbortsWhenTheFileChangesMidway(t *testing.T) {
	s, path := newEpochSink(t, 4)
	epochBeforeInstall = func() {
		fh, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = fh.Close() }()
		_, _ = fh.WriteString(`{"checkpoint":5,"root":"r5","anchored_at":"x"}` + "\n")
	}
	t.Cleanup(func() { epochBeforeInstall = nil })
	if _, err := s.NewEpoch(epochOpts()); err == nil {
		t.Fatal("NewEpoch succeeded although the anchor file changed under it")
	}
	if cp, _, ok, _ := s.LastPublished(context.Background()); !ok || cp != 5 {
		t.Errorf("last anchor = %d (ok %v), want the appended 5 kept", cp, ok)
	}
	if left, _ := filepath.Glob(path + ".archived-*"); len(left) != 0 {
		t.Errorf("an aborted break left archives behind: %v", left)
	}
	if left, _ := filepath.Glob(path + ".new-*"); len(left) != 0 {
		t.Errorf("an aborted break left temp files behind: %v", left)
	}
}

// A file holding only a break has no anchor to start another epoch from, so
// breaks cannot be stacked back to back.
func TestNewEpoch_RefusesWhenTheFileHoldsNoAnchor(t *testing.T) {
	s, path := newEpochSink(t, 8)
	if _, err := s.NewEpoch(epochOpts()); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	second := epochOpts()
	second.Now = func() time.Time { return epochTestNow.Add(time.Minute) }
	if _, err := s.NewEpoch(second); err == nil {
		t.Fatal("a second break with nothing anchored in between succeeded")
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Error("the refused break changed the anchor file")
	}
	if archives, _ := filepath.Glob(path + ".archived-*"); len(archives) != 1 {
		t.Errorf("archives = %v, want only the first epoch's", archives)
	}
}
