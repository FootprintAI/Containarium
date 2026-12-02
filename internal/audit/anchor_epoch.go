package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Anchor epochs (#3772, slice 1 of the recovery path left open by #3549).
//
// FileSink refuses to anchor a checkpoint below its last record: that is the
// rollback protection. It fires the same way when the audit database was
// legitimately recreated or restored, and the only fix used to be moving files
// by hand. NewEpoch is the recorded way out: it archives the old file whole
// (never deleting it), and starts a new file whose first line is a break
// record naming the archive, its sha256, the last anchor it held, who did it
// and why. The break is evidence, not a reset: the archive keeps the old
// history, and the break says where it went.
//
// This is the library core only. It never runs by itself; nothing in the
// daemon calls it. A command that requires explicit confirmation, the audit
// chain entry for the actor, and the verification of breaks are later slices.

const anchorKindEpochBreak = "epoch_break"

// epochBeforeInstall, when set by a test, runs after the new file is written
// and before the live file is re-read, to land a publish in that window.
var epochBeforeInstall func()

// EpochBreak is the first line of a new anchor file after NewEpoch: one JSON
// object, told apart from an anchor record by its kind.
type EpochBreak struct {
	Kind string `json:"kind"`
	// At is when the break was made (RFC 3339, UTC).
	At string `json:"at"`
	// Actor is who made it, as the caller identified them.
	Actor string `json:"actor"`
	// Reason is the operator's stated reason.
	Reason string `json:"reason"`
	// ArchivedTo is the file the old anchor file was kept as.
	ArchivedTo string `json:"archived_to"`
	// ArchivedSHA256 is the hex sha256 of the archive's contents.
	ArchivedSHA256 string `json:"archived_sha256"`
	// LastCheckpoint and LastRoot are the last anchor the archived file held.
	LastCheckpoint int64  `json:"last_checkpoint"`
	LastRoot       string `json:"last_root"`
	// Epoch is the number of the epoch this break starts: 2 for the first
	// break. A file with no break is epoch 1. A break written before epochs were
	// numbered has none (0) and counts as 2. The bucket and the timestamp-token
	// directory key their objects by checkpoint alone, so each epoch publishes
	// under its own prefix (epoch 1 keeps the original names).
	Epoch int `json:"epoch,omitempty"`
}

// EpochOptions says who is breaking the anchor and why. Both are required: a
// break nobody can be asked about is the shape of a laundered rollback.
type EpochOptions struct {
	Actor  string
	Reason string
	// Now is the clock; time.Now when nil.
	Now func() time.Time
}

// parseAnchorLine classifies one line of the anchor file. ok is false for a
// line that is not a JSON object (the damaged tail an O_APPEND writer can leave
// after a crash); brk is set for a break record, otherwise rec is the anchor.
func parseAnchorLine(line string) (rec anchorRecord, brk *EpochBreak, ok bool) {
	var probe struct {
		Kind string `json:"kind"`
	}
	if json.Unmarshal([]byte(line), &probe) != nil {
		return anchorRecord{}, nil, false
	}
	if probe.Kind == anchorKindEpochBreak {
		var b EpochBreak
		if json.Unmarshal([]byte(line), &b) != nil {
			return anchorRecord{}, nil, false
		}
		return anchorRecord{}, &b, true
	}
	if json.Unmarshal([]byte(line), &rec) != nil {
		return anchorRecord{}, nil, false
	}
	return rec, nil, true
}

// NewEpoch archives the anchor file and starts a new one with a break record.
// The old file's bytes are written to a new file beside it (mode 0600, never
// over an existing file) before anything is replaced, and the new file is
// installed with an atomic rename, so a failure at any step leaves the old
// anchor file as it was. After it, LastPublished reports nothing anchored and
// the next publish may be at any checkpoint; rollback protection applies again
// from there.
//
// Run it while the daemon is refusing to anchor or stopped. A publish landing
// between the read and the rename is detected and aborts the break.
func (f *FileSink) NewEpoch(opts EpochOptions) (EpochBreak, error) {
	actor, reason := strings.TrimSpace(opts.Actor), strings.TrimSpace(opts.Reason)
	if actor == "" || reason == "" {
		return EpochBreak{}, errors.New("audit: a new anchor epoch needs an actor and a reason")
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	old, err := os.ReadFile(f.path)
	if errors.Is(err, os.ErrNotExist) {
		return EpochBreak{}, errors.New("audit: no anchor file: nothing was anchored, so there is nothing to start a new epoch from")
	}
	if err != nil {
		return EpochBreak{}, fmt.Errorf("audit: read anchor file: %w", err)
	}
	lastCP, lastRoot, ok, err := f.lastPublishedLocked()
	if err != nil {
		return EpochBreak{}, err
	}
	if !ok {
		return EpochBreak{}, errors.New("audit: the anchor file holds no anchor: nothing to start a new epoch from")
	}

	epoch, err := f.currentEpochLocked()
	if err != nil {
		return EpochBreak{}, err
	}
	at := now().UTC()
	sum := sha256.Sum256(old)
	b := EpochBreak{
		Epoch:          epoch + 1,
		Kind:           anchorKindEpochBreak,
		At:             at.Format(time.RFC3339Nano),
		Actor:          actor,
		Reason:         reason,
		ArchivedTo:     f.path + ".archived-" + at.Format("20060102T150405Z"),
		ArchivedSHA256: hex.EncodeToString(sum[:]),
		LastCheckpoint: lastCP,
		LastRoot:       lastRoot,
	}
	line, err := json.Marshal(b)
	if err != nil {
		return EpochBreak{}, fmt.Errorf("audit: marshal epoch break: %w", err)
	}

	// 1. The archive, exclusively created: an existing file is never touched.
	if err := writeNewFile(b.ArchivedTo, old); err != nil {
		return EpochBreak{}, fmt.Errorf("audit: archive the anchor file: %w", err)
	}
	// 2. The new file, complete before it is installed.
	tmp, err := os.CreateTemp(filepath.Dir(f.path), filepath.Base(f.path)+".new-*")
	if err != nil {
		_ = os.Remove(b.ArchivedTo)
		return EpochBreak{}, fmt.Errorf("audit: create the new anchor file: %w", err)
	}
	cleanup := func() { _ = tmp.Close(); _ = os.Remove(tmp.Name()); _ = os.Remove(b.ArchivedTo) }
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return EpochBreak{}, fmt.Errorf("audit: new anchor file mode: %w", err)
	}
	if _, err := tmp.Write(append(line, '\n')); err != nil {
		cleanup()
		return EpochBreak{}, fmt.Errorf("audit: write the epoch break: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return EpochBreak{}, fmt.Errorf("audit: sync the new anchor file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return EpochBreak{}, fmt.Errorf("audit: close the new anchor file: %w", err)
	}
	// 3. A publish that landed since the read would be lost from the archive.
	if epochBeforeInstall != nil {
		epochBeforeInstall()
	}
	if again, err := os.ReadFile(f.path); err != nil || !bytes.Equal(again, old) {
		cleanup()
		return EpochBreak{}, errors.New("audit: the anchor file changed while the new epoch was being made (is the daemon still anchoring?); nothing was changed, retry with the daemon stopped")
	}
	// 4. Install.
	if err := os.Rename(tmp.Name(), f.path); err != nil {
		cleanup()
		return EpochBreak{}, fmt.Errorf("audit: install the new anchor file: %w", err)
	}
	return b, nil
}

// writeNewFile creates path (0600), failing if it exists, writes data and syncs.
func writeNewFile(path string, data []byte) error {
	fh, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := fh.Write(data); err != nil {
		_ = fh.Close()
		_ = os.Remove(path)
		return err
	}
	if err := fh.Sync(); err != nil {
		_ = fh.Close()
		_ = os.Remove(path)
		return err
	}
	return fh.Close()
}

// Breaks returns every epoch break in the anchor file, in file order. An absent
// file has none.
func (f *FileSink) Breaks() ([]EpochBreak, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	data, err := os.ReadFile(f.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("audit: read anchor file: %w", err)
	}
	var out []EpochBreak
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if _, brk, ok := parseAnchorLine(line); ok && brk != nil {
			out = append(out, *brk)
		}
	}
	return out, nil
}

// BreakCheck is one epoch break and whether the archive it names still backs
// it. An empty Problem means the archive is present, unchanged and ends at the
// anchor the break records.
type BreakCheck struct {
	Break   EpochBreak
	Problem string
	// Anchors are the anchors the archive holds, set only when Problem is
	// empty: it is then the verified record of the epoch before the break.
	Anchors []AnchorCheckpoint
}

// VerifyBreaks checks every break in the anchor file, and every break inside
// the archives those name. A break is evidence only while its archive is still
// there, byte for byte (sha256), and ends at the anchor the break records; a
// missing or changed archive is reported, not skipped, so deleting the old
// history after a break cannot pass as a clean one.
func (f *FileSink) VerifyBreaks() ([]BreakCheck, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	data, err := os.ReadFile(f.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("audit: read anchor file: %w", err)
	}
	seen := map[string]bool{}
	return checkBreaksIn(data, seen), nil
}

// checkBreaksIn checks the breaks in one anchor file's bytes, following each
// into its archive. seen guards against an archive that names itself.
func checkBreaksIn(data []byte, seen map[string]bool) []BreakCheck {
	var out []BreakCheck
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		_, brk, ok := parseAnchorLine(line)
		if !ok || brk == nil {
			continue
		}
		c := BreakCheck{Break: *brk}
		archive, err := os.ReadFile(brk.ArchivedTo)
		switch {
		case errors.Is(err, os.ErrNotExist):
			c.Problem = fmt.Sprintf("the archive %s is missing", brk.ArchivedTo)
		case err != nil:
			c.Problem = fmt.Sprintf("the archive %s cannot be read: %v", brk.ArchivedTo, err)
		default:
			sum := sha256.Sum256(archive)
			if hex.EncodeToString(sum[:]) != brk.ArchivedSHA256 {
				c.Problem = fmt.Sprintf("the archive %s no longer matches its recorded sha256", brk.ArchivedTo)
			} else if cp, root, found := lastAnchorIn(archive); !found || cp != brk.LastCheckpoint || root != brk.LastRoot {
				c.Problem = fmt.Sprintf("the archive %s does not end at the last anchor the break records (checkpoint %d)", brk.ArchivedTo, brk.LastCheckpoint)
			}
		}
		if err == nil && c.Problem == "" {
			c.Anchors = anchorsIn(archive)
		}
		out = append(out, c)
		if err == nil && !seen[brk.ArchivedTo] {
			seen[brk.ArchivedTo] = true
			out = append(out, checkBreaksIn(archive, seen)...)
		}
	}
	return out
}

// lastAnchorIn is lastPublishedLocked over bytes.
func lastAnchorIn(data []byte) (int64, string, bool) {
	lines := strings.Split(string(data), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		if rec, brk, ok := parseAnchorLine(line); ok && brk == nil {
			return rec.Checkpoint, rec.Root, true
		}
	}
	return 0, "", false
}

// CurrentEpoch is the epoch the anchor file is in: 1 for a file with no break,
// else the number its last break records.
func (f *FileSink) CurrentEpoch() (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.currentEpochLocked()
}

func (f *FileSink) currentEpochLocked() (int, error) {
	data, err := os.ReadFile(f.path)
	if errors.Is(err, os.ErrNotExist) {
		return 1, nil
	}
	if err != nil {
		return 0, fmt.Errorf("audit: read anchor file: %w", err)
	}
	epoch := 1
	for _, line := range strings.Split(string(data), "\n") {
		if _, brk, ok := parseAnchorLine(strings.TrimSpace(line)); ok && brk != nil {
			epoch = brk.epochNumber()
		}
	}
	return epoch, nil
}

// epochNumber is Epoch, with an unnumbered (older) break counted as epoch 2.
func (b EpochBreak) epochNumber() int {
	if b.Epoch > 0 {
		return b.Epoch
	}
	return 2
}

// epochDirName is the sub-path an epoch after the first publishes under.
func epochDirName(epoch int) string { return fmt.Sprintf("epoch-%d", epoch) }

// anchorsIn lists every anchor in an anchor file's bytes, in file order.
func anchorsIn(data []byte) []AnchorCheckpoint {
	var out []AnchorCheckpoint
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if rec, brk, ok := parseAnchorLine(line); ok && brk == nil {
			out = append(out, AnchorCheckpoint{Checkpoint: rec.Checkpoint, Root: rec.Root})
		}
	}
	return out
}
