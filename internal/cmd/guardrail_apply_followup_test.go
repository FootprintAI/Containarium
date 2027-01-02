package cmd

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// A failed re-scan on a run with refused files is shown as failed in the
// output, and the attestation records it as an extra coverage gap.
func TestGuardrail_ApplyRescanFailureIsShown(t *testing.T) {
	work := t.TempDir()
	in := filepath.Join(work, "raw")
	out := filepath.Join(work, "clean")
	must(t, os.MkdirAll(in, 0o755))
	must(t, os.WriteFile(filepath.Join(in, "a.cbl"), []byte(fixedFits), 0o644))
	must(t, os.WriteFile(filepath.Join(in, "b.cbl"), []byte(fixedUnfit()), 0o644))

	o, err := runGuardrail(t, "apply", in, "--out", out, "--engine", serveEngine(t, &failsRescan{}))
	if err == nil || !strings.Contains(err.Error(), "re-scan") {
		t.Fatalf("want the re-scan error, got %v\n%s", err, o)
	}
	if strings.Contains(o, "0 residual judged") {
		t.Errorf("output still reports a clean re-scan:\n%s", o)
	}
	if !strings.Contains(o, "re-scan: failed:") {
		t.Errorf("output does not say the re-scan failed:\n%s", o)
	}
	raw, err := os.ReadFile(out + ".attestation.json")
	must(t, err)
	att := &pb.GuardrailAttestation{}
	must(t, protojson.Unmarshal(raw, att))
	if att.GetVerdict() != pb.GuardrailVerdict_GUARDRAIL_VERDICT_FAIL {
		t.Errorf("verdict = %v, want FAIL", att.GetVerdict())
	}
	if got := att.GetCoverageGaps(); got != 2 {
		t.Errorf("coverage gaps = %d, want 2 (refused file and failed re-scan)", got)
	}
}

// A refusal stops before the redaction key is written, even when its path is
// a dangling symlink: the symlink stays and its target is never created.
func TestGuardrail_ApplyRefusalLeavesDanglingKeySymlinkUntouched(t *testing.T) {
	work := t.TempDir()
	in := filepath.Join(work, "raw")
	out := filepath.Join(work, "clean")
	must(t, os.MkdirAll(in, 0o755))
	must(t, os.MkdirAll(out, 0o755))
	must(t, os.WriteFile(filepath.Join(in, "b.cbl"), []byte(fixedUnfit()), 0o644))
	must(t, os.WriteFile(filepath.Join(out, "b.cbl"), []byte(fixedOther), 0o644))

	target := filepath.Join(work, "new-key")
	keyPath := filepath.Join(work, "key-link")
	must(t, os.Symlink(target, keyPath))

	o, err := runGuardrail(t, "apply", in, "--out", out, "--redaction-key", keyPath)
	if err == nil || !strings.Contains(err.Error(), "nothing was written") {
		t.Fatalf("want a refusal, got %v\n%s", err, o)
	}
	if !strings.Contains(err.Error(), "--out") || !strings.Contains(err.Error(), "--vault") {
		t.Errorf("refusal does not advise a new --out and a new --vault: %v", err)
	}
	fi, err := os.Lstat(keyPath)
	must(t, err)
	if fi.Mode()&fs.ModeSymlink == 0 {
		t.Errorf("redaction key path is no longer a symlink: mode %v", fi.Mode())
	}
	if _, err := os.Stat(target); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("redaction key target was created: %v", err)
	}
}

// A rerun into the same --out refuses to keep an earlier copy whose input
// was deleted, before changing anything in --out, the vault or the key.
func TestGuardrail_ApplyRerunRefusesEarlierCopyInputDeleted(t *testing.T) {
	work := t.TempDir()
	in := filepath.Join(work, "raw")
	out := filepath.Join(work, "clean")
	must(t, os.MkdirAll(in, 0o755))
	must(t, os.WriteFile(filepath.Join(in, "a.txt"), []byte("Contact ann@example.com\n"), 0o644))
	must(t, os.WriteFile(filepath.Join(in, "b.txt"), []byte("Contact bob@example.org\n"), 0o644))
	if o, err := runGuardrail(t, "apply", in, "--out", out); err != nil {
		t.Fatalf("first run: %v\n%s", err, o)
	}
	kept := []string{
		filepath.Join(out, "a.txt"), filepath.Join(out, "b.txt"),
		out + ".vault.json", out + ".attestation.json", out + ".redaction.key",
	}
	before := snapshotFiles(t, kept)

	must(t, os.Remove(filepath.Join(in, "a.txt")))
	o, err := runGuardrail(t, "apply", in, "--out", out)
	if err == nil || !strings.Contains(err.Error(), "a.txt") || !strings.Contains(err.Error(), "nothing was written") {
		t.Fatalf("want a refusal naming a.txt, got %v\n%s", err, o)
	}
	if !strings.Contains(err.Error(), "--vault") {
		t.Errorf("refusal does not advise a new --vault: %v", err)
	}
	assertFilesUnchanged(t, kept, before)
}

// A rerun into the same --out refuses to keep an earlier copy whose input is
// no longer readable as text, before changing anything.
func TestGuardrail_ApplyRerunRefusesEarlierCopyNowNonText(t *testing.T) {
	work := t.TempDir()
	in := filepath.Join(work, "raw")
	out := filepath.Join(work, "clean")
	must(t, os.MkdirAll(in, 0o755))
	must(t, os.WriteFile(filepath.Join(in, "a.txt"), []byte("Contact ann@example.com\n"), 0o644))
	if o, err := runGuardrail(t, "apply", in, "--out", out); err != nil {
		t.Fatalf("first run: %v\n%s", err, o)
	}
	kept := []string{
		filepath.Join(out, "a.txt"), out + ".vault.json",
		out + ".attestation.json", out + ".redaction.key",
	}
	before := snapshotFiles(t, kept)

	must(t, os.WriteFile(filepath.Join(in, "a.txt"), []byte{0xff, 0xfe, 0x00}, 0o644))
	o, err := runGuardrail(t, "apply", in, "--out", out)
	if err == nil || !strings.Contains(err.Error(), "a.txt") || !strings.Contains(err.Error(), "nothing was written") {
		t.Fatalf("want a refusal naming a.txt, got %v\n%s", err, o)
	}
	if !strings.Contains(err.Error(), "--vault") {
		t.Errorf("refusal does not advise a new --vault: %v", err)
	}
	assertFilesUnchanged(t, kept, before)
}

func snapshotFiles(t *testing.T, paths []string) map[string]string {
	t.Helper()
	out := make(map[string]string, len(paths))
	for _, p := range paths {
		b, err := os.ReadFile(p)
		must(t, err)
		out[p] = string(b)
	}
	return out
}

func assertFilesUnchanged(t *testing.T, paths []string, before map[string]string) {
	t.Helper()
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Errorf("%s: %v", p, err)
			continue
		}
		if string(b) != before[p] {
			t.Errorf("%s changed", filepath.Base(p))
		}
	}
}
