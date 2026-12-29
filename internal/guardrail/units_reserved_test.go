package guardrail_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/footprintai/containarium/internal/guardrail"
	"github.com/footprintai/containarium/internal/guardrail/guardrailtest"
	"github.com/footprintai/containarium/internal/guardrail/unitid"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// A data file whose name opens with a reserved unit-id prefix is data, so an
// engine that skips reference and manifest units must still scan it (#4440).
func TestLoadUnits_ReservedPrefixNamesAreScanned(t *testing.T) {
	const secret = "TOKEN-A"
	names := []string{"manifest:x", "plain.txt", "ref:d/x", "ref:x"}
	dir := t.TempDir()
	for _, n := range names {
		p := filepath.Join(dir, filepath.FromSlash(n))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x "+secret), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Not UTF-8: a gap, whose id is escaped too.
	if err := os.WriteFile(filepath.Join(dir, "ref:bad"), []byte{0xff, 0xfe}, 0o600); err != nil {
		t.Fatal(err)
	}

	units, gaps, err := guardrail.LoadUnits(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(units) != len(names) {
		t.Fatalf("units = %v, want one per text file", units)
	}
	for _, u := range units {
		if unitid.IsContextOnly(u.GetUnitId()) {
			t.Errorf("LoadUnits emitted the reserved id %q", u.GetUnitId())
		}
	}
	if len(gaps) != 1 || gaps[0].GetUnitId() != "./ref:bad" {
		t.Errorf("gaps = %v, want one for ./ref:bad", gaps)
	}

	eng := &guardrailtest.Engine{Marks: []guardrailtest.Mark{{Literal: secret, Kind: pb.GuardrailKind_GUARDRAIL_KIND_SECRET, Type: "T"}}}
	resp, err := eng.Scan(context.Background(), &pb.GuardrailScanRequest{Units: units})
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]int{}
	for _, f := range resp.GetFindings() {
		found[f.GetUnitId()]++
	}
	for _, id := range []string{"./manifest:x", "plain.txt", "./ref:d/x", "./ref:x"} {
		if found[id] != 1 {
			t.Errorf("findings on %q = %d, want 1 (all: %v)", id, found[id], found)
		}
	}

	// The escape is invisible on disk: the output keeps the original names.
	wiped := map[string]string{}
	for _, u := range units {
		wiped[u.GetUnitId()] = "clean"
	}
	out := t.TempDir()
	if err := guardrail.WriteUnits(out, wiped); err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		if b, err := os.ReadFile(filepath.Join(out, filepath.FromSlash(n))); err != nil || string(b) != "clean" {
			t.Errorf("output file %q = %q, %v", n, b, err)
		}
	}
}
