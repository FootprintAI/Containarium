package cmd

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// apply lays a fixed-format source copy out within its columns, and a file it
// cannot lay out is not written: the run fails and says which.
func TestGuardrail_ApplyFixedFormat(t *testing.T) {
	line := "           DISPLAY \"Please write to ann@example.com about it today\".\n"
	// The value crosses column 72 into the identification area, so it cannot
	// be replaced without moving code.
	unfit := "000100     DISPLAY \"" + strings.Repeat("=", 39) + "\" ann@example.com\n"
	for name, tc := range map[string]struct {
		files    map[string]string
		wantFail bool
	}{
		"fits":      {map[string]string{"a.cbl": line}, false},
		"one unfit": {map[string]string{"a.cbl": line, "b.cbl": unfit}, true},
		"all unfit": {map[string]string{"b.cbl": unfit}, true},
	} {
		t.Run(name, func(t *testing.T) {
			work := t.TempDir()
			in := filepath.Join(work, "raw")
			must(t, os.MkdirAll(in, 0o755))
			for n, src := range tc.files {
				must(t, os.WriteFile(filepath.Join(in, n), []byte(src), 0o644))
			}
			out := filepath.Join(work, "clean")
			o, err := runGuardrail(t, "apply", in, "--out", out)
			if (err != nil) != tc.wantFail {
				t.Fatalf("err = %v, want failure %v\n%s", err, tc.wantFail, o)
			}
			if _, err := os.Stat(out + ".attestation.json"); err != nil {
				t.Fatalf("no attestation: %v\n%s", err, o)
			}
			if _, ok := tc.files["a.cbl"]; ok {
				got, err := os.ReadFile(filepath.Join(out, "a.cbl"))
				must(t, err)
				for _, l := range strings.Split(string(got), "\n") {
					if len(l) > 72 {
						t.Errorf("past column 72: %q", l)
					}
				}
			}
			if _, ok := tc.files["b.cbl"]; ok {
				if _, err := os.Stat(filepath.Join(out, "b.cbl")); err == nil {
					t.Error("the file that does not fit was written")
				}
				if !strings.Contains(o, "not written: b.cbl") {
					t.Errorf("output does not name the file:\n%s", o)
				}
			}
		})
	}
}

const (
	fixedFits  = "           DISPLAY \"Please write to ann@example.com about it today\".\n"
	fixedOther = "           DISPLAY \"and to bob@example.org\".\n"
)

// fixedUnfit holds a value that crosses into the identification area.
func fixedUnfit() string {
	return "000100     DISPLAY \"" + strings.Repeat("=", 39) + "\" ann@example.com\n"
}

// A rerun that refuses a file whose earlier copy is still in --out changes
// nothing: that copy stays restorable from the vault beside it.
func TestGuardrail_ApplyRefusedFileKeepsEarlierRun(t *testing.T) {
	work := t.TempDir()
	in := filepath.Join(work, "raw")
	out := filepath.Join(work, "clean")
	must(t, os.MkdirAll(in, 0o755))
	must(t, os.WriteFile(filepath.Join(in, "a.cbl"), []byte(fixedFits), 0o644))
	must(t, os.WriteFile(filepath.Join(in, "b.cbl"), []byte(fixedOther), 0o644))
	if o, err := runGuardrail(t, "apply", in, "--out", out); err != nil {
		t.Fatalf("first run: %v\n%s", err, o)
	}
	kept := []string{
		filepath.Join(out, "a.cbl"), filepath.Join(out, "b.cbl"),
		out + ".vault.json", out + ".attestation.json", out + ".redaction.key",
	}
	before := map[string]string{}
	for _, p := range kept {
		b, err := os.ReadFile(p)
		must(t, err)
		before[p] = string(b)
	}

	must(t, os.WriteFile(filepath.Join(in, "a.cbl"), []byte(fixedUnfit()), 0o644))
	must(t, os.WriteFile(filepath.Join(in, "b.cbl"), []byte("           DISPLAY \"nothing\".\n"), 0o644))
	o, err := runGuardrail(t, "apply", in, "--out", out)
	if err == nil || !strings.Contains(err.Error(), "a.cbl") || !strings.Contains(err.Error(), "nothing was written") {
		t.Fatalf("want a refusal naming a.cbl, got %v\n%s", err, o)
	}
	for _, p := range kept {
		b, err := os.ReadFile(p)
		must(t, err)
		if string(b) != before[p] {
			t.Errorf("%s changed", filepath.Base(p))
		}
	}

	// In place (--out is the input) the source itself is the file in the way,
	// and no new redaction key is left behind.
	o, err = runGuardrail(t, "apply", in, "--out", in)
	if err == nil {
		t.Fatalf("in place: want a refusal\n%s", o)
	}
	for _, p := range []string{in + ".redaction.key", in + ".vault.json", in + ".attestation.json"} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s was written", filepath.Base(p))
		}
	}
}

// failsRescan answers the first scan and fails every later one.
type failsRescan struct{ calls int }

func (e *failsRescan) Scan(ctx context.Context, req *pb.GuardrailScanRequest) (*pb.GuardrailScanResponse, error) {
	e.calls++
	if e.calls > 1 {
		return nil, status.Error(codes.Unavailable, "engine went away")
	}
	return cmdTestEngine().Scan(ctx, req)
}

// The refusal is known before the re-scan: it is named and recorded as a FAIL
// even when the re-scan errors.
func TestGuardrail_ApplyRecordsRefusalWhenRescanFails(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"one refused": {"a.cbl": fixedFits, "b.cbl": fixedUnfit()},
		"all refused": {"b.cbl": fixedUnfit()},
	} {
		t.Run(name, func(t *testing.T) {
			work := t.TempDir()
			in := filepath.Join(work, "raw")
			out := filepath.Join(work, "clean")
			must(t, os.MkdirAll(in, 0o755))
			for n, src := range files {
				must(t, os.WriteFile(filepath.Join(in, n), []byte(src), 0o644))
			}
			o, err := runGuardrail(t, "apply", in, "--out", out, "--engine", serveEngine(t, &failsRescan{}))
			if err == nil || !strings.Contains(err.Error(), "re-scan") {
				t.Fatalf("want the re-scan error, got %v\n%s", err, o)
			}
			if !strings.Contains(o, "not written: b.cbl") {
				t.Errorf("output does not name the file:\n%s", o)
			}
			att, err := os.ReadFile(out + ".attestation.json")
			must(t, err)
			if !strings.Contains(string(att), "GUARDRAIL_VERDICT_FAIL") {
				t.Errorf("no FAIL recorded:\n%s", att)
			}
		})
	}
}
