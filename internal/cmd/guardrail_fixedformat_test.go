package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
