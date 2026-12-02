package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func problems(cs []BreakCheck) []string {
	var out []string
	for _, c := range cs {
		out = append(out, c.Problem)
	}
	return out
}

// #3772 slice 3: a recorded break is evidence only while the archive it names
// is still there, unchanged, and ends where the break says it did.
func TestVerifyBreaks_IntactArchiveIsVerified(t *testing.T) {
	s, _ := newEpochSink(t, 10, 20)
	b, err := s.NewEpoch(epochOpts())
	if err != nil {
		t.Fatal(err)
	}
	cs, err := s.VerifyBreaks()
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 1 || cs[0].Problem != "" || cs[0].Break.ArchivedSHA256 != b.ArchivedSHA256 {
		t.Fatalf("checks = %+v", cs)
	}
}

func TestVerifyBreaks_NoBreaksIsNoChecks(t *testing.T) {
	s, _ := newEpochSink(t, 10)
	cs, err := s.VerifyBreaks()
	if err != nil || len(cs) != 0 {
		t.Fatalf("checks = %+v, err %v", cs, err)
	}
}

func TestVerifyBreaks_FlagsAMissingOrChangedArchive(t *testing.T) {
	cases := []struct {
		name string
		mut  func(archive string) error
		want string
	}{
		{"missing", func(a string) error { return os.Remove(a) }, "missing"},
		{"edited", func(a string) error {
			f, err := os.OpenFile(a, os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				return err
			}
			defer func() { _ = f.Close() }()
			_, err = f.WriteString("{\"checkpoint\":5,\"root\":\"x\"}\n")
			return err
		}, "sha256"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := newEpochSink(t, 10, 20)
			b, err := s.NewEpoch(epochOpts())
			if err != nil {
				t.Fatal(err)
			}
			if err := tc.mut(b.ArchivedTo); err != nil {
				t.Fatal(err)
			}
			cs, err := s.VerifyBreaks()
			if err != nil {
				t.Fatal(err)
			}
			if len(cs) != 1 || !strings.Contains(cs[0].Problem, tc.want) {
				t.Fatalf("problems = %q; want one mentioning %q", problems(cs), tc.want)
			}
		})
	}
}

// A break whose recorded last anchor is not the archive's last anchor does not
// describe that archive, even when the sha256 matches.
func TestVerifyBreaks_FlagsAWrongLastCheckpoint(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "a.archived-x")
	body := []byte("{\"checkpoint\":20,\"root\":\"r20\"}\n")
	if err := os.WriteFile(archive, body, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	line, _ := json.Marshal(EpochBreak{Kind: anchorKindEpochBreak, At: epochTestNow.Format(time.RFC3339Nano),
		Actor: "a", Reason: "r", ArchivedTo: archive, ArchivedSHA256: hex.EncodeToString(sum[:]),
		LastCheckpoint: 999, LastRoot: "r999"})
	path := filepath.Join(dir, "a")
	if err := os.WriteFile(path, append(line, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := NewFileSink(path)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := s.VerifyBreaks()
	if err != nil || len(cs) != 1 || !strings.Contains(cs[0].Problem, "last anchor") {
		t.Fatalf("checks = %+v, err %v", cs, err)
	}
}

// Two epochs: the second archive holds the first break, so both are checked,
// and tampering with the oldest archive is still seen from the live file.
func TestVerifyBreaks_FollowsBreaksInsideArchives(t *testing.T) {
	s, _ := newEpochSink(t, 10, 20)
	first, err := s.NewEpoch(epochOpts())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PublishRoot(context.Background(), 3, "r3"); err != nil {
		t.Fatal(err)
	}
	later := epochOpts()
	later.Now = func() time.Time { return epochTestNow.Add(time.Hour) }
	if _, err := s.NewEpoch(later); err != nil {
		t.Fatal(err)
	}
	cs, err := s.VerifyBreaks()
	if err != nil || len(cs) != 2 {
		t.Fatalf("checks = %+v, err %v; want 2", cs, err)
	}
	for _, c := range cs {
		if c.Problem != "" {
			t.Errorf("unexpected problem %q", c.Problem)
		}
	}
	if err := os.Remove(first.ArchivedTo); err != nil {
		t.Fatal(err)
	}
	cs, _ = s.VerifyBreaks()
	if len(cs) != 2 || !strings.Contains(strings.Join(problems(cs), "|"), "missing") {
		t.Fatalf("after deleting the oldest archive: %q", problems(cs))
	}
}
