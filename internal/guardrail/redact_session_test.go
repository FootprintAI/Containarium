//go:build !windows

package guardrail

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Session-scoped markers (#4180): the same personal-data value gets the same
// marker across calls in one session, and nothing but keyed digests of
// personal data is kept.

// privateDir is a state directory as the hook makes one: 0700, whatever
// the umask left t.TempDir with.
func privateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	must(t, os.Chmod(dir, 0o700))
	return dir
}

func sessionRedact(t *testing.T, e Engine, stateDir, session, text string) string {
	t.Helper()
	resp, err := RedactTextInSession(context.Background(), e, &pb.GuardrailRedactRequest{Text: text}, stateDir, session)
	if err != nil {
		t.Fatalf("session %q, %q: %v", session, text, err)
	}
	return resp.GetText()
}

// stateFiles returns every regular file under dir with its content.
func stateFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p) // #nosec G304 -- a test temp dir
		out[p] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Criterion: the same personal-data value across calls in one session gets
// the same marker; a new value gets the next number; a different session
// restarts numbering.
func TestRedactTextInSession_SameValueSameMarker(t *testing.T) {
	dir := privateDir(t)
	e := newLiteralEngine()

	if got, want := sessionRedact(t, e, dir, "s1", "mail "+textEmail), "mail [EMAIL#1]"; got != want {
		t.Fatalf("turn 1 = %q, want %q", got, want)
	}
	if got, want := sessionRedact(t, e, dir, "s1", "zed@example.com and "+textEmail+" call "+textPhone), "[EMAIL#2] and [EMAIL#1] call [PHONE_US#1]"; got != want {
		t.Fatalf("turn 2 = %q, want %q", got, want)
	}
	if got, want := sessionRedact(t, e, dir, "s1", textPhone+" / "+textEmail+" / a@example.com"), "[PHONE_US#1] / [EMAIL#1] / [EMAIL#3]"; got != want {
		t.Fatalf("turn 3 = %q, want %q", got, want)
	}
	// Another session numbers from 1 again, in its own table.
	if got, want := sessionRedact(t, e, dir, "s2", "zed@example.com"), "[EMAIL#1]"; got != want {
		t.Fatalf("other session = %q, want %q", got, want)
	}
	// And the first session is unchanged by it.
	if got, want := sessionRedact(t, e, dir, "s1", "zed@example.com"), "[EMAIL#2]"; got != want {
		t.Fatalf("s1 after s2 = %q, want %q", got, want)
	}
}

// A new value never takes a number that a [TYPE#n] in the text already
// uses, as without a session; a known value keeps its number.
func TestRedactTextInSession_NewNumberSkipsOnesInTheText(t *testing.T) {
	dir := privateDir(t)
	e := newLiteralEngine()
	sessionRedact(t, e, dir, "s", textEmail) // EMAIL#1
	if got, want := sessionRedact(t, e, dir, "s", "[EMAIL#2] then zed@example.com and "+textEmail), "[EMAIL#2] then [EMAIL#3] and [EMAIL#1]"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if got, want := sessionRedact(t, e, dir, "s", "a@example.com"), "[EMAIL#4]"; got != want {
		t.Fatalf("next = %q, want %q", got, want)
	}
}

// Criterion: no secret value or digest ever reaches the state directory.
// Secrets are refused in a session, whatever the request says, and a
// refused call leaves the state as it was.
func TestRedactTextInSession_SecretsAreRefusedAndNeverKept(t *testing.T) {
	dir := privateDir(t)
	e := newLiteralEngine()

	// A first call that is refused writes nothing at all.
	_, err := RedactTextInSession(context.Background(), e, &pb.GuardrailRedactRequest{Text: "aws " + textAWS + " mail " + textEmail}, dir, "s")
	if _, blocked := BlockedDetail(err); !blocked {
		t.Fatalf("a secret in a session: err = %v, want a refusal", err)
	}
	if files := stateFiles(t, dir); len(files) != 0 {
		t.Fatalf("a refused first call wrote state: %v", files)
	}

	sessionRedact(t, e, dir, "s", "mail "+textEmail)
	before := stateFiles(t, dir)
	for _, req := range []*pb.GuardrailRedactRequest{
		{Text: "aws " + textAWS},
		{Text: "aws " + textAWS + " zed@example.com", RedactKinds: []pb.GuardrailKind{kindPII}},
		{Text: "aws " + textAWS, BlockKinds: []pb.GuardrailKind{kindSecret}},
	} {
		_, err := RedactTextInSession(context.Background(), e, req, dir, "s")
		if d, blocked := BlockedDetail(err); !blocked || len(d.GetBlocked()) != 1 || d.GetBlocked()[0].GetKind() != kindSecret {
			t.Errorf("%v: err = %v, want a secret refusal", req.GetRedactKinds(), err)
		}
	}
	if after := stateFiles(t, dir); fmt.Sprint(after) != fmt.Sprint(before) {
		t.Errorf("a refused call changed the state:\nbefore %v\nafter  %v", before, after)
	}

	// Asking to redact a secret in a session is a bad request, not a
	// redaction: secrets never get a session marker.
	_, err = RedactTextInSession(context.Background(), e, &pb.GuardrailRedactRequest{Text: "x", RedactKinds: []pb.GuardrailKind{kindSecret}}, dir, "s")
	if status.Code(err) != codes.InvalidArgument {
		t.Errorf("redact kind secret in a session: err = %v, want INVALID_ARGUMENT", err)
	}

	for p, body := range stateFiles(t, dir) {
		for _, v := range []string{textAWS, textEmail, "zed@example.com", "AWS_ACCESS_KEY_ID", "SECRET"} {
			if strings.Contains(body, v) {
				t.Errorf("%s holds %q", p, v)
			}
		}
	}
}

// State is 0600 files in 0700 directories, under the state directory.
func TestRedactTextInSession_StateIsPrivate(t *testing.T) {
	dir := privateDir(t)
	sessionRedact(t, newLiteralEngine(), dir, "s", textEmail)
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == dir {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		want := os.FileMode(0o600)
		if d.IsDir() {
			want = 0o700
		}
		if info.Mode().Perm() != want {
			t.Errorf("%s: mode %04o, want %04o", p, info.Mode().Perm(), want)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// A state directory open to other users is refused, not used.
	open := t.TempDir()
	must(t, os.Chmod(open, 0o755))
	if _, err := RedactTextInSession(context.Background(), newLiteralEngine(), &pb.GuardrailRedactRequest{Text: textEmail}, open, "s"); err == nil {
		t.Error("a state directory open to other users was used")
	}
}

// Criterion: two concurrent callers on one session id do not corrupt the
// table: every value gets one number, no number is given twice, and a later
// call agrees with what each caller was told.
func TestRedactTextInSession_ConcurrentCallersShareOneTable(t *testing.T) {
	dir := privateDir(t)
	var lits []literal
	for i := 0; i < 24; i++ {
		lits = append(lits, literal{fmt.Sprintf("user%02d@example.com", i), kindPII, "EMAIL"})
	}
	e := literalEngine{id: "test-literal-engine", version: "v1", literals: lits}

	got := make([]string, len(lits))
	var wg sync.WaitGroup
	errs := make(chan error, len(lits))
	for i := range lits {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			resp, err := RedactTextInSession(context.Background(), e, &pb.GuardrailRedactRequest{Text: lits[i].value}, dir, "shared")
			if err != nil {
				errs <- err
				return
			}
			got[i] = resp.GetText()
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for i, m := range got {
		if seen[m] {
			t.Errorf("marker %s given to two values", m)
		}
		seen[m] = true
		if again := sessionRedact(t, e, dir, "shared", lits[i].value); again != m {
			t.Errorf("%s was %s, now %s", lits[i].value, m, again)
		}
	}
	markers, err := RedactSessionMarkers(dir, "shared")
	if err != nil {
		t.Fatal(err)
	}
	if len(markers) != len(lits) {
		t.Errorf("table holds %d markers, want %d: %v", len(markers), len(lits), markers)
	}
	for n := 1; n <= len(lits); n++ {
		if !seen[fmt.Sprintf("[EMAIL#%d]", n)] {
			t.Errorf("[EMAIL#%d] was never given: %v", n, got)
		}
	}
}

// RedactSessionMarkers lists the markers a session issued, and reports a
// session with no state as not existing.
func TestRedactSessionMarkers(t *testing.T) {
	dir := privateDir(t)
	if _, err := RedactSessionMarkers(dir, "s"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("no session: err = %v, want ErrNotExist", err)
	}
	sessionRedact(t, newLiteralEngine(), dir, "s", textPhone+" "+textEmail+" zed@example.com")
	got, err := RedactSessionMarkers(dir, "s")
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(got)
	if want := []string{"[EMAIL#1]", "[EMAIL#2]", "[PHONE_US#1]"}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("markers = %v, want %v", got, want)
	}
}

// A clean end removes the session's state at once; numbering then starts
// again, and other sessions are untouched.
func TestEndRedactSession(t *testing.T) {
	dir := privateDir(t)
	e := newLiteralEngine()
	sessionRedact(t, e, dir, "s", "zed@example.com")
	sessionRedact(t, e, dir, "other", "zed@example.com")
	if err := EndRedactSession(dir, "s"); err != nil {
		t.Fatal(err)
	}
	if _, err := RedactSessionMarkers(dir, "s"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("after end: err = %v, want ErrNotExist", err)
	}
	if _, err := RedactSessionMarkers(dir, "other"); err != nil {
		t.Errorf("another session was removed: %v", err)
	}
	if err := EndRedactSession(dir, "never-started"); err != nil {
		t.Errorf("ending a session with no state: %v", err)
	}
	if got := sessionRedact(t, e, dir, "s", textEmail); got != "[EMAIL#1]" {
		t.Errorf("after end = %q, want numbering to restart", got)
	}
}

// State unused for RedactSessionIdle is removed by the next session call;
// state used more recently is kept.
func TestRedactTextInSession_IdleStateIsRemoved(t *testing.T) {
	dir := privateDir(t)
	e := newLiteralEngine()
	sessionRedact(t, e, dir, "old", textEmail)
	sessionRedact(t, e, dir, "recent", textEmail)

	now := time.Now()
	prev := redactSessionNow
	redactSessionNow = func() time.Time { return now.Add(RedactSessionIdle + time.Hour) }
	defer func() { redactSessionNow = prev }()
	// "recent" was used an hour ago on the moved clock.
	recent := now.Add(RedactSessionIdle)
	must(t, os.Chtimes(redactSessionDir(dir, "recent"), recent, recent))

	sessionRedact(t, e, dir, "third", textEmail)
	if _, err := RedactSessionMarkers(dir, "old"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("idle state kept: err = %v", err)
	}
	if _, err := RedactSessionMarkers(dir, "recent"); err != nil {
		t.Errorf("recent state removed: %v", err)
	}
	// An idle session's own next call starts a new table.
	if got := sessionRedact(t, e, dir, "old", "zed@example.com"); got != "[EMAIL#1]" {
		t.Errorf("idle session after sweep = %q", got)
	}
}

// A call with no session id is refused rather than run unscoped.
func TestRedactTextInSession_NeedsASessionID(t *testing.T) {
	for _, id := range []string{"", strings.Repeat("x", 257)} {
		_, err := RedactTextInSession(context.Background(), newLiteralEngine(), &pb.GuardrailRedactRequest{Text: textEmail}, privateDir(t), id)
		if status.Code(err) != codes.InvalidArgument {
			t.Errorf("session id of %d bytes: err = %v, want INVALID_ARGUMENT", len(id), err)
		}
	}
}
