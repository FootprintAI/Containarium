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

// IssuedMarkers is the reader the hook's marker deny (#4186) uses: the set
// of markers a session issued. A session with no state, or with state idle
// past RedactSessionIdle, has issued none (an empty set, not an error); a
// damaged table is an error, so a caller can tell "none" from "cannot say".
func TestIssuedMarkers(t *testing.T) {
	dir := privateDir(t)
	e := newLiteralEngine()

	got, err := IssuedMarkers(dir, "s")
	if err != nil || got == nil || len(got) != 0 {
		t.Fatalf("no session: got %v, %v; want an empty set and no error", got, err)
	}

	sessionRedact(t, e, dir, "s", textPhone+" "+textEmail+" zed@example.com")
	got, err = IssuedMarkers(dir, "s")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"[EMAIL#1]": true, "[EMAIL#2]": true, "[PHONE_US#1]": true}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("markers = %v, want %v", got, want)
	}

	// Idle state is treated as gone: none issued.
	now := time.Now()
	prev := redactSessionNow
	redactSessionNow = func() time.Time { return now.Add(RedactSessionIdle + time.Hour) }
	got, err = IssuedMarkers(dir, "s")
	redactSessionNow = prev
	if err != nil || len(got) != 0 {
		t.Errorf("idle session: got %v, %v; want an empty set and no error", got, err)
	}

	// An ended session has issued none.
	must(t, EndRedactSession(dir, "s"))
	if got, err := IssuedMarkers(dir, "s"); err != nil || len(got) != 0 {
		t.Errorf("ended session: got %v, %v; want an empty set and no error", got, err)
	}

	// A damaged table is an error, never an empty set.
	sessionRedact(t, e, dir, "damaged", textEmail)
	must(t, os.WriteFile(filepath.Join(redactSessionDir(dir, "damaged"), sessionTableFile), []byte("{not json"), 0o600))
	if got, err := IssuedMarkers(dir, "damaged"); err == nil {
		t.Errorf("damaged table: got %v and no error, want an error", got)
	}

	if _, err := IssuedMarkers(dir, ""); status.Code(err) != codes.InvalidArgument {
		t.Errorf("empty session id: err = %v, want INVALID_ARGUMENT", err)
	}
}

// Ending a session while calls on it are in flight is not an error, and
// leaves a usable table: the session directory is renamed aside under the
// lock before it is removed, so a late opener never creates its lock file
// inside a directory being removed.
func TestEndRedactSession_WhileCallsAreInFlight(t *testing.T) {
	dir := privateDir(t)
	e := newLiteralEngine()
	for round := 0; round < 100; round++ {
		var wg sync.WaitGroup
		errs := make(chan error, 16)
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := RedactTextInSession(context.Background(), e, &pb.GuardrailRedactRequest{Text: "mail " + textEmail}, dir, "s"); err != nil {
					errs <- fmt.Errorf("redact: %w", err)
				}
			}()
		}
		for i := 0; i < 3; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := EndRedactSession(dir, "s"); err != nil {
					errs <- fmt.Errorf("end: %w", err)
				}
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatalf("round %d: %v", round, err)
		}
		// Whatever survived is a usable table: the one value has one number.
		if got := sessionRedact(t, e, dir, "s", textEmail); got != "[EMAIL#1]" {
			t.Fatalf("round %d: after the race = %q, want [EMAIL#1]", round, got)
		}
		must(t, EndRedactSession(dir, "s"))
	}
	// Nothing is left behind: no session directory and no renamed copy.
	entries, err := os.ReadDir(filepath.Join(dir, redactSessionsDir))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		var names []string
		for _, en := range entries {
			names = append(names, en.Name())
		}
		t.Errorf("left behind: %v", names)
	}
}

// The interleaving behind TestEndRedactSession_WhileCallsAreInFlight's rare
// failure, made deterministic. os.MkdirAll stats the session directory
// (absent: just renamed aside by an ender), another opener makes it and its
// lock file, this opener's mkdir finds it there (EEXIST), an ender then
// renames it aside, and MkdirAll's check after the failed mkdir finds
// nothing, so it returns the EEXIST. An opener that meets this must make
// the session again, never fail with "mkdir ...: file exists".
func TestRedactTextInSession_DirRemovedBetweenMkdirAndCheck(t *testing.T) {
	dir := privateDir(t)
	e := newLiteralEngine()
	sdir := redactSessionDir(dir, "s")
	prev := mkdirSessionDir
	t.Cleanup(func() { mkdirSessionDir = prev })
	injected := false
	mkdirSessionDir = func(d string) error {
		if injected || d != sdir {
			return prev(d)
		}
		injected = true
		// Another opener makes the directory and its lock file.
		must(t, os.Mkdir(d, 0o700))
		must(t, os.WriteFile(filepath.Join(d, sessionLockFile), nil, 0o600))
		// This opener's mkdir: the real error, EEXIST.
		err := os.Mkdir(d, 0o700)
		if !errors.Is(err, fs.ErrExist) {
			t.Fatalf("mkdir over an existing directory = %v, want EEXIST", err)
		}
		// An ender renames the directory aside and removes it.
		must(t, removeSessionDir(d))
		// MkdirAll's Lstat now finds nothing, so it returns the mkdir error.
		return err
	}

	if got := sessionRedact(t, e, dir, "s", textEmail); got != "[EMAIL#1]" {
		t.Fatalf("redact = %q, want [EMAIL#1]", got)
	}
	if !injected {
		t.Fatal("the interleaving was not reached")
	}
	// The session the opener made again is complete and usable.
	if got := sessionRedact(t, e, dir, "s", "again "+textEmail); got != "again [EMAIL#1]" {
		t.Fatalf("second redact = %q, want %q", got, "again [EMAIL#1]")
	}
	for _, f := range []string{sessionLockFile, sessionKeyFile, sessionTableFile} {
		if _, err := os.Stat(filepath.Join(sdir, f)); err != nil {
			t.Errorf("session %s: %v", f, err)
		}
	}
}

// The other interleaving behind TestEndRedactSession_WhileCallsAreInFlight's
// failures, made deterministic. An opener's open(lock, O_CREAT) resolves
// the session directory before an ender renames it aside, and creates its
// lock file there after os.RemoveAll has emptied it, so RemoveAll's last
// rmdir fails with "directory not empty". The opener sees its lock is not
// the session's and opens again; the ender must still remove the directory
// and end the session without an error.
func TestEndRedactSession_OpenerCreatesLockInRemovedDir(t *testing.T) {
	dir := privateDir(t)
	e := newLiteralEngine()
	sessionRedact(t, e, dir, "s", textEmail)
	prev := removeAsideDir
	t.Cleanup(func() { removeAsideDir = prev })
	injected := false
	removeAsideDir = func(aside string) error {
		if injected {
			return prev(aside)
		}
		injected = true
		entries, err := os.ReadDir(aside)
		must(t, err)
		for _, en := range entries {
			must(t, os.RemoveAll(filepath.Join(aside, en.Name())))
		}
		// The late opener's lock file, made inside the emptied directory.
		must(t, os.WriteFile(filepath.Join(aside, sessionLockFile), nil, 0o600))
		// RemoveAll's last step: the real error, ENOTEMPTY.
		return os.Remove(aside)
	}

	if err := EndRedactSession(dir, "s"); err != nil {
		t.Fatalf("end: %v", err)
	}
	if !injected {
		t.Fatal("the interleaving was not reached")
	}
	entries, err := os.ReadDir(filepath.Join(dir, redactSessionsDir))
	must(t, err)
	if len(entries) != 0 {
		t.Errorf("left behind: %d entries (%s...)", len(entries), entries[0].Name())
	}
	// The session starts again from scratch.
	if got := sessionRedact(t, e, dir, "s", textEmail); got != "[EMAIL#1]" {
		t.Fatalf("after end = %q, want [EMAIL#1]", got)
	}
}

// ageSessionDir makes a session directory look unused for longer than
// RedactSessionIdle, on the real clock.
func ageSessionDir(t *testing.T, sdir string) {
	t.Helper()
	old := time.Now().Add(-RedactSessionIdle - time.Hour)
	must(t, os.Chtimes(sdir, old, old))
}

// The sweep never removes a session it holds no lock on. A sweeper finds an
// idle session directory with no lock file in it (or one removed since it
// listed it: the same ENOENT). Before the sweeper removes it, a caller
// resumes that session: makes the directory again, takes its lock, numbers a
// value and returns [EMAIL#1]. The sweeper holds no lock, so nothing but the
// removal itself can tell it the directory is in use: it must leave that
// session alone. Removing it would restart the numbering, and [EMAIL#1]
// would come to name a second value in the same conversation.
func TestSweepIdleSessions_LeavesASessionResumedBeforeItsRemoval(t *testing.T) {
	dir := privateDir(t)
	e := newLiteralEngine()
	sdir := redactSessionDir(dir, "s")
	// What a sweeper takes for a remains: idle, and no lock file.
	must(t, os.MkdirAll(sdir, 0o700))
	ageSessionDir(t, sdir)

	prev := removeRemainsDir
	t.Cleanup(func() { removeRemainsDir = prev })
	injected := false
	removeRemainsDir = func(d string) error {
		if injected || d != sdir {
			return prev(d)
		}
		injected = true
		// Between the sweeper's open (ENOENT) and its removal, a caller
		// resumes the session and is returned a marker. That caller's own
		// sweep removes the remains first (the nested call above).
		if got := sessionRedact(t, e, dir, "s", textEmail); got != "[EMAIL#1]" {
			t.Fatalf("resumed session = %q, want [EMAIL#1]", got)
		}
		return prev(d)
	}

	// The sweeper: any session call of the same user.
	sessionRedact(t, e, dir, "sweeper", textEmail)
	if !injected {
		t.Fatal("the interleaving was not reached")
	}

	// The resumed session is intact: its marker still names its value, and a
	// new value gets the next number, not the same one.
	got, err := IssuedMarkers(dir, "s")
	if err != nil || !got["[EMAIL#1]"] {
		t.Fatalf("issued markers after the sweep = %v, %v; want [EMAIL#1] kept", got, err)
	}
	if got := sessionRedact(t, e, dir, "s", "zed@example.com"); got != "[EMAIL#2]" {
		t.Errorf("a second value after the sweep = %q, want [EMAIL#2] ([EMAIL#1] names another value)", got)
	}
	if got := sessionRedact(t, e, dir, "s", textEmail); got != "[EMAIL#1]" {
		t.Errorf("the first value after the sweep = %q, want [EMAIL#1]", got)
	}
	for _, f := range []string{sessionLockFile, sessionKeyFile, sessionTableFile} {
		if _, err := os.Stat(filepath.Join(sdir, f)); err != nil {
			t.Errorf("session %s: %v", f, err)
		}
	}
}

// The sweep removes a session only under the lock of the directory the path
// names (#4207). A sweeper opens the lock file of an idle session; before it
// locks it, an ender removes that session and a caller makes it again and is
// mid-call, holding the new lock, when something back-dates the new
// directory. The sweeper's lock on the old, unlinked lock file is no lock on
// the session now at the path: it must leave that session alone, as the
// opener does when the file it locked is not the one the path names.
func TestSweepIdleSessions_LeavesASessionReplacedBeforeItsLock(t *testing.T) {
	dir := privateDir(t)
	e := newLiteralEngine()
	sdir := redactSessionDir(dir, "s")
	sessionRedact(t, e, dir, "s", textEmail)
	ageSessionDir(t, sdir)

	prev := lockSweptSession
	t.Cleanup(func() { lockSweptSession = prev })
	var holder *os.File
	t.Cleanup(func() {
		if holder != nil {
			unlockSession(holder)
		}
	})
	injected := false
	lockSweptSession = func(f *os.File) (bool, error) {
		if injected || f.Name() != filepath.Join(sdir, sessionLockFile) {
			return prev(f)
		}
		injected = true
		// Between the sweeper's open and its lock: the session is ended, made
		// again with a marker, and a caller is mid-call on it, holding its
		// lock, when its directory is back-dated past the idle cutoff.
		must(t, EndRedactSession(dir, "s"))
		if got := sessionRedact(t, e, dir, "s", textEmail); got != "[EMAIL#1]" {
			t.Fatalf("remade session = %q, want [EMAIL#1]", got)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var err error
		holder, err = lockSessionDir(ctx, sdir, false)
		must(t, err)
		ageSessionDir(t, sdir)
		return prev(f)
	}

	// The sweeper: any session call of the same user.
	sessionRedact(t, e, dir, "sweeper", textEmail)
	if !injected {
		t.Fatal("the interleaving was not reached")
	}

	// The live session is still at its path, under its holder's lock.
	for _, f := range []string{sessionLockFile, sessionKeyFile, sessionTableFile} {
		if _, err := os.Stat(filepath.Join(sdir, f)); err != nil {
			t.Fatalf("live session %s after the sweep: %v", f, err)
		}
	}
	held, err := holder.Stat()
	must(t, err)
	atPath, err := os.Stat(filepath.Join(sdir, sessionLockFile))
	must(t, err)
	if !os.SameFile(held, atPath) {
		t.Fatal("the holder's lock is no longer the session's: the session was removed under it")
	}
	// The holder's call ends: it dates the session to now and lets go. The
	// session goes on numbering from where it was.
	now := time.Now()
	must(t, os.Chtimes(sdir, now, now))
	unlockSession(holder)
	holder = nil
	if got := sessionRedact(t, e, dir, "s", "zed@example.com"); got != "[EMAIL#2]" {
		t.Errorf("a second value after the sweep = %q, want [EMAIL#2] ([EMAIL#1] names another value)", got)
	}
	if got := sessionRedact(t, e, dir, "s", textEmail); got != "[EMAIL#1]" {
		t.Errorf("the first value after the sweep = %q, want [EMAIL#1]", got)
	}
}

// What the sweep removes without a lock is an empty directory only: an idle
// one with no lock file goes; an idle one with no lock file that still holds
// something is not the sweep's to remove (it holds no lock that says nobody
// is using it); a renamed-aside leftover goes with whatever is in it.
func TestSweepIdleSessions_RemainsWithoutALock(t *testing.T) {
	dir := privateDir(t)
	e := newLiteralEngine()
	root := filepath.Join(dir, redactSessionsDir)
	empty := filepath.Join(root, "0123456789abcdef0123456789abcdef")
	held := filepath.Join(root, "fedcba9876543210fedcba9876543210")
	gone := filepath.Join(root, goneSessionPrefix+"0123456789abcdef0123456789abcdef-0011223344556677")
	for _, d := range []string{empty, held, gone} {
		must(t, os.MkdirAll(d, 0o700))
	}
	must(t, os.WriteFile(filepath.Join(held, sessionKeyFile), []byte("x"), 0o600))
	must(t, os.WriteFile(filepath.Join(gone, sessionLockFile), nil, 0o600))
	for _, d := range []string{empty, held, gone} {
		ageSessionDir(t, d)
	}

	sessionRedact(t, e, dir, "sweeper", textEmail)

	for _, d := range []string{empty, gone} {
		if _, err := os.Lstat(d); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: kept (err = %v), want removed", filepath.Base(d), err)
		}
	}
	if _, err := os.Stat(filepath.Join(held, sessionKeyFile)); err != nil {
		t.Errorf("a directory holding a file was removed without its lock: %v", err)
	}
}

// Something at the session's path that is not a directory is refused at
// once. A dangling symbolic link there makes os.MkdirAll return EEXIST, the
// error an opener otherwise takes for a session removed meanwhile; it must
// not try again until the deadline and report a lock timeout.
func TestRedactTextInSession_SessionPathNotADirectory(t *testing.T) {
	dir := privateDir(t)
	sdir := redactSessionDir(dir, "s")
	must(t, os.MkdirAll(filepath.Dir(sdir), 0o700))
	must(t, os.Symlink(filepath.Join(dir, "nowhere"), sdir))

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	start := time.Now()
	_, err := RedactTextInSession(ctx, newLiteralEngine(), &pb.GuardrailRedactRequest{Text: textEmail}, dir, "s")
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("err = %v after %v, want FAILED_PRECONDITION at once", err, time.Since(start).Round(time.Millisecond))
	}
	if !strings.Contains(err.Error(), "not a directory") {
		t.Errorf("err = %v, want it to say the path is not a directory", err)
	}
	if _, lerr := os.Lstat(filepath.Join(dir, "nowhere")); !errors.Is(lerr, fs.ErrNotExist) {
		t.Errorf("the link's target was made: %v", lerr)
	}
}

// A [TYPE#n] that appeared literally in an earlier turn's returned text is
// remembered: a value numbered in a later turn does not take it, so one
// marker never comes to mean two things in one conversation. What is kept
// for it is a number under a keyed digest of the type, never the text.
func TestRedactTextInSession_RemembersLiteralMarkersFromEarlierTurns(t *testing.T) {
	dir := privateDir(t)
	e := newLiteralEngine()

	if got, want := sessionRedact(t, e, dir, "s", "see [EMAIL#1] above, and [ZZTOP#7]"), "see [EMAIL#1] above, and [ZZTOP#7]"; got != want {
		t.Fatalf("turn 1 = %q, want %q", got, want)
	}
	if got, want := sessionRedact(t, e, dir, "s", "mail "+textEmail), "mail [EMAIL#2]"; got != want {
		t.Fatalf("turn 2 = %q, want %q", got, want)
	}
	if got, want := sessionRedact(t, e, dir, "s", "and [EMAIL#5] then zed@example.com"), "and [EMAIL#5] then [EMAIL#6]"; got != want {
		t.Fatalf("turn 3 = %q, want %q", got, want)
	}
	if got, want := sessionRedact(t, e, dir, "s", "a@example.com"), "[EMAIL#7]"; got != want {
		t.Fatalf("turn 4 = %q, want %q", got, want)
	}
	// A literal marker was seen, not issued.
	issued, err := IssuedMarkers(dir, "s")
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]bool{"[EMAIL#2]": true, "[EMAIL#6]": true, "[EMAIL#7]": true}; fmt.Sprint(issued) != fmt.Sprint(want) {
		t.Errorf("issued = %v, want %v", issued, want)
	}
	// A type name taken from the text is not written in the clear.
	for p, body := range stateFiles(t, dir) {
		if strings.Contains(body, "ZZTOP") {
			t.Errorf("%s holds a type name taken from the text", p)
		}
	}
	// A refused call remembers nothing from its text.
	before := stateFiles(t, dir)
	if _, err := RedactTextInSession(context.Background(), e, &pb.GuardrailRedactRequest{Text: "[EMAIL#40] aws " + textAWS}, dir, "s"); err == nil {
		t.Fatal("a secret in a session was not refused")
	}
	if after := stateFiles(t, dir); fmt.Sprint(after) != fmt.Sprint(before) {
		t.Errorf("a refused call changed the state")
	}
}

// sessionRefused asserts that a session call is refused at the session's
// bound (RESOURCE_EXHAUSTED) and leaves the state as it was.
func sessionRefused(t *testing.T, e Engine, stateDir, session, text string) {
	t.Helper()
	before := stateFiles(t, stateDir)
	resp, err := RedactTextInSession(context.Background(), e, &pb.GuardrailRedactRequest{Text: text}, stateDir, session)
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("got %q, %v; want RESOURCE_EXHAUSTED", resp.GetText(), err)
	}
	if strings.Contains(err.Error(), "@") {
		t.Errorf("the error quotes the text: %v", err)
	}
	if after := stateFiles(t, stateDir); fmt.Sprint(after) != fmt.Sprint(before) {
		t.Errorf("a refused call changed the state")
	}
}

// #4208: a literal marker quoted at the number bound is never reissued. A
// session issues no number above redactSessionMaxSeenN, so a literal above
// it can never be taken, and every literal up to it is remembered; a new
// value that would need a number past the bound refuses the call.
func TestRedactTextInSession_LiteralAtTheNumberBoundIsNotReissued(t *testing.T) {
	dir := privateDir(t)
	e := newLiteralEngine()
	atBound := fmt.Sprintf("[EMAIL#%d]", redactSessionMaxSeenN)
	pastBound := fmt.Sprintf("[EMAIL#%d]", redactSessionMaxSeenN+1)

	if got, want := sessionRedact(t, e, dir, "s", textEmail), "[EMAIL#1]"; got != want {
		t.Fatalf("turn 1 = %q, want %q", got, want)
	}
	quoted := "see " + atBound + " and " + pastBound
	if got := sessionRedact(t, e, dir, "s", quoted); got != quoted {
		t.Fatalf("turn 2 = %q, want %q", got, quoted)
	}
	// A new value would take the marker past the bound that turn 2 quoted.
	sessionRefused(t, e, dir, "s", "mail zed@example.com")
	// A value the session already numbered keeps its marker; another type
	// still numbers.
	if got, want := sessionRedact(t, e, dir, "s", textEmail+" "+textPhone), "[EMAIL#1] [PHONE_US#1]"; got != want {
		t.Fatalf("known value = %q, want %q", got, want)
	}
	issued, err := IssuedMarkers(dir, "s")
	if err != nil {
		t.Fatal(err)
	}
	if issued[atBound] || issued[pastBound] {
		t.Errorf("a quoted marker was issued: %v", issued)
	}
}

// The bound itself can be issued once; the number after it is refused, also
// when the text's own literals are what push the next number past it.
func TestRedactTextInSession_NumberBoundIsInclusive(t *testing.T) {
	dir := privateDir(t)
	e := newLiteralEngine()
	below := fmt.Sprintf("[EMAIL#%d]", redactSessionMaxSeenN-1)
	atBound := fmt.Sprintf("[EMAIL#%d]", redactSessionMaxSeenN)

	if got, want := sessionRedact(t, e, dir, "s", below+" "+textEmail), below+" "+atBound; got != want {
		t.Fatalf("turn 1 = %q, want %q", got, want)
	}
	sessionRefused(t, e, dir, "s", "zed@example.com")

	other := privateDir(t)
	sessionRedact(t, e, other, "s", below)
	sessionRefused(t, e, other, "s", atBound+" zed@example.com")
}

// #4208: past redactSessionMaxSeenTypes types a literal's type is not
// remembered, so a value of a type the session does not remember literals
// of is refused a new number rather than risk reissuing one quoted earlier.
func TestRedactTextInSession_LiteralPastTheTypesBoundIsNotReissued(t *testing.T) {
	dir := privateDir(t)
	e := newLiteralEngine()

	if got, want := sessionRedact(t, e, dir, "s", textEmail), "[EMAIL#1]"; got != want {
		t.Fatalf("turn 1 = %q, want %q", got, want)
	}
	// redactSessionMaxSeenTypes types, the last of them PHONE_US, then an
	// EMAIL literal that no longer fits.
	var b strings.Builder
	for i := range redactSessionMaxSeenTypes - 1 {
		fmt.Fprintf(&b, "[T%d#1] ", i)
	}
	b.WriteString("[PHONE_US#4] [EMAIL#2]")
	quoted := b.String()
	if got := sessionRedact(t, e, dir, "s", quoted); got != quoted {
		t.Fatal("turn 2 was not returned unchanged")
	}
	// A new EMAIL value would take [EMAIL#2], quoted in turn 2.
	sessionRefused(t, e, dir, "s", "mail zed@example.com")
	// A known value keeps its marker, and a type whose literals are
	// remembered numbers on past them.
	if got, want := sessionRedact(t, e, dir, "s", textEmail+" "+textPhone), "[EMAIL#1] [PHONE_US#5]"; got != want {
		t.Fatalf("after the bound = %q, want %q", got, want)
	}
	// A session that never went past the bound numbers as before.
	other := privateDir(t)
	if got, want := sessionRedact(t, e, other, "s", "[EMAIL#2] then zed@example.com"), "[EMAIL#2] then [EMAIL#3]"; got != want {
		t.Fatalf("other session = %q, want %q", got, want)
	}
}
