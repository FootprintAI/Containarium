package guardrail

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Session-scoped markers (#4180; docs/architecture/guardrail.md, "Text
// redaction", "Session-scoped markers"). Without a session a [TYPE#n]
// number means something only within one call. A wrapper that sends each
// redacted prompt as one turn of one conversation needs [EMAIL#1] to name
// the same value in every turn, so RedactTextInSession keeps, per session,
// which number each personal-data value was given.
//
// What is kept is a keyed digest of each value, never the value: a random
// per-session key and a table of HMAC-SHA256(key, type, value) -> number,
// 0600 files in a 0700 directory of the user's own state directory. Only
// personal data is numbered this way. In a session secrets are always a
// block kind, so a text holding one is refused before the session's state
// is opened, and no secret, or digest of one, is ever written.
//
// A digest table beside its key can be brute-forced for a low-entropy value
// (a short name, a phone number), so this is weaker than the stateless
// form, where nothing maps a number back. It is limited to personal data,
// in the user's own directory, for the life of the session.
//
// Calls on one session take an advisory lock on it, so two processes
// numbering at once do not give one number twice or lose a value.

// RedactSessionIdle is how long a session's state is kept after its last
// use. State idle longer is removed by the next session call of the same
// user, whatever its session, and is treated as gone until then.
const RedactSessionIdle = 24 * time.Hour

// redactSessionMaxID bounds a session id. Claude Code's are UUIDs.
const redactSessionMaxID = 256

// Under the state directory (the hook's, by default): one directory per
// session, named by a digest of the session id.
const (
	redactSessionsDir = "redact-sessions"
	sessionLockFile   = "lock"
	sessionKeyFile    = "key"          // 32 random bytes, hex
	sessionTableFile  = "markers.json" // a sessionTableFileV1
)

// redactSessionNow is the clock, replaceable in tests.
var redactSessionNow = time.Now

// sessionTableFileV1 is the session's marker table on disk.
type sessionTableFileV1 struct {
	Version int             `json:"version"`
	Markers []sessionMarker `json:"markers"`
	// Seen is, per placeholder type, the highest number a [TYPE#n] had in a
	// text this session returned without having issued it, keyed by hex
	// HMAC-SHA256(session key, "seen" 0x1f type): a type name taken from
	// the text is not written in the clear. New values number above it.
	Seen map[string]int64 `json:"seen,omitempty"`
	// TypesFull is set once a returned text held a literal of a type Seen
	// had no room left for (redactSessionMaxSeenTypes).
	TypesFull bool `json:"types_full,omitempty"`
}

// Bounds on what is remembered from literal markers in a text, so a text
// cannot grow the table without limit or push numbering to overflow. A
// literal number above redactSessionMaxSeenN is not remembered; past
// redactSessionMaxSeenTypes types, a new type is not remembered. Either way
// the call's own text is still skipped. A marker quoted in the session is
// never issued to a later value (#4208), so both bounds are also limits on
// numbering, enforced by canIssue: no session issues a number above
// redactSessionMaxSeenN, and once a type was not remembered, a new value of
// a type whose literals are not remembered is refused a number.
const (
	redactSessionMaxSeenN     = 1_000_000_000
	redactSessionMaxSeenTypes = 4096
)

// sessionMarker is one numbered value: a keyed digest of it, never the
// value.
type sessionMarker struct {
	// Digest is hex HMAC-SHA256(session key, type 0x1f value).
	Digest string `json:"digest"`
	// Type is the placeholder type, [A-Z0-9_]+.
	Type string `json:"type"`
	// N is the placeholder number.
	N int64 `json:"n"`
}

func (m sessionMarker) placeholder() string { return fmt.Sprintf("[%s#%d]", m.Type, m.N) }

// RedactTextInSession is RedactText with numbers kept across calls of one
// session: a personal-data value gets the number this session first gave
// it, and a new value the next number of its type. Personal data is the
// only kind redacted: a redact kind other than PII is INVALID_ARGUMENT, and
// SECRET is always a block kind. stateDir must be private to the user; the
// session's state lives under it. Errors are RedactText's, plus
// INVALID_ARGUMENT for a bad session id and FAILED_PRECONDITION or
// UNAVAILABLE when the state cannot be used.
func RedactTextInSession(ctx context.Context, engine Engine, req *pb.GuardrailRedactRequest, stateDir, sessionID string) (*pb.GuardrailRedactResponse, error) {
	if err := validRedactSessionID(sessionID); err != nil {
		return nil, err
	}
	for _, k := range req.GetRedactKinds() {
		if k != pb.GuardrailKind_GUARDRAIL_KIND_PII {
			return nil, status.Errorf(codes.InvalidArgument, "guardrail: in a session only personal data (pii) is redacted; %v cannot be a redact kind (secrets are always refused)", k)
		}
	}
	scoped := proto.Clone(req).(*pb.GuardrailRedactRequest)
	hasSecret := false
	for _, k := range scoped.GetBlockKinds() {
		hasSecret = hasSecret || k == pb.GuardrailKind_GUARDRAIL_KIND_SECRET
	}
	if !hasSecret {
		scoped.BlockKinds = append(scoped.BlockKinds, pb.GuardrailKind_GUARDRAIL_KIND_SECRET)
	}
	return redactTextScoped(ctx, engine, scoped, func(ctx context.Context) (*sessionTable, error) {
		return openSessionTable(ctx, stateDir, sessionID)
	})
}

// EndRedactSession removes a session's state at once: its key and its
// table. Ending a session with no state is not an error.
func EndRedactSession(stateDir, sessionID string) error {
	if err := validRedactSessionID(sessionID); err != nil {
		return err
	}
	dir := redactSessionDir(stateDir, sessionID)
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	lock, err := lockSessionDir(ctx, dir, false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil // ended or swept meanwhile
	}
	if err != nil {
		return err
	}
	defer unlockSession(lock)
	if err := removeSessionDir(dir); err != nil {
		return fmt.Errorf("guardrail: end redact session: %w", err)
	}
	return nil
}

// goneSessionPrefix names a session directory renamed aside to be removed.
const goneSessionPrefix = ".gone-"

// removeSessionDir removes a session directory whose lock the caller holds.
// It is first renamed aside, so the session's path is gone at once: a
// caller opening the session meanwhile finds no lock file there and makes a
// new directory, instead of creating its lock file inside the one being
// removed (which would fail the removal, or lose that caller's new key).
func removeSessionDir(dir string) error {
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return err
	}
	aside := filepath.Join(filepath.Dir(dir), goneSessionPrefix+filepath.Base(dir)+"-"+hex.EncodeToString(suffix[:]))
	if err := os.Rename(dir, aside); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	// An opener's open(lock, O_CREAT) that resolved the directory before the
	// rename can still create its lock file in it after RemoveAll emptied
	// it, so the last rmdir fails "directory not empty". That opener finds
	// its lock is not the session's and opens again by name, now at the new
	// path, so only opens already under way when the rename happened can
	// add to the directory: removing it again finishes. Bounded, and only
	// for that error, so a directory that cannot be removed for another
	// reason is an error at once.
	var err error
	for range removeAsideAttempts {
		if err = removeAsideDir(aside); !errors.Is(err, syscall.ENOTEMPTY) {
			return err
		}
	}
	return err
}

// removeAsideAttempts bounds removeSessionDir's removals of one directory.
const removeAsideAttempts = 16

// removeAsideDir removes a session directory renamed aside. Replaceable in
// tests, to place an opener between its steps.
var removeAsideDir = os.RemoveAll

// RedactSessionMarkers lists the placeholders a session has issued, such as
// [EMAIL#1]. A session with no state, or with state idle past
// RedactSessionIdle, is fs.ErrNotExist. It never returns a value or a
// digest.
func RedactSessionMarkers(stateDir, sessionID string) ([]string, error) {
	if err := validRedactSessionID(sessionID); err != nil {
		return nil, err
	}
	dir := redactSessionDir(stateDir, sessionID)
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.ModTime().Before(redactSessionNow().Add(-RedactSessionIdle)) {
		return nil, fmt.Errorf("guardrail: redact session: %w", fs.ErrNotExist)
	}
	tf, err := readSessionTable(dir)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(tf.Markers))
	for _, m := range tf.Markers {
		out = append(out, m.placeholder())
	}
	return out, nil
}

// IssuedMarkers is the set of placeholders a session has issued, such as
// [EMAIL#1], for the hook's marker deny (#4186). A session with no state,
// ended, or idle past RedactSessionIdle has issued none: an empty set and a
// nil error. State that cannot be read (a damaged table, an unreadable
// directory) is an error, never an empty set, so a caller can tell "none
// issued" from "cannot say". A [TYPE#n] that only appeared literally in a
// session's text was not issued and is not in the set. It never returns a
// value or a digest.
func IssuedMarkers(stateDir, sessionID string) (map[string]bool, error) {
	markers, err := RedactSessionMarkers(stateDir, sessionID)
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]bool{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(markers))
	for _, m := range markers {
		out[m] = true
	}
	return out, nil
}

func validRedactSessionID(id string) error {
	if id == "" || len(id) > redactSessionMaxID {
		return status.Errorf(codes.InvalidArgument, "guardrail: a redact session id must be 1 to %d bytes", redactSessionMaxID)
	}
	return nil
}

// redactSessionDir is the session's directory. The name is a digest of the
// id, so an id never becomes a path and the directory does not name it.
func redactSessionDir(stateDir, sessionID string) string {
	sum := sha256.Sum256([]byte(sessionID))
	return filepath.Join(stateDir, redactSessionsDir, hex.EncodeToString(sum[:16]))
}

// sessionTable is one session's numbers, open under its lock.
type sessionTable struct {
	dir     string
	lock    *os.File
	key     []byte
	byHash  map[string]sessionMarker
	order   []string         // digests in the order they were numbered
	highest map[string]int64 // type -> its highest number in the session
	seen    map[string]int64 // type digest -> highest literal number seen
	// typesFull: a literal's type was not remembered for lack of room.
	typesFull bool
	dirty     bool
}

// openSessionTable makes the private directories, removes idle sessions,
// takes the session's lock and reads its key and table.
func openSessionTable(ctx context.Context, stateDir, sessionID string) (*sessionTable, error) {
	if err := ensurePrivateDir(stateDir); err != nil {
		return nil, err
	}
	root := filepath.Join(stateDir, redactSessionsDir)
	if err := ensurePrivateDir(root); err != nil {
		return nil, err
	}
	sweepIdleSessions(root)
	dir := redactSessionDir(stateDir, sessionID)
	lock, err := lockSessionDir(ctx, dir, true)
	if err != nil {
		return nil, err
	}
	t := &sessionTable{dir: dir, lock: lock, byHash: map[string]sessionMarker{}, highest: map[string]int64{}, seen: map[string]int64{}}
	if t.key, err = loadOrCreateSessionKey(dir); err != nil {
		t.close()
		return nil, err
	}
	tf, err := readSessionTable(dir)
	if err != nil {
		t.close()
		return nil, err
	}
	for _, m := range tf.Markers {
		t.byHash[m.Digest] = m
		t.order = append(t.order, m.Digest)
		if m.N > t.highest[m.Type] {
			t.highest[m.Type] = m.N
		}
	}
	for d, n := range tf.Seen {
		t.seen[d] = n
	}
	t.typesFull = tf.TypesFull
	return t, nil
}

func (t *sessionTable) typeDigest(typ string) string {
	mac := hmac.New(sha256.New, t.key)
	mac.Write([]byte("seen\x1f" + typ))
	return hex.EncodeToString(mac.Sum(nil))
}

// noteLiterals remembers the [TYPE#n] markers a text holds, so a value
// numbered in a later call does not take one of them. Kept only if the
// call returns the text (commit), like the numbers it issues.
func (t *sessionTable) noteLiterals(text string) {
	for _, m := range numberedRE.FindAllStringSubmatch(text, -1) {
		n, err := strconv.ParseInt(m[2], 10, 64)
		if err != nil || n > redactSessionMaxSeenN {
			continue
		}
		d := t.typeDigest(m[1])
		cur, ok := t.seen[d]
		if !ok && len(t.seen) >= redactSessionMaxSeenTypes {
			if !t.typesFull {
				t.typesFull = true
				t.dirty = true
			}
			continue
		}
		if n > cur {
			t.seen[d] = n
			t.dirty = true
		}
	}
}

// last is the number a new value of typ numbers on from: the highest the
// session issued or saw in a returned text.
func (t *sessionTable) last(typ string) int64 {
	n := t.highest[typ]
	if s := t.seen[t.typeDigest(typ)]; s > n {
		n = s
	}
	return n
}

// canIssue refuses a new number n of typ that might be a marker quoted
// earlier in the session (#4208), rather than reissue it: a number above
// redactSessionMaxSeenN (literals above it are not remembered), or any new
// number of a type whose literals are not remembered once the session has
// dropped a type (redactSessionMaxSeenTypes). RESOURCE_EXHAUSTED, naming
// neither the type nor the text; a new session numbers again.
func (t *sessionTable) canIssue(typ string, n int64) error {
	if n > redactSessionMaxSeenN {
		return status.Errorf(codes.ResourceExhausted, "guardrail: redact session: a new value would need a marker number above %d, which may be one quoted earlier in the session; no text returned (start a new session)", redactSessionMaxSeenN)
	}
	if _, ok := t.seen[t.typeDigest(typ)]; t.typesFull && !ok {
		return status.Errorf(codes.ResourceExhausted, "guardrail: redact session: the session quoted markers of more than %d types, so a marker of this value's type may have been quoted earlier without being remembered; no text returned (start a new session)", redactSessionMaxSeenTypes)
	}
	return nil
}

func (t *sessionTable) digest(typ, value string) string {
	mac := hmac.New(sha256.New, t.key)
	mac.Write([]byte(typ + "\x1f" + value))
	return hex.EncodeToString(mac.Sum(nil))
}

func (t *sessionTable) lookup(typ, value string) (int64, bool) {
	m, ok := t.byHash[t.digest(typ, value)]
	return m.N, ok
}

func (t *sessionTable) add(typ, value string, n int64) {
	d := t.digest(typ, value)
	t.byHash[d] = sessionMarker{Digest: d, Type: typ, N: n}
	t.order = append(t.order, d)
	if n > t.highest[typ] {
		t.highest[typ] = n
	}
	t.dirty = true
}

// commit writes the table if it changed, by writing a new file and renaming
// it into place, and dates the session to now.
func (t *sessionTable) commit() error {
	if t.dirty {
		tf := sessionTableFileV1{Version: 1, Markers: make([]sessionMarker, 0, len(t.order)), Seen: t.seen, TypesFull: t.typesFull}
		for _, d := range t.order {
			tf.Markers = append(tf.Markers, t.byHash[d])
		}
		b, err := json.Marshal(tf)
		if err != nil {
			return status.Errorf(codes.Internal, "guardrail: redact session table: %v", err)
		}
		if err := writeFileAtomic(filepath.Join(t.dir, sessionTableFile), b); err != nil {
			return status.Errorf(codes.Unavailable, "guardrail: redact session table: %v; no text returned", err)
		}
		t.dirty = false
	}
	now := redactSessionNow()
	if err := os.Chtimes(t.dir, now, now); err != nil {
		return status.Errorf(codes.Unavailable, "guardrail: redact session: %v; no text returned", err)
	}
	return nil
}

func (t *sessionTable) close() {
	if t.lock != nil {
		unlockSession(t.lock)
		t.lock = nil
	}
}

func readSessionTable(dir string) (sessionTableFileV1, error) {
	var tf sessionTableFileV1
	b, err := os.ReadFile(filepath.Join(dir, sessionTableFile)) // #nosec G304 -- a fixed name under the session directory
	if errors.Is(err, fs.ErrNotExist) {
		return tf, nil
	}
	if err != nil {
		return tf, status.Errorf(codes.Unavailable, "guardrail: redact session table: %v", err)
	}
	if err := json.Unmarshal(b, &tf); err != nil || tf.Version != 1 {
		return tf, status.Errorf(codes.FailedPrecondition, "guardrail: redact session table in %s is damaged; remove that directory to start the session again (its numbering restarts)", dir)
	}
	return tf, nil
}

// loadOrCreateSessionKey returns the session key, creating it on first use.
// It runs under the session's lock, so two callers cannot make two keys.
func loadOrCreateSessionKey(dir string) ([]byte, error) {
	path := filepath.Join(dir, sessionKeyFile)
	b, err := os.ReadFile(path) // #nosec G304 -- a fixed name under the session directory
	if errors.Is(err, fs.ErrNotExist) {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, status.Errorf(codes.Unavailable, "guardrail: redact session key: %v", err)
		}
		if err := writeFileAtomic(path, []byte(hex.EncodeToString(key))); err != nil {
			return nil, status.Errorf(codes.Unavailable, "guardrail: redact session key: %v", err)
		}
		return key, nil
	}
	if err != nil {
		return nil, status.Errorf(codes.Unavailable, "guardrail: redact session key: %v", err)
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(key) != 32 {
		return nil, status.Errorf(codes.FailedPrecondition, "guardrail: redact session key in %s is damaged; remove that directory to start the session again (its numbering restarts)", dir)
	}
	return key, nil
}

// writeFileAtomic writes a 0600 file by writing a temporary file beside it
// and renaming it into place, so a reader sees the whole file or the old
// one.
func writeFileAtomic(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	_, werr := tmp.Write(b)
	cerr := tmp.Close()
	if err := errors.Join(werr, cerr); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	return nil
}

// ensurePrivateDir makes dir 0700 if it is missing, and refuses one that is
// a symbolic link, not a directory, or open to other users.
func ensurePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return status.Errorf(codes.Unavailable, "guardrail: redact session state: %v", err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return status.Errorf(codes.Unavailable, "guardrail: redact session state: %v", err)
	}
	if !info.IsDir() {
		return status.Errorf(codes.FailedPrecondition, "guardrail: redact session state %s is not a directory (a symbolic link is refused)", dir)
	}
	if err := checkPrivateSessionDir(dir, info); err != nil {
		return status.Error(codes.FailedPrecondition, err.Error())
	}
	return nil
}

// lockSessionDir takes the session's advisory lock, waiting until ctx is
// done, and returns the open lock file. With create unset a session
// directory that does not exist is fs.ErrNotExist. A lock taken on a file
// that was removed meanwhile (the session ended or was swept) is let go and
// taken again on the new one.
func lockSessionDir(ctx context.Context, dir string, create bool) (*os.File, error) {
	path := filepath.Join(dir, sessionLockFile)
	for {
		if ctx.Err() != nil {
			return nil, status.Error(codes.DeadlineExceeded, "guardrail: timed out waiting for the redact session lock; no text returned")
		}
		flags := os.O_RDWR
		if create {
			// EEXIST is not a failure: os.MkdirAll returns its mkdir's EEXIST
			// when another opener made the directory and an ender renamed it
			// aside before MkdirAll looked again. The open below finds no
			// directory then, and the loop makes it again. It also returns
			// EEXIST for something there that is not a directory (a dangling
			// symbolic link), which no retry would change: refused at once.
			if err := mkdirSessionDir(dir); err != nil {
				if !errors.Is(err, fs.ErrExist) {
					return nil, status.Errorf(codes.Unavailable, "guardrail: redact session: %v", err)
				}
				if info, lerr := os.Lstat(dir); lerr == nil && !info.IsDir() {
					return nil, status.Errorf(codes.FailedPrecondition, "guardrail: redact session %s is not a directory (a symbolic link is refused)", dir)
				}
			}
			flags |= os.O_CREATE
		}
		f, err := os.OpenFile(path, flags, 0o600) // #nosec G304 -- a fixed name under the session directory
		if errors.Is(err, fs.ErrNotExist) && create {
			continue // removed between the mkdir and the open
		}
		if err != nil {
			return nil, err
		}
		for {
			ok, err := tryLockSession(f)
			if err != nil {
				_ = f.Close()
				return nil, status.Errorf(codes.Unavailable, "guardrail: redact session lock: %v", err)
			}
			if ok {
				break
			}
			select {
			case <-ctx.Done():
				_ = f.Close()
				return nil, status.Error(codes.DeadlineExceeded, "guardrail: timed out waiting for the redact session lock; no text returned")
			case <-time.After(10 * time.Millisecond):
			}
		}
		held, herr := f.Stat()
		now, nerr := os.Stat(path)
		if herr == nil && nerr == nil && os.SameFile(held, now) {
			return f, nil
		}
		unlockSession(f)
		if !create && errors.Is(nerr, fs.ErrNotExist) {
			return nil, nerr
		}
	}
}

// mkdirSessionDir makes a session's directory. Replaceable in tests, to
// place a remover between its steps.
var mkdirSessionDir = func(dir string) error { return os.MkdirAll(dir, 0o700) }

// sweepIdleSessions removes the sessions not used for RedactSessionIdle.
// Best effort. A session whose lock is held is in use and is skipped.
func sweepIdleSessions(root string) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return
	}
	cutoff := redactSessionNow().Add(-RedactSessionIdle)
	for _, e := range entries {
		dir := filepath.Join(root, e.Name())
		if info, err := e.Info(); err != nil || !info.IsDir() || !info.ModTime().Before(cutoff) {
			continue
		}
		if strings.HasPrefix(e.Name(), goneSessionPrefix) {
			// Renamed aside by a remover that did not finish; nobody uses it.
			_ = os.RemoveAll(dir)
			continue
		}
		f, err := os.OpenFile(filepath.Join(dir, sessionLockFile), os.O_RDWR, 0o600) // #nosec G304 -- a fixed name under the state directory
		if errors.Is(err, fs.ErrNotExist) {
			// No lock file, or no directory any more. No lock is held
			// here, so only an empty directory is removed.
			_ = removeRemainsDir(dir)
			continue
		}
		if err != nil {
			continue
		}
		if ok, err := lockSweptSession(f); err != nil || !ok {
			_ = f.Close()
			continue
		}
		// The lock is the session's only if the file locked is still the one
		// the path names, as lockSessionDir checks for an opener: an ender
		// and an opener may have replaced the session between the open and
		// the lock, and a lock on the old file holds nothing of the new one.
		// While the lock on the named file is held nobody else can remove or
		// replace the directory, so the checks below stand until the removal.
		held, herr := f.Stat()
		named, nerr := os.Stat(filepath.Join(dir, sessionLockFile))
		if herr == nil && nerr == nil && os.SameFile(held, named) {
			if info, err := os.Lstat(dir); err == nil && info.ModTime().Before(cutoff) {
				_ = removeSessionDir(dir)
			}
		}
		unlockSession(f)
	}
}

// lockSweptSession is the sweep's tryLockSession on a lock file it opened.
// Replaceable in tests, to place an ender and an opener between the sweep's
// open and its lock.
var lockSweptSession = tryLockSession

// removeRemainsDir removes a session directory the sweep found no lock file
// in, if it is empty. The sweep holds no lock here, and its ENOENT also
// means "the directory was removed since it was listed": by now a caller may
// have made the session again and returned a marker from it, so the
// directory must not be renamed aside or emptied. rmdir decides it in one
// step. It removes only an empty directory: if an opener's lock file is
// already there it fails and the session stays; if it comes first, the
// opener's open finds no directory and makes it again. Nothing is lost by
// stopping at empty: the lock is the first file made in a session directory
// and is never removed from one in place (a removal first renames the whole
// directory to a .gone- name), so a directory with no lock file holds
// nothing. Replaceable in tests, to place an opener between the sweep's open
// and its removal.
var removeRemainsDir = os.Remove
