package guardrailhook

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/footprintai/containarium/internal/guardrail"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Files under the state directory. Every one is 0600 in a 0700 directory.
const (
	stateDirName = "containarium-guardrail"
	keyFile      = "marker.key"     // 32 random bytes, hex
	markersFile  = "markers.jsonl"  // one markerRow per line, append-only
	spoolFile    = "findings.jsonl" // one GuardrailHookRecord per line
	// SpoolFileName is the spool's name in the state directory.
	SpoolFileName = spoolFile
	// SendingFileName is the spool renamed aside by a flush, kept after a failed send.
	SendingFileName = sendingFile
	stampsDir       = "stamps" // one empty file per agent pid
	blockedDir      = "blocked-sessions"
	callsDir        = "calls" // one callNote per tool call, from its earlier hooks to PostToolBatch
)

// callNoteTTL is how long a call note is kept. PostToolBatch reads it within
// the same turn; SessionStart removes older ones.
const callNoteTTL = 24 * time.Hour

// DefaultStateDir is $XDG_STATE_HOME/containarium-guardrail, falling back to
// ~/.local/state/containarium-guardrail.
func DefaultStateDir() (string, error) {
	if x := os.Getenv("XDG_STATE_HOME"); filepath.IsAbs(x) {
		return filepath.Join(x, stateDirName), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("guardrail state directory: %w", err)
	}
	return filepath.Join(home, ".local", "state", stateDirName), nil
}

// markerRow is one line of the marker map. A personal-data marker carries
// its value, which is the only way back. A secret marker is listed with no
// value, so an edit that uses one can be told apart from a marker this box
// never issued; a secret itself is never written anywhere.
//
// Seen is the UTC date the marker was last issued or restored. A marker
// not seen for MarkerTTL is dropped when the map is next loaded. Use is
// recorded by appending the row again with a new date, at most once per
// marker per day, so the file is never rewritten to note a use. It is
// rewritten only to drop rows: when a load finds an expired marker, or
// more than twice as many rows as live markers.
type markerRow struct {
	Token string `json:"token"`
	guardrail.VaultEntry
	Seen string `json:"seen,omitempty"`
}

// seenLayout is a date: sortable as a string, and coarse enough that a
// marker in constant use costs one row a day.
const seenLayout = "2006-01-02"

// compactSlack is how many superseded rows the marker map may hold beyond
// one per live marker before it is rewritten.
const compactSlack = 64

type state struct {
	dir      string
	key      []byte
	markers  map[string]guardrail.VaultEntry
	seen     map[string]string // token -> markerRow.Seen
	spoolMax int64
	now      func() time.Time
}

// ensureStateDir creates the state directory, or checks an existing one is
// private: a real directory, not a symbolic link, owned by the user, 0700.
func ensureStateDir(dir string) error {
	if dir == "" {
		return errors.New("guardrail state directory is not set")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("guardrail state directory: %w", err)
	}
	// MkdirAll leaves an existing directory as it found it. The key and the
	// marker map are only private if the directory is.
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("guardrail state directory: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("guardrail state directory %s is not a directory (a symbolic link is refused)", dir)
	}
	return checkPrivateDir(dir, info)
}

func openState(cfg Config) (*state, error) {
	if err := ensureStateDir(cfg.StateDir); err != nil {
		return nil, err
	}
	var err error
	s := &state{dir: cfg.StateDir, markers: map[string]guardrail.VaultEntry{}, seen: map[string]string{}, spoolMax: cfg.SpoolMaxBytes, now: cfg.Now}
	if s.key, err = loadOrCreateKey(filepath.Join(s.dir, keyFile)); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(filepath.Join(s.dir, markersFile)) // #nosec G304 -- a fixed name under the state directory
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("guardrail marker map: %w", err)
	}
	rows := 0
	for _, line := range bytes.Split(b, []byte("\n")) {
		var row markerRow
		// A torn last line (two hooks appending at once) is skipped: the
		// marker it was for is then unknown, and an unknown marker is denied.
		if json.Unmarshal(line, &row) == nil && row.Token != "" {
			rows++
			s.markers[row.Token], s.seen[row.Token] = row.VaultEntry, row.Seen
		}
	}
	cutoff, expired := s.now().Add(-MarkerTTL).UTC().Format(seenLayout), 0
	for tok, seen := range s.seen {
		if seen < cutoff {
			delete(s.markers, tok)
			delete(s.seen, tok)
			expired++
		}
	}
	if expired > 0 || rows > 2*len(s.markers)+compactSlack {
		s.compactMarkers()
	}
	return s, nil
}

// compactMarkers rewrites the marker map with one row per live marker, by
// writing a new file and renaming it into place. Best effort. A row another
// hook appends between this load and the rename is lost; that marker is
// then unknown, which is the safe way to fail.
func (s *state) compactMarkers() {
	var buf bytes.Buffer
	toks := make([]string, 0, len(s.markers))
	for tok := range s.markers {
		toks = append(toks, tok)
	}
	for _, tok := range sortedStrings(toks) {
		line, err := marshalJSON(markerRow{Token: tok, VaultEntry: s.markers[tok], Seen: s.seen[tok]})
		if err != nil {
			return
		}
		buf.Write(append(line, '\n'))
	}
	tmp, err := os.CreateTemp(s.dir, markersFile+".*")
	if err != nil {
		return
	}
	_, werr := tmp.Write(buf.Bytes())
	if cerr := tmp.Close(); werr != nil || cerr != nil || os.Rename(tmp.Name(), filepath.Join(s.dir, markersFile)) != nil {
		_ = os.Remove(tmp.Name())
	}
}

// loadOrCreateKey returns the marker key, creating it on first use. Two
// hooks starting at once must agree on one key, so the new key is linked
// into place (which fails if another got there first) and then read back.
func loadOrCreateKey(path string) ([]byte, error) {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, fmt.Errorf("guardrail marker key: %w", err)
		}
		tmp, err := os.CreateTemp(filepath.Dir(path), keyFile+".*")
		if err != nil {
			return nil, fmt.Errorf("guardrail marker key: %w", err)
		}
		_, werr := tmp.WriteString(hex.EncodeToString(key))
		cerr := tmp.Close()
		lerr := os.Link(tmp.Name(), path)
		_ = os.Remove(tmp.Name())
		if err := errors.Join(werr, cerr); err != nil {
			return nil, fmt.Errorf("guardrail marker key: %w", err)
		}
		if lerr != nil && !errors.Is(lerr, os.ErrExist) {
			return nil, fmt.Errorf("guardrail marker key: %w", lerr)
		}
	}
	b, err := os.ReadFile(path) // #nosec G304 -- a fixed name under the state directory
	if err != nil {
		return nil, fmt.Errorf("guardrail marker key: %w", err)
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("guardrail marker key %s is damaged; remove it to start a new one (existing markers stop resolving)", path)
	}
	return key, nil
}

// remember adds a marker to the map. Best effort: if the row cannot be
// written the marker is simply unknown later, and an unknown marker is
// denied, which is the safe way to fail.
func (s *state) remember(token string, e guardrail.VaultEntry) {
	if _, ok := s.markers[token]; !ok {
		s.markers[token] = e
	}
	s.touch(token)
}

// issued reports whether token is a marker this environment wrote.
func (s *state) issued(token string) bool {
	_, ok := s.markers[token]
	return ok
}

// touch notes that a known marker was issued or restored today, which is
// what keeps it from expiring. It appends at most one row per marker per
// day.
func (s *state) touch(token string) {
	e, ok := s.markers[token]
	today := s.now().UTC().Format(seenLayout)
	if !ok || s.seen[token] == today {
		return
	}
	s.seen[token] = today
	line, err := marshalJSON(markerRow{Token: token, VaultEntry: e, Seen: today})
	if err != nil {
		return
	}
	appendLine(filepath.Join(s.dir, markersFile), line, 0)
}

// appendRecord adds one row to the findings spool, or drops it when the
// spool is full.
func (s *state) appendRecord(r *pb.GuardrailHookRecord) {
	r.ObservedAt = timestamppb.New(s.now())
	line, err := protojson.Marshal(r)
	if err != nil {
		return
	}
	// Held from the open to the end of the write, so a flush cannot rename
	// the spool in between (#4300). A lock that cannot be taken does not stop
	// the append: a lost row is the same outcome as no row.
	if unlock, err := lockSpool(context.Background(), s.dir); err == nil {
		defer unlock()
	}
	appendLine(filepath.Join(s.dir, spoolFile), line, s.spoolMax)
}

// beforeAppendWrite, when set by a test, runs between appendLine's open and
// its write: the window a flush's rotation must not fall into (#4300).
var beforeAppendWrite func(path string)

// appendLine appends line and a newline in one write. With max > 0 the line
// is dropped if the file would grow past max bytes.
func appendLine(path string, line []byte, max int64) {
	line = append(line, '\n')
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 -- a fixed name under the state directory
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	if beforeAppendWrite != nil {
		beforeAppendWrite(path)
	}
	if max > 0 {
		if info, err := f.Stat(); err != nil || info.Size()+int64(len(line)) > max {
			return
		}
	}
	_, _ = f.Write(line)
}

// touchStamp marks that a hook fired for the agent process pid, so an
// operator can tell from outside whether hooks are firing at all.
func (s *state) touchStamp(pid int) {
	dir := filepath.Join(s.dir, stampsDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	p := filepath.Join(dir, strconv.Itoa(pid))
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 -- a pid under the state directory
	if err != nil {
		return
	}
	_ = f.Close()
	now := s.now()
	_ = os.Chtimes(p, now, now)
}

// noSessionHold is the hold file for hook input that carries no session id.
// Such input cannot be told apart by session, so it shares one hold for
// this state directory: a stop with no session id holds every later event
// that has none, until a /clear that has none either.
const noSessionHold = "no-session"

// blockedTTL is how long a hold is kept before SessionStart removes it: the
// marker map's retention, so a held result outlives no marker it used. The
// age is counted from the hold's last use: every prompt it refuses and every
// call it denies starts it again (touchHold), so a session in use is never
// released by the sweep.
const blockedTTL = MarkerTTL

func (s *state) blockedPath(session string) string {
	if session == "" {
		return filepath.Join(s.dir, blockedDir, noSessionHold)
	}
	sum := sha256.Sum256([]byte(session))
	return filepath.Join(s.dir, blockedDir, hex.EncodeToString(sum[:16]))
}

func (s *state) blockSession(session string) error {
	p := s.blockedPath(session)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		return err
	}
	s.touchHold(session)
	return nil
}

// touchHold dates a hold to now. Best effort: a hold that is not touched
// is only swept sooner.
func (s *state) touchHold(session string) {
	now := s.now()
	_ = os.Chtimes(s.blockedPath(session), now, now)
}

// sessionBlocked fails closed: only a marker known not to exist releases
// the session. Any other stat error leaves it held.
func (s *state) sessionBlocked(session string) bool {
	_, err := os.Stat(s.blockedPath(session))
	return !errors.Is(err, os.ErrNotExist)
}

func (s *state) unblockSession(session string) { _ = os.Remove(s.blockedPath(session)) }

// callNote is what the earlier hooks of one tool call leave for
// PostToolBatch, which otherwise sees only what is about to be sent. It
// never holds text from the call.
type callNote struct {
	// Denied: PreToolUse refused the call. The tool did not run, so what the
	// batch carries for it is the agent's wording of the refusal, not a
	// result.
	Denied bool `json:"denied,omitempty"`
	// Scanned: PostToolUse scanned the result. A call with no note, or a
	// note that says neither this nor NotScanned, was not scanned as far as
	// PostToolBatch can tell.
	Scanned bool `json:"scanned,omitempty"`
	// NotScanned is why PostToolUse could not scan the result (a cause
	// class, as in the record); "" when it scanned it.
	NotScanned string `json:"not_scanned,omitempty"`
	// Markers are the placeholders the replacement PostToolUse returned
	// holds more often than the result did. None of them more often in the
	// batch means the agent sent something else. A marker names a type and a
	// keyed hash, no value.
	Markers []string `json:"markers,omitempty"`
	// Quoted counts those of Markers the result already held.
	Quoted map[string]int `json:"quoted,omitempty"`
	// Zeroed: the replacement put 0 in place of a number, which leaves no
	// marker to look for.
	Zeroed bool `json:"zeroed,omitempty"`
	// HiddenValue: a value was replaced that the engine finds only in another
	// form of the text, so not in what the agent sends, and its marker must be
	// there (markerExpected).
	HiddenValue bool `json:"hidden_value,omitempty"`
	// FailedHidden: the call failed, its text held a NUL character, and without
	// those the engine found a value or could not look. The agent sends a space
	// for a NUL, so the batch may not find the value.
	FailedHidden bool `json:"failed_hidden,omitempty"`
	// NoticeExpected: the result was not scanned, and what is sent must hold
	// the withheld notice (noticeExpected).
	NoticeExpected bool `json:"notice_expected,omitempty"`
}

func (s *state) callPath(session, toolUseID string) string {
	sum := sha256.Sum256([]byte(session + "\x00" + toolUseID))
	return filepath.Join(s.dir, callsDir, hex.EncodeToString(sum[:16]))
}

// noteCall stores n for a tool call, by writing a new file and renaming it
// into place, so a reader sees the whole note or none. Best effort. A call
// with no id has no note, and a note that is lost or cannot be read is the
// same as none: PostToolBatch then takes the result as not scanned by
// PostToolUse, so a finding or a result it cannot scan stops the turn.
func (s *state) noteCall(session, toolUseID string, n callNote) {
	if toolUseID == "" {
		return
	}
	b, err := json.Marshal(n)
	if err != nil {
		return
	}
	p := s.callPath(session, toolUseID)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".note.*")
	if err != nil {
		return
	}
	_, werr := tmp.Write(b)
	if cerr := tmp.Close(); werr != nil || cerr != nil || os.Rename(tmp.Name(), p) != nil {
		_ = os.Remove(tmp.Name())
	}
}

// clearCallNote removes the note for a tool call, so a note left under the
// same id by an earlier call is not read as this one's. Best effort.
func (s *state) clearCallNote(session, toolUseID string) {
	if toolUseID != "" {
		_ = os.Remove(s.callPath(session, toolUseID))
	}
}

// callNoteFor returns the note for a tool call, and whether there was one
// that could be read. A call with no id has none.
func (s *state) callNoteFor(session, toolUseID string) (callNote, bool) {
	var n callNote
	if toolUseID == "" {
		return n, false
	}
	b, err := os.ReadFile(s.callPath(session, toolUseID)) // #nosec G304 -- a hash under the state directory
	if err != nil || json.Unmarshal(b, &n) != nil {
		return callNote{}, false
	}
	return n, true
}

// sweepCallNotes removes notes older than callNoteTTL, and holds older than
// blockedTTL. Best effort.
func (s *state) sweepCallNotes() {
	sweepOlder(filepath.Join(s.dir, callsDir), s.now().Add(-callNoteTTL))
	sweepOlder(filepath.Join(s.dir, blockedDir), s.now().Add(-blockedTTL))
	sweepOlder(filepath.Join(s.dir, designatedDir), s.now().Add(-blockedTTL))
}

// sweepOlder removes the files in dir last changed before cutoff.
func sweepOlder(dir string, cutoff time.Time) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if info, err := e.Info(); err == nil && info.ModTime().Before(cutoff) {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

// ProcTable reads the process table, to find the agent process a hook runs
// under.
type ProcTable interface {
	Comm(pid int) (string, error)
	Parent(pid int) (int, error)
}

// agentComm is the agent's process name.
const agentComm = "claude"

// stampPID picks the pid the stamp is keyed by. A hook configured in exec
// form is started by the agent directly, so its parent is the agent. A
// shell-form hook has a shell in between, so walk up to the first agent
// ancestor. With none (or no readable process table) it is the parent.
func stampPID(ppid int, proc ProcTable) int {
	pid := ppid
	for i := 0; i < 32 && pid > 1; i++ {
		comm, err := proc.Comm(pid)
		if err != nil {
			break
		}
		if comm == agentComm {
			return pid
		}
		next, err := proc.Parent(pid)
		if err != nil || next == pid {
			break
		}
		pid = next
	}
	return ppid
}

// procFS is ProcTable over /proc. Where there is no /proc every read fails
// and the stamp falls back to the parent pid.
type procFS struct{}

func (procFS) Comm(pid int) (string, error) {
	b, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "comm")) // #nosec G304 -- /proc/<pid>/comm
	return strings.TrimSpace(string(b)), err
}

func (procFS) Parent(pid int) (int, error) {
	b, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat")) // #nosec G304 -- /proc/<pid>/stat
	if err != nil {
		return 0, err
	}
	// "pid (comm) state ppid ...": comm may hold spaces and parentheses, so
	// read from the last ')'.
	s := string(b)
	fields := strings.Fields(s[strings.LastIndexByte(s, ')')+1:])
	if len(fields) < 2 {
		return 0, fmt.Errorf("unexpected /proc/%d/stat", pid)
	}
	return strconv.Atoi(fields[1])
}

// marshalJSON encodes v on one line without HTML escaping, so a redacted
// result differs from the original only where it was redacted.
func marshalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}
