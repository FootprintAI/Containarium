package guardrailhook

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/footprintai/containarium/internal/guardrail"
	"github.com/footprintai/containarium/internal/guardrail/unitid"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Designated source units. An engine may name a span of source code as
// designated by returning a SECRET finding whose type is
// "DESIGNATED_METHOD_BODY:<symbol label>" (the convention on
// GuardrailFinding.type). The hook's part is to:
//
//   - send the path a result came from, in the unit ids (<index>:<path>);
//   - mint the marker from the symbol label alone, so the same symbol has
//     the same marker whatever text it was found in (a whole file, a
//     fragment, a shell command's output) and on every read;
//   - remember, per session, the paths whose whole-file result held a
//     designated finding, send each such path as a reference unit
//     ("ref:<path>") with the file's text so the engine can judge a
//     fragment of it, and deny a tool that edits or writes that path.
//
// The hook detects nothing and parses no source: what is designated is the
// engine's answer.

// designatedMarkerType is the marker type of a designated method body.
const designatedMarkerType = "DESIGNATED_METHOD_BODY"

// maxReferenceBytes is the largest file sent as a reference unit. A larger
// designated file is not scanned (fail closed), never sent in part.
const maxReferenceBytes = 1 << 20

// maxContextBytes is the most the manifest and the reference units of one
// request may add together. The manifest counts too, so two files at the
// per-file limit never both fit; a file is left out when it does not fit beside
// the ones before it in sort order. It stays under gRPC's 4 MiB receive limit
// with room for the units of the result itself. A file that does not fit is
// left out of that scan only: it is tried again on the next scan and used again
// once it fits (the file got smaller, or the files before it did). Learned
// paths are not removed within a session, so they all keep counting; a new
// session starts with none, but re-learns a file over the per-file limit at its
// first whole read, and it is left out again. A scan that needs a file left out
// is not sent in part: it is not scanned.
const maxContextBytes = 2 << 20

const designatedDir = "designated-paths"

// isDesignatedType reports whether a finding type is a designated one.
func isDesignatedType(typ string) bool {
	t, _ := unitid.SplitType(typ)
	return t == designatedMarkerType
}

// markerToken is the placeholder for a span. A type that carries a label
// ("TYPE:<label>") has its id derived from the type and the label only, so
// the same symbol gets the same marker whatever text the span was cut from;
// any other type is keyed by its value as before.
func markerToken(key []byte, kind pb.GuardrailKind, typ, value string) string {
	t, label := unitid.SplitType(typ)
	if label == "" {
		return guardrail.Token(key, kind, typ, value)
	}
	return guardrail.Token(key, kind, t, "\x00label\x00"+label)
}

// resultPath returns the file a tool result came from, when the tool's input
// names it, and whether the result is the whole file. Only Read names one.
func resultPath(tool string, input json.RawMessage) (path string, whole bool) {
	if tool != "Read" {
		return "", false
	}
	fields, err := toolInputFields(input)
	if err != nil {
		return "", false
	}
	p, ok := stringField(fields, "file_path")
	if !ok || p == "" {
		return "", false
	}
	for _, f := range []string{"offset", "limit"} {
		if raw, present := fields[f]; present && string(raw) != "null" {
			return p, false
		}
	}
	return p, true
}

// absPath resolves p against the call's working directory.
func (c *call) absPath(p string) string {
	if !filepath.IsAbs(p) && c.in.CWD != "" {
		p = filepath.Join(c.in.CWD, p)
	}
	return filepath.Clean(p)
}

// pathKey is the form a path is stored and compared in: absolute, cleaned,
// with every symlink resolved, the file's own included. A file that does not
// exist (yet) is keyed by its resolved directory and its name.
func (c *call) pathKey(p string) string {
	abs := c.absPath(p)
	if full, err := filepath.EvalSymlinks(abs); err == nil {
		return full
	}
	if dir, err := filepath.EvalSymlinks(filepath.Dir(abs)); err == nil {
		return filepath.Join(dir, filepath.Base(abs))
	}
	return abs
}

func (s *state) designatedPath(session string) string {
	sum := sha256.Sum256([]byte(session))
	return filepath.Join(s.dir, designatedDir, hex.EncodeToString(sum[:16]))
}

// learnDesignated records that path holds designated code in session.
func (s *state) learnDesignated(session, key string) error {
	p := s.designatedPath(session)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 -- a hash under the state directory
	if err != nil {
		return err
	}
	_, werr := f.WriteString(key + "\n")
	if cerr := f.Close(); werr != nil || cerr != nil {
		return errors.Join(werr, cerr)
	}
	return nil
}

// isDesignated reports whether key was learned in session. A store that
// exists and cannot be read is an error, never "no".
func (s *state) isDesignated(session, key string) (bool, error) {
	f, err := os.Open(s.designatedPath(session)) // #nosec G304 -- a hash under the state directory
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		if sc.Text() == key {
			return true, nil
		}
	}
	return false, sc.Err()
}

// learnedDesignated returns the paths learned to be designated in session,
// sorted, once each. A store that exists and cannot be read is an error.
func (s *state) learnedDesignated(session string) ([]string, error) {
	f, err := os.Open(s.designatedPath(session)) // #nosec G304 -- a hash under the state directory
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	seen := map[string]bool{}
	var paths []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		if p := sc.Text(); p != "" && !seen[p] {
			seen[p] = true
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	return paths, sc.Err()
}

// manifestName is the name of the path-manifest unit ("manifest:paths").
const manifestName = "paths"

// unavailablePath is a learned path whose file could not be sent as a
// reference unit in this request, and why.
type unavailablePath struct {
	path  string
	cause string
	// restorable is true when the file could not be read, which restoring it
	// fixes; false when it is over a size limit, which it does not.
	restorable bool
}

// designatedContext returns the context units for a request: the path
// manifest (every learned path, one per line, no file text) and a reference
// unit with the text of each file that can be sent. None when nothing was
// learned. A file that cannot be read, is over the per-file limit, or does
// not fit in maxContextBytes beside the others is returned as unavailable,
// not sent in part; it is tried again on the next scan. An error only when
// the record of learned paths cannot be read.
func (c *call) designatedContext() ([]*pb.GuardrailTextUnit, []unavailablePath, error) {
	paths, err := c.state.learnedDesignated(c.in.SessionID)
	if err != nil {
		return nil, nil, fmt.Errorf("the record of designated source files could not be read: %w", err)
	}
	if len(paths) == 0 {
		return nil, nil, nil
	}
	manifest := strings.Join(paths, "\n")
	total := len(manifest)
	units := []*pb.GuardrailTextUnit{{UnitId: unitid.BuildManifest(manifestName), Text: manifest}}
	var missing []unavailablePath
	for _, p := range paths {
		text, err := c.referenceText(p)
		if err != nil {
			missing = append(missing, unavailablePath{p, err.Error(), !errors.Is(err, errReferenceTooLarge)})
			continue
		}
		if total+len(text) > maxContextBytes {
			missing = append(missing, unavailablePath{p, "", false})
			continue
		}
		total += len(text)
		units = append(units, &pb.GuardrailTextUnit{UnitId: unitid.BuildReference(p), Text: text})
	}
	return units, missing, nil
}

// unavailableFor returns a message when this scan needs a file that could not
// be sent as context, "" when it does not. A scan needs it when it is a read
// of that path, or when the call's input or the result's text names the file:
// by its base name (a grep line, a diff header, a compiler error, a command
// line or a path argument), or by a symlink whose name resolves to it (the
// learned path is the resolved one, so the link's own name is not the base
// name). A fragment that names the file nowhere cannot be matched without the
// file, and is not caught here: the manifest still goes along for the engine.
func (c *call) unavailableFor(missing []unavailablePath, scanPath string, input, texts []string) string {
	if len(missing) == 0 {
		return ""
	}
	var links map[string]bool
	for _, m := range missing {
		hit := scanPath != "" && scanPath == m.path
		base := filepath.Base(m.path)
		for _, group := range [][]string{input, texts} {
			for _, t := range group {
				if hit {
					break
				}
				hit = strings.Contains(t, base)
			}
		}
		if !hit {
			if links == nil {
				links = c.resolvedNames(input, texts)
			}
			hit = links[m.path]
		}
		if hit {
			if !m.restorable {
				why := m.cause
				if why == "" {
					why = fmt.Sprintf("the designated-file context is over its %d MiB limit", maxContextBytes>>20)
				}
				return fmt.Sprintf("the designated source file %s could not be used as context (%s), so text that reads or names it was not scanned and was withheld; start a new session", m.path, why)
			}
			return fmt.Sprintf("the designated source file %s could not be used as context (%s), so text that reads or names it was not scanned and was withheld; restore the file at that path, or start a new session (the path is tried again on the next scan)", m.path, m.cause)
		}
	}
	return ""
}

// maxResolvedNames bounds how many distinct names of one scan are resolved
// through the file system (one lstat walk each). Names past it are not
// resolved: a symlink named only there is not matched.
const maxResolvedNames = 512

// maxLinkHops bounds the links followed for one name, so a loop ends.
const maxLinkHops = 40

// resolveLink returns the key (the form learned paths are stored in) of what
// the symlink at abs points to, following a chain of links one hop at a time.
// A link whose final target does not exist (deleted) is keyed by its resolved
// directory and its name, as pathKey keys a file that does not exist. false
// when the chain loops, or runs past maxLinkHops, or cannot be read.
func resolveLink(abs string) (string, bool) {
	p := abs
	for i := 0; i < maxLinkHops; i++ {
		fi, err := os.Lstat(p)
		switch {
		case err == nil && fi.Mode()&os.ModeSymlink != 0:
			t, err := os.Readlink(p)
			if err != nil {
				return "", false
			}
			if !filepath.IsAbs(t) {
				t = filepath.Join(filepath.Dir(p), t)
			}
			p = filepath.Clean(t)
		case err == nil:
			full, err := filepath.EvalSymlinks(p)
			return full, err == nil
		case errors.Is(err, os.ErrNotExist):
			dir, err := filepath.EvalSymlinks(filepath.Dir(p))
			if err != nil {
				return "", false
			}
			return filepath.Join(dir, filepath.Base(p)), true
		default:
			return "", false
		}
	}
	return "", false
}

// resolvedNames returns the resolved path of every name in the call's input
// and in the texts that is a symlink. A name is a run of text without white
// space, quotes or ":=,;()<>|&" around it. Every word of the input counts (a
// link may be named "current"); of a result only the words that look like a
// path, holding a "." or a "/".
func (c *call) resolvedNames(input, texts []string) map[string]bool {
	out := map[string]bool{}
	seen := map[string]bool{}
	resolve := func(word string, anyWord bool) {
		if word == "" || len(word) > 1024 || len(seen) >= maxResolvedNames || seen[word] {
			return
		}
		if !anyWord && !strings.ContainsAny(word, "./") {
			return
		}
		seen[word] = true
		abs := c.absPath(word)
		if fi, err := os.Lstat(abs); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			return
		}
		if full, ok := resolveLink(abs); ok {
			out[full] = true
		}
	}
	split := func(r rune) bool {
		switch r {
		case ' ', '\t', '\n', '\r', '"', '\'', '`', ':', '=', ',', ';', '(', ')', '<', '>', '|', '&':
			return true
		}
		return false
	}
	for _, t := range input {
		for _, w := range strings.FieldsFunc(t, split) {
			resolve(w, true)
		}
	}
	for _, t := range texts {
		for _, w := range strings.FieldsFunc(t, split) {
			resolve(w, false)
		}
	}
	return out
}

// errReferenceTooLarge is a designated file over the per-file limit.
var errReferenceTooLarge = errors.New("the designated file is over the per-file reference limit")

// referenceText reads the designated file sent as a reference unit.
func (c *call) referenceText(path string) (string, error) {
	b, err := c.h.cfg.ReadFile(c.absPath(path))
	if err != nil {
		return "", fmt.Errorf("the designated file could not be read as a reference: %w", err)
	}
	if len(b) > maxReferenceBytes {
		return "", fmt.Errorf("%w (%d bytes)", errReferenceTooLarge, maxReferenceBytes)
	}
	return string(b), nil
}

// designatedWriteDenial returns a denial reason when a file tool call
// targets a path learned to be designated, "" when it does not. A store that
// cannot be read denies.
func (c *call) designatedWriteDenial(tool string, fields map[string]json.RawMessage) (reason, detail string) {
	if tool != "Edit" && tool != "Write" && tool != "NotebookEdit" {
		return "", ""
	}
	for _, name := range fileTools[tool].paths {
		p, ok := stringField(fields, name)
		if !ok || strings.TrimSpace(p) == "" {
			continue
		}
		hit, err := c.state.isDesignated(c.in.SessionID, c.pathKey(p))
		if err != nil {
			return "the record of designated source files could not be read, so this call was not run.", "designated path record unreadable"
		}
		if hit {
			return "this path holds designated source code, which is not available to this session in full, so it cannot be edited or written from here. Nothing was written. Use the redacted view of the file.", "designated path write denied"
		}
	}
	return "", ""
}
