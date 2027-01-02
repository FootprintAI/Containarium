package guardrailhook

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/guardrail/guardrailtest"
	"github.com/footprintai/containarium/internal/guardrail/unitid"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

var designatedMarkRE = regexp.MustCompile(`\[\[DESIGNATED_METHOD_BODY:[0-9a-f]{12}\]\]`)

func designatedEngine(marks ...guardrailtest.Mark) *guardrailtest.Engine {
	return &guardrailtest.Engine{Marks: marks}
}

func designatedMark(literal, label string) guardrailtest.Mark {
	return guardrailtest.Mark{Literal: literal, Kind: pb.GuardrailKind_GUARDRAIL_KIND_SECRET, Type: "DESIGNATED_METHOD_BODY:" + label}
}

func readIn(session, path, extra, content string) string {
	return `{"session_id":` + q(session) + `,"cwd":"/w","hook_event_name":"PostToolUse","tool_name":"Read","tool_use_id":"t1","tool_input":{"file_path":` + q(path) + extra +
		`},"tool_response":{"type":"text","file":{"content":` + q(content) + `}}}`
}

func redactedContent(t *testing.T, out hookOutput) string {
	t.Helper()
	if out.HookSpecificOutput == nil {
		t.Fatal("no replacement output")
	}
	return string(out.HookSpecificOutput.UpdatedToolOutput)
}

func designatedMarker(t *testing.T, s string) string {
	t.Helper()
	m := designatedMarkRE.FindString(s)
	if m == "" {
		t.Fatalf("no designated marker in %s", s)
	}
	return m
}

// The marker is the same for one symbol on a whole-file read, a fragment, a
// repeated read and a different tool (no path); different symbols differ.
func TestDesignatedMarker_StableAcrossReadsAndSymbols(t *testing.T) {
	h, _ := newHandler(t, func(c *Config) {
		c.Engine = designatedEngine(designatedMark("BODY-FOO", "Foo.run:fn"), designatedMark("BODY-BAR", "Bar.run"))
		c.ReadFile = func(string) ([]byte, error) { return []byte("class Foo { BODY-FOO }"), nil }
	})
	whole := designatedMarker(t, redactedContent(t, fire(t, h, evPost, readIn("s1", "/w/Foo.java", "", "class Foo { BODY-FOO }"))))
	again := designatedMarker(t, redactedContent(t, fire(t, h, evPost, readIn("s1", "/w/Foo.java", "", "class Foo { BODY-FOO }"))))
	frag := designatedMarker(t, redactedContent(t, fire(t, h, evPost, readIn("s1", "/w/Foo.java", `,"offset":3,"limit":5`, "BODY-FOO"))))
	for _, tool := range []string{"Bash", "Grep"} {
		in := `{"session_id":"s1","hook_event_name":"PostToolUse","tool_name":` + q(tool) + `,"tool_use_id":"t2","tool_input":{"command":"cat Foo.java"},"tool_response":{"stdout":"x BODY-FOO y"}}`
		if got := designatedMarker(t, redactedContent(t, fire(t, h, evPost, in))); got != whole {
			t.Errorf("%s marker %s, want %s", tool, got, whole)
		}
	}
	if whole != again || whole != frag {
		t.Errorf("markers differ: whole %s again %s fragment %s", whole, again, frag)
	}
	if other := designatedMarker(t, redactedContent(t, fire(t, h, evPost, readIn("s1", "/w/Bar.java", "", "BODY-BAR")))); other == whole {
		t.Errorf("different symbols share marker %s", whole)
	}
}

// The hook sends <index>:<path> for a Read, bare indexes without a path, and
// reference units only for paths learned to be designated.
func TestDesignated_UnitIDsAndReferenceUnits(t *testing.T) {
	eng := designatedEngine(designatedMark("BODY-FOO", "Foo.run"))
	h, _ := newHandler(t, func(c *Config) {
		c.Engine = eng
		c.ReadFile = func(p string) ([]byte, error) { return []byte("whole " + p), nil }
	})
	ids := func() []string {
		var out []string
		for _, u := range eng.LastRequest().GetUnits() {
			out = append(out, u.GetUnitId())
		}
		return out
	}
	hasRef := func() bool { return strings.Contains(strings.Join(ids(), " "), "ref:") }

	fire(t, h, evPost, readIn("s1", "/w/Plain.java", "", "nothing here"))
	if got := ids(); len(got) == 0 || !strings.HasPrefix(got[0], "0:/w/Plain.java") || hasRef() {
		t.Fatalf("ids = %v, want path ids and no reference unit", got)
	}
	// A fragment read with no designated finding does not teach the path.
	fire(t, h, evPost, readIn("s1", "/w/Foo.java", `,"limit":2`, "nothing"))
	fire(t, h, evPost, readIn("s1", "/w/Foo.java", `,"limit":2`, "more"))
	if hasRef() {
		t.Fatalf("a fragment without a finding taught the path: %v", ids())
	}
	// A designated finding in any read does, a fragment included.
	fire(t, h, evPost, readIn("s1", "/w/Foo.java", `,"limit":2`, "BODY-FOO"))
	fire(t, h, evPost, readIn("s1", "/w/Foo.java", `,"limit":2`, "more"))
	if !hasRef() {
		t.Fatalf("ids = %v, want a ref:/w/Foo.java unit", ids())
	}
	var refText string
	for _, u := range eng.LastRequest().GetUnits() {
		if u.GetUnitId() == "ref:/w/Foo.java" {
			refText = u.GetText()
		}
	}
	if refText != "whole /w/Foo.java" {
		t.Errorf("reference text = %q", refText)
	}
	// No path (a shell result): the indexed units have bare ids, and the
	// learned path still goes along as context so a fragment can be matched.
	fire(t, h, evPost, `{"session_id":"s1","hook_event_name":"PostToolUse","tool_name":"Bash","tool_use_id":"t3","tool_input":{"command":"ls"},"tool_response":{"stdout":"x"}}`)
	if got := ids(); !hasRef() || strings.Contains(got[0], ":") {
		t.Errorf("shell result ids = %v, want bare indexes and the reference unit", got)
	}
	fire(t, h, evPost, readIn("s2", "/w/Foo.java", "", "x"))
	if hasRef() {
		t.Errorf("another session got a reference unit: %v", ids())
	}
}

// A designated file that cannot be sent as a reference is not scanned, and
// the result is withheld rather than passed.
func TestDesignated_ReferenceUnavailableFailsClosed(t *testing.T) {
	h, _ := newHandler(t, func(c *Config) {
		c.Engine = designatedEngine(designatedMark("BODY-FOO", "Foo.run"))
		c.ReadFile = func(string) ([]byte, error) { return nil, errors.New("gone") }
	})
	fire(t, h, evPost, readIn("s1", "/w/Foo.java", "", "BODY-FOO"))
	out := fire(t, h, evPost, readIn("s1", "/w/Foo.java", `,"limit":2`, "BODY-FOO tail"))
	got := redactedContent(t, out)
	if strings.Contains(got, "BODY-FOO") || !strings.Contains(got, withheldNoticeText) {
		t.Fatalf("result = %s, want it withheld", got)
	}
}

// Edit, Write and NotebookEdit are denied on a learned path and only there.
func TestDesignated_WriteToolsDeniedOnLearnedPath(t *testing.T) {
	h, _ := newHandler(t, func(c *Config) { c.Engine = designatedEngine(designatedMark("BODY-FOO", "Foo.run")) })
	pre := func(session, tool, field, path string) hookOutput {
		return fire(t, h, evPre, preInputIn(session, tool, `{`+q(field)+`:`+q(path)+`}`))
	}
	if isDeny(pre("s1", "Write", "file_path", "/w/Foo.java")) {
		t.Fatal("denied before the path was learned")
	}
	fire(t, h, evPost, readIn("s1", "/w/Foo.java", "", "BODY-FOO"))
	for _, tc := range []struct{ tool, field string }{{"Edit", "file_path"}, {"Write", "file_path"}, {"NotebookEdit", "notebook_path"}} {
		if !isDeny(pre("s1", tc.tool, tc.field, "/w/Foo.java")) {
			t.Errorf("%s on the designated path was not denied", tc.tool)
		}
		if !isDeny(pre("s1", tc.tool, tc.field, "/w/../w/./Foo.java")) {
			t.Errorf("%s on an unclean spelling of the path was not denied", tc.tool)
		}
		if isDeny(pre("s1", tc.tool, tc.field, "/w/Other.java")) {
			t.Errorf("%s on another path was denied", tc.tool)
		}
		if isDeny(pre("s2", tc.tool, tc.field, "/w/Foo.java")) {
			t.Errorf("%s in another session was denied", tc.tool)
		}
	}
	if isDeny(pre("s1", "Read", "file_path", "/w/Foo.java")) {
		t.Error("Read was denied")
	}
}

// An unreadable record blocks writes and scans even when no path is named.
func TestDesignated_StateFailuresFailClosed(t *testing.T) {
	eng := designatedEngine(designatedMark("BODY-FOO", "Foo.run"))
	h, dir := newHandler(t, func(c *Config) { c.Engine = eng })
	fire(t, h, evPost, readIn("s1", "/w/Foo.java", "", "BODY-FOO"))
	entries, _ := os.ReadDir(dir + "/" + designatedDir)
	if len(entries) != 1 {
		t.Fatalf("designated record files = %d", len(entries))
	}
	// Replace the record with a directory: it exists and cannot be read.
	p := dir + "/" + designatedDir + "/" + entries[0].Name()
	if err := os.Remove(p); err != nil || os.Mkdir(p, 0o700) != nil {
		t.Fatal("setup")
	}
	if !isDeny(fire(t, h, evPre, preInputIn("s1", "Write", `{"file_path":"/w/Any.java"}`))) {
		t.Error("write not denied with an unreadable record")
	}
	out := fire(t, h, evPost, readIn("s1", "/w/Foo.java", `,"limit":2`, "BODY-FOO tail"))
	if got := redactedContent(t, out); strings.Contains(got, "BODY-FOO") || !strings.Contains(got, withheldNoticeText) {
		t.Errorf("result = %s, want it withheld", got)
	}

	before := eng.Calls()
	_, err := h.Handle(context.Background(), evPrompt, []byte(promptIn("s1", "fix the build please")))
	if err == nil || !strings.Contains(err.Error(), "record of designated source files could not be read") {
		t.Errorf("unrelated prompt error = %v, want unreadable designated source record", err)
	}
	in := `{"session_id":"s1","hook_event_name":"PostToolUse","tool_name":"Bash","tool_use_id":"t2","tool_input":{"command":"echo ready"},"tool_response":{"stdout":"ready"}}`
	if got := redactedContent(t, fire(t, h, evPost, in)); strings.Contains(got, "ready") || !strings.Contains(got, withheldNoticeText) {
		t.Errorf("pathless result = %s, want it withheld", got)
	}
	if got := eng.Calls(); got != before {
		t.Errorf("engine calls = %d, want %d: neither scan should reach the engine", got, before)
	}
}

// A symlink to a file is the same file: a path learned by one name is denied
// by the other, in both directions, on real files.
func TestDesignated_WriteDenialFollowsFileSymlinks(t *testing.T) {
	root := t.TempDir()
	realFile := filepath.Join(root, "Foo.java")
	if err := os.WriteFile(realFile, []byte("class Foo {}"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "Link.java")
	if err := os.Symlink(realFile, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	dirLink := filepath.Join(t.TempDir(), "dirlink")
	if err := os.Symlink(root, dirLink); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(root, "Other.java")
	if err := os.WriteFile(other, []byte("class Other {}"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, learn, write string }{
		{"learned by real name, written through file symlink", realFile, link},
		{"learned through file symlink, written by real name", link, realFile},
		{"learned by real name, written through directory symlink", realFile, filepath.Join(dirLink, "Foo.java")},
		{"learned through directory symlink, written by real name", filepath.Join(dirLink, "Foo.java"), realFile},
		{"learned through file symlink, written through directory symlink", link, filepath.Join(dirLink, "Foo.java")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := newHandler(t, func(c *Config) { c.Engine = designatedEngine(designatedMark("BODY-FOO", "Foo.run")) })
			fire(t, h, evPost, readIn("s1", tc.learn, "", "BODY-FOO"))
			in := preInputIn("s1", "Write", `{"file_path":`+q(tc.write)+`}`)
			if !isDeny(fire(t, h, evPre, in)) {
				t.Errorf("write to %s was not denied after learning %s", tc.write, tc.learn)
			}
			if isDeny(fire(t, h, evPre, preInputIn("s1", "Write", `{"file_path":`+q(other)+`}`))) {
				t.Error("an unrelated file was denied")
			}
		})
	}
}

// A file that does not exist yet is keyed by its resolved directory, so a
// write through a directory symlink still matches.
func TestDesignated_NewFileKeyedByResolvedDirectory(t *testing.T) {
	root := t.TempDir()
	dirLink := filepath.Join(t.TempDir(), "dirlink")
	if err := os.Symlink(root, dirLink); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	h, _ := newHandler(t, func(c *Config) { c.Engine = designatedEngine(designatedMark("BODY-FOO", "Foo.run")) })
	fire(t, h, evPost, readIn("s1", filepath.Join(root, "Gone.java"), "", "BODY-FOO"))
	if !isDeny(fire(t, h, evPre, preInputIn("s1", "Write", `{"file_path":`+q(filepath.Join(dirLink, "Gone.java"))+`}`))) {
		t.Error("write through a directory symlink to a not-yet-existing file was not denied")
	}
}

// The deny reason is agent-facing: it says the path is designated and points
// at the redacted view, and does not list ways around the check (the known
// limit is stated for operators in the architecture doc and changelog).
func TestDesignated_DenyReasonDoesNotListBypasses(t *testing.T) {
	h, _ := newHandler(t, func(c *Config) { c.Engine = designatedEngine(designatedMark("BODY-FOO", "Foo.run")) })
	fire(t, h, evPost, readIn("s1", "/w/Foo.java", "", "BODY-FOO"))
	out := fire(t, h, evPre, preInputIn("s1", "Edit", `{"file_path":"/w/Foo.java"}`))
	if !isDeny(out) {
		t.Fatal("not denied")
	}
	reason := out.HookSpecificOutput.PermissionDecisionReason
	for _, want := range []string{"designated source", "Nothing was written", "redacted"} {
		if !strings.Contains(reason, want) {
			t.Errorf("deny reason %q lacks %q", reason, want)
		}
	}
	for _, bad := range []string{"shell", "sed", "tee", "redirect", "hard link"} {
		if strings.Contains(strings.ToLower(reason), bad) {
			t.Errorf("deny reason %q mentions %q", reason, bad)
		}
	}
}

// A fragment read through the other name of a learned file (symlink vs real
// name) gets its reference unit, in both directions.
func TestDesignated_FragmentReadThroughOtherNameGetsReference(t *testing.T) {
	root := t.TempDir()
	realFile := filepath.Join(root, "Foo.java")
	if err := os.WriteFile(realFile, []byte("class Foo {}"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "Link.java")
	if err := os.Symlink(realFile, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	for _, tc := range []struct{ name, learn, frag string }{
		{"learned by real name, fragment through symlink", realFile, link},
		{"learned through symlink, fragment by real name", link, realFile},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eng := designatedEngine(designatedMark("BODY-FOO", "Foo.run"))
			h, _ := newHandler(t, func(c *Config) {
				c.Engine = eng
				c.ReadFile = func(p string) ([]byte, error) { return []byte("whole " + p), nil }
			})
			fire(t, h, evPost, readIn("s1", tc.learn, "", "BODY-FOO"))
			fire(t, h, evPost, readIn("s1", tc.frag, `,"limit":2`, "more"))
			for _, u := range eng.LastRequest().GetUnits() {
				if strings.HasPrefix(u.GetUnitId(), "ref:") {
					return
				}
			}
			t.Errorf("fragment read of %s after learning %s got no ref: unit", tc.frag, tc.learn)
		})
	}
}

// However a Read names a file, the indexed unit carries the same path as the
// file's reference unit, so an engine can join the two (#4454).
func TestDesignated_IndexedUnitPathMatchesReference(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "Foo.java")
	if err := os.WriteFile(file, []byte("class Foo { BODY-FOO }"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(file, filepath.Join(root, "Link.java")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	for _, tc := range []struct{ name, read string }{
		{"absolute", file},
		{"relative", "Foo.java"},
		{"relative, not clean", "./sub/../Foo.java"},
		{"symlinked", filepath.Join(root, "Link.java")},
		{"relative symlink", "Link.java"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eng := designatedEngine(designatedMark("BODY-FOO", "Foo.run"))
			h, _ := newHandler(t, func(c *Config) { c.Engine = eng })
			in := strings.Replace(readIn("s1", tc.read, "", "BODY-FOO"), `"cwd":"/w"`, `"cwd":`+q(root), 1)
			fire(t, h, evPost, in) // teaches the path
			fire(t, h, evPost, in)
			indexed, references := 0, 0
			for _, u := range eng.LastRequest().GetUnits() {
				id := u.GetUnitId()
				if unitid.IsManifest(id) {
					continue
				}
				got, isRef := unitid.ParseReference(id)
				if isRef {
					references++
				} else {
					indexed++
					if _, got, err = unitid.Parse(id); err != nil {
						t.Fatal(err)
					}
				}
				if got != file {
					t.Errorf("unit %q has path %q, want %q", id, got, file)
				}
			}
			if indexed == 0 || references != 1 {
				t.Errorf("%d indexed and %d reference units, want some and 1", indexed, references)
			}
		})
	}
}
