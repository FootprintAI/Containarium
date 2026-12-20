package guardrailhook

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// toolIn is a PostToolUse input for a tool call with the given input and a
// string result.
func toolIn(session, cwd, tool, id, input, out string) string {
	return `{"session_id":` + q(session) + `,"cwd":` + q(cwd) + `,"hook_event_name":"PostToolUse","tool_name":` + q(tool) + `,"tool_use_id":` + q(id) +
		`,"tool_input":` + input + `,"tool_response":{"stdout":` + q(out) + `}}`
}

// #4456: while a learned file is unavailable, a scan is withheld when the
// tool's input (the command, or a path argument) names the file, even if its
// result does not. Both ways a file is unavailable.
func TestDesignatedContext_ToolInputNamingTheFileIsWithheld(t *testing.T) {
	inputs := map[string]struct{ tool, input string }{
		"cat command":     {"Bash", `{"command":"cat /w/Foo.java"}`},
		"sed command":     {"Bash", `{"command":"sed -n 1,5p w/Foo.java | head"}`},
		"grep path field": {"Grep", `{"pattern":"run","path":"/w/Foo.java"}`},
	}
	for name, brk := range breakFoo {
		for iname, in := range inputs {
			t.Run(name+"/"+iname, func(t *testing.T) {
				f := newLearned(t)
				brk(f)
				before := f.eng.Calls()
				got := redactedContent(t, fire(t, f.h, evPost, toolIn("s1", "/w", in.tool, "t9", in.input, "void run() { BODY-FOO-FRAG }")))
				if strings.Contains(got, "BODY-FOO-FRAG") || !strings.Contains(got, withheldNoticeText) {
					t.Errorf("result = %s, want it withheld", got)
				}
				if f.eng.Calls() != before {
					t.Errorf("engine calls = %d, want %d: no request for an affected scan", f.eng.Calls(), before)
				}
			})
		}
	}
}

// A call whose input names another file is scanned as usual.
func TestDesignatedContext_ToolInputNamingAnotherFileIsScanned(t *testing.T) {
	for name, brk := range breakFoo {
		t.Run(name, func(t *testing.T) {
			f := newLearned(t)
			brk(f)
			before := f.eng.Calls()
			got := redactedContent(t, fire(t, f.h, evPost, toolIn("s1", "/w", "Bash", "t9", `{"command":"cat /w/Other.java"}`, "void run() { BODY-FOO }")))
			if strings.Contains(got, withheldNoticeText) || strings.Contains(got, "BODY-FOO") {
				t.Errorf("result = %s, want it scanned and marked", got)
			}
			if f.eng.Calls() != before+1 {
				t.Errorf("engine calls = %d, want %d", f.eng.Calls(), before+1)
			}
		})
	}
}

// The batch applies the same rule to a result PostToolUse did not scan: an
// unreplaced result of a call whose input names the file stops the turn,
// with no engine request.
func TestDesignatedContext_BatchStopsUnscannedResultOfCallNamingTheFile(t *testing.T) {
	for name, brk := range breakFoo {
		t.Run(name, func(t *testing.T) {
			f := newLearned(t)
			brk(f)
			before := f.eng.Calls()
			batch := `{"session_id":"s1","cwd":"/w","hook_event_name":"PostToolBatch","tool_calls":[{"tool_name":"Bash","tool_input":{"command":"cat /w/Foo.java"},"tool_use_id":"tx","tool_response":{"stdout":"void run() { BODY-FOO-FRAG }"}}]}`
			if out := fire(t, f.h, evBatch, batch); out.Decision != decisionBlock {
				t.Errorf("the batch let an unscanned result of cat Foo.java through: %+v", out)
			}
			if f.eng.Calls() != before {
				t.Errorf("engine calls = %d, want %d", f.eng.Calls(), before)
			}
		})
	}
}

// symlinkFixture learns a real file Foo.java in a temp directory that also
// holds a symlink to it, link.java, and a symlink named without a dot,
// current. The stored key is the resolved name, so a result or a command
// that names the file by a link has the link's name, not the file's.
type symlinkFixture struct {
	*learnedFixture
	dir, target string
}

func newSymlinkFixture(t *testing.T) *symlinkFixture {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "Foo.java")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, l := range []string{"link.java", "current"} {
		if err := os.Symlink(target, filepath.Join(dir, l)); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
	}
	bar := filepath.Join(dir, "Bar.java")
	if err := os.WriteFile(bar, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &learnedFixture{eng: designatedEngine(designatedMark("BODY-FOO", "Foo.run"), designatedMark("BODY-BAR", "Bar.run"))}
	f.read = func(p string) ([]byte, error) { return []byte("whole " + p), nil }
	f.h, _ = newHandler(t, func(c *Config) {
		c.Engine = f.eng
		c.ReadFile = func(p string) ([]byte, error) { return f.read(p) }
	})
	read := `{"session_id":"s1","cwd":` + q(dir) + `,"hook_event_name":"PostToolUse","tool_name":"Read","tool_use_id":"t1","tool_input":{"file_path":` + q(target) +
		`},"tool_response":{"type":"text","file":{"content":"BODY-FOO"}}}`
	fire(t, f.h, evPost, read)
	fire(t, f.h, evPost, strings.ReplaceAll(strings.ReplaceAll(read, target, bar), "BODY-FOO", "BODY-BAR"))
	return &symlinkFixture{learnedFixture: f, dir: dir, target: target}
}

// #4456: a symlink name that resolves to the unavailable file names it: in
// the tool input, or in the result.
func TestDesignatedContext_SymlinkNameResolvingToTheFileIsWithheld(t *testing.T) {
	cases := map[string]struct{ input, out string }{
		"input names link":          {`{"command":"cat link.java"}`, "void run() { BODY-FOO-FRAG }"},
		"input names bare link":     {`{"command":"cat current"}`, "void run() { BODY-FOO-FRAG }"},
		"result names link":         {`{"command":"grep -rn run ."}`, "link.java:3: void run() { BODY-FOO-FRAG }"},
		"result names relative dot": {`{"command":"grep -rn run ."}`, "./link.java:3: void run() { BODY-FOO-FRAG }"},
	}
	breaks := map[string]func(f *symlinkFixture){
		// The target is really removed, so the links dangle.
		"file deleted": func(f *symlinkFixture) {
			if err := os.Remove(f.target); err != nil {
				t.Fatal(err)
			}
			f.read = func(string) ([]byte, error) { return nil, os.ErrNotExist }
		},
		"over limit": func(f *symlinkFixture) {
			f.read = func(string) ([]byte, error) { return []byte(strings.Repeat("x", maxReferenceBytes+1)), nil }
		},
		// Bar.java sorts first and takes the budget; Foo.java does not fit.
		"over budget": func(f *symlinkFixture) {
			f.read = func(string) ([]byte, error) { return []byte(strings.Repeat("x", maxReferenceBytes)), nil }
		},
	}
	for bname, brk := range breaks {
		for cname, c := range cases {
			t.Run(bname+"/"+cname, func(t *testing.T) {
				f := newSymlinkFixture(t)
				brk(f)
				before := f.eng.Calls()
				got := redactedContent(t, fire(t, f.h, evPost, toolIn("s1", f.dir, "Bash", "t9", c.input, c.out)))
				if strings.Contains(got, "BODY-FOO-FRAG") || !strings.Contains(got, withheldNoticeText) {
					t.Errorf("result = %s, want it withheld", got)
				}
				if f.eng.Calls() != before {
					t.Errorf("engine calls = %d, want %d: no request for an affected scan", f.eng.Calls(), before)
				}
			})
		}
	}
}

// A symlink that resolves to some other file does not name the unavailable one.
func TestDesignatedContext_SymlinkToAnotherFileIsScanned(t *testing.T) {
	f := newSymlinkFixture(t)
	other := filepath.Join(f.dir, "Other.java")
	if err := os.WriteFile(other, []byte("y"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, filepath.Join(f.dir, "otherlink.java")); err != nil {
		t.Skip(err)
	}
	f.read = func(string) ([]byte, error) { return nil, os.ErrNotExist }
	before := f.eng.Calls()
	got := redactedContent(t, fire(t, f.h, evPost, toolIn("s1", f.dir, "Bash", "t9", `{"command":"cat otherlink.java"}`, "otherlink.java:1: BODY-FOO")))
	if strings.Contains(got, withheldNoticeText) || f.eng.Calls() != before+1 {
		t.Errorf("result = %s, engine calls = %d, want it scanned (%d)", got, f.eng.Calls(), before+1)
	}
}

// A loop of links ends and names nothing.
func TestResolveLink_LoopEnds(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	if err := os.Symlink(b, a); err != nil {
		t.Skip(err)
	}
	if err := os.Symlink(a, b); err != nil {
		t.Fatal(err)
	}
	if got, ok := resolveLink(a); ok {
		t.Errorf("resolveLink of a loop = %q, true, want false", got)
	}
}
