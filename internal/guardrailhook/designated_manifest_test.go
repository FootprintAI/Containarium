package guardrailhook

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/guardrail/guardrailtest"
)

func shellIn(session, id, out string) string {
	return `{"session_id":` + q(session) + `,"hook_event_name":"PostToolUse","tool_name":"Bash","tool_use_id":` + q(id) + `,"tool_input":{"command":"grep -n run ."},"tool_response":{"stdout":` + q(out) + `}}`
}

// unitsOf returns the unit id -> text of the engine's last request.
func unitsOf(eng *guardrailtest.Engine) map[string]string {
	out := map[string]string{}
	for _, u := range eng.LastRequest().GetUnits() {
		out[u.GetUnitId()] = u.GetText()
	}
	return out
}

func learnTwo(t *testing.T, eng *guardrailtest.Engine, mut func(*Config)) *Handler {
	t.Helper()
	h, _ := newHandler(t, func(c *Config) {
		c.Engine = eng
		c.ReadFile = func(p string) ([]byte, error) { return []byte("whole " + p), nil }
		if mut != nil {
			mut(c)
		}
	})
	fire(t, h, evPost, readIn("s1", "/w/Foo.java", "", "BODY-FOO"))
	fire(t, h, evPost, readIn("s1", "/w/Bar.java", "", "BODY-BAR"))
	return h
}

// The hook sends the path manifest: one manifest unit listing the paths the
// session learned to be designated, one per line, paths only. No learned path
// means no manifest, and another session does not see this one's paths.
func TestDesignatedManifest_ListsLearnedPaths(t *testing.T) {
	eng := designatedEngine(designatedMark("BODY-FOO", "Foo.run"), designatedMark("BODY-BAR", "Bar.run"))
	h, _ := newHandler(t, func(c *Config) {
		c.Engine = eng
		c.ReadFile = func(p string) ([]byte, error) { return []byte("whole " + p), nil }
	})
	hasManifest := func() bool {
		for id := range unitsOf(eng) {
			if strings.HasPrefix(id, "manifest:") {
				return true
			}
		}
		return false
	}
	fire(t, h, evPost, shellIn("s1", "t0", "nothing"))
	if hasManifest() {
		t.Fatal("a manifest was sent before any path was learned")
	}
	fire(t, h, evPost, readIn("s1", "/w/Foo.java", "", "BODY-FOO"))
	fire(t, h, evPost, readIn("s1", "/w/Bar.java", "", "BODY-BAR"))
	fire(t, h, evPost, readIn("s1", "/w/Foo.java", "", "BODY-FOO")) // learned twice
	fire(t, h, evPost, shellIn("s1", "t1", "Foo.java:3: BODY-FOO"))
	got, ok := unitsOf(eng)["manifest:paths"]
	if !ok {
		t.Fatalf("units = %v, want manifest:paths", unitsOf(eng))
	}
	if got != "/w/Bar.java\n/w/Foo.java" {
		t.Errorf("manifest text = %q, want the two learned paths, sorted, once each", got)
	}
	fire(t, h, evPost, shellIn("s2", "t2", "x"))
	if hasManifest() {
		t.Error("another session got a manifest")
	}
}

// Every learned path goes along as a reference unit, on a scan that names no
// path (a grep, a diff hunk, a compiler error), so a fragment can be matched.
func TestDesignatedManifest_ReferenceUnitsForEveryLearnedPath(t *testing.T) {
	eng := designatedEngine(designatedMark("BODY-FOO", "Foo.run"), designatedMark("BODY-BAR", "Bar.run"))
	h := learnTwo(t, eng, nil)
	fire(t, h, evPost, shellIn("s1", "t1", "Foo.java:3: BODY-FOO"))
	units := unitsOf(eng)
	for _, p := range []string{"/w/Foo.java", "/w/Bar.java"} {
		if units["ref:"+p] != "whole "+p {
			t.Errorf("ref:%s text = %q, want the file's text", p, units["ref:"+p])
		}
	}
	refs := 0
	for id := range units {
		if strings.HasPrefix(id, "ref:") {
			refs++
		}
	}
	// A read of one learned path sends it once, not twice.
	fire(t, h, evPost, readIn("s1", "/w/Foo.java", `,"limit":2`, "x"))
	n := 0
	for _, u := range eng.LastRequest().GetUnits() {
		if u.GetUnitId() == "ref:/w/Foo.java" {
			n++
		}
	}
	if refs != 2 || n != 1 {
		t.Errorf("reference units = %d, of Foo.java = %d, want 2 and 1", refs, n)
	}
}

func promptIn(session, text string) string {
	return `{"session_id":` + q(session) + `,"hook_event_name":"UserPromptSubmit","prompt":` + q(text) + `}`
}

// learnedFixture learns /w/Foo.java and /w/Bar.java, then lets a test change
// what ReadFile returns for them.
type learnedFixture struct {
	eng  *guardrailtest.Engine
	h    *Handler
	read func(path string) ([]byte, error)
}

func newLearned(t *testing.T) *learnedFixture {
	t.Helper()
	f := &learnedFixture{eng: designatedEngine(designatedMark("BODY-FOO", "Foo.run"), designatedMark("BODY-BAR", "Bar.run"))}
	f.read = func(p string) ([]byte, error) { return []byte("whole " + p), nil }
	f.h, _ = newHandler(t, func(c *Config) {
		c.Engine = f.eng
		c.ReadFile = func(p string) ([]byte, error) { return f.read(p) }
	})
	fire(t, f.h, evPost, readIn("s1", "/w/Foo.java", "", "BODY-FOO"))
	fire(t, f.h, evPost, readIn("s1", "/w/Bar.java", "", "BODY-BAR"))
	return f
}

// breakFoo makes Foo.java unavailable as context in the two ways a learned
// file can be: unreadable, and (with Bar.java) over the shared budget.
var breakFoo = map[string]func(f *learnedFixture){
	"file deleted": func(f *learnedFixture) {
		f.read = func(p string) ([]byte, error) {
			if p == "/w/Foo.java" {
				return nil, errors.New("no such file")
			}
			return []byte("whole " + p), nil
		}
	},
	"over budget": func(f *learnedFixture) {
		f.read = func(p string) ([]byte, error) {
			// Both fit alone; Bar.java (sorted first) takes the budget, so
			// Foo.java does not fit beside it.
			return []byte(strings.Repeat("x", maxReferenceBytes)), nil
		}
	},
}

// B1a: a learned file that cannot be used as context does not stop the
// session. A prompt (a strict scan) and a result that does not name the file
// are scanned as usual, with the context that is available.
func TestDesignatedContext_UnavailableFileDoesNotStopOtherScans(t *testing.T) {
	for name, brk := range breakFoo {
		t.Run(name, func(t *testing.T) {
			f := newLearned(t)
			brk(f)
			before := f.eng.Calls()
			if _, err := f.h.Handle(context.Background(), evPrompt, []byte(promptIn("s1", "fix the build please"))); err != nil {
				t.Fatalf("an unrelated prompt failed: %v", err)
			}
			out := fire(t, f.h, evPost, shellIn("s1", "t1", "unrelated output"))
			if out.HookSpecificOutput != nil && strings.Contains(string(out.HookSpecificOutput.UpdatedToolOutput), withheldNoticeText) {
				t.Errorf("an unrelated result was withheld: %s", out.HookSpecificOutput.UpdatedToolOutput)
			}
			if f.eng.Calls() != before+2 {
				t.Errorf("engine calls = %d, want %d: both scans reach the engine", f.eng.Calls(), before+2)
			}
		})
	}
}

// B2: the scans that need the unavailable file are withheld, and the engine
// is not asked: a read of the file, and a result or prompt that names it.
func TestDesignatedContext_AffectedScansAreWithheldWithoutAnEngineCall(t *testing.T) {
	for name, brk := range breakFoo {
		t.Run(name, func(t *testing.T) {
			f := newLearned(t)
			brk(f)
			before := f.eng.Calls()
			for _, in := range []string{
				readIn("s1", "/w/Foo.java", `,"limit":2`, "BODY-FOO tail"),
				shellIn("s1", "t2", "Foo.java:3: BODY-FOO"),
			} {
				got := redactedContent(t, fire(t, f.h, evPost, in))
				if strings.Contains(got, "BODY-FOO") || !strings.Contains(got, withheldNoticeText) {
					t.Errorf("result = %s, want it withheld", got)
				}
			}
			if _, err := f.h.Handle(context.Background(), evPrompt, []byte(promptIn("s1", "what is in Foo.java?"))); err == nil {
				t.Error("a prompt that names the file was not stopped")
			}
			if f.eng.Calls() != before {
				t.Errorf("engine calls = %d, want %d: no request for an affected scan", f.eng.Calls(), before)
			}
		})
	}
}

// What the user is told names the file and says what to do, and the path is
// tried again on the next scan: restoring the file ends the withholding.
func TestDesignatedContext_MessageNamesFileAndPathIsRetried(t *testing.T) {
	f := newLearned(t)
	breakFoo["file deleted"](f)
	out := fire(t, f.h, evPost, shellIn("s1", "t2", "Foo.java:3: BODY-FOO"))
	ctx := out.HookSpecificOutput.AdditionalContext
	if !strings.Contains(ctx, "/w/Foo.java") || !strings.Contains(ctx, "restore") || strings.Contains(ctx, "BODY-FOO") {
		t.Errorf("message = %q, want it to name /w/Foo.java and say to restore it, with no source text", ctx)
	}
	_, err := f.h.Handle(context.Background(), evPrompt, []byte(promptIn("s1", "what is in Foo.java?")))
	if err == nil || !strings.Contains(err.Error(), "/w/Foo.java") {
		t.Errorf("prompt error = %v, want it to name /w/Foo.java", err)
	}
	f.read = func(p string) ([]byte, error) { return []byte("whole " + p), nil }
	got := redactedContent(t, fire(t, f.h, evPost, shellIn("s1", "t3", "Foo.java:3: BODY-FOO")))
	if strings.Contains(got, withheldNoticeText) || strings.Contains(got, "BODY-FOO") {
		t.Errorf("after the file is back the result = %s, want it scanned and marked", got)
	}
}

// An over-budget context is not fixed by restoring the file: the message says
// the context is over its limit and what to do about it.
func TestDesignatedContext_OverBudgetMessageDoesNotSayRestore(t *testing.T) {
	f := newLearned(t)
	breakFoo["over budget"](f)
	out := fire(t, f.h, evPost, shellIn("s1", "t2", "Foo.java:3: BODY-FOO"))
	msg := out.HookSpecificOutput.AdditionalContext
	if strings.Contains(msg, "restore") || !strings.Contains(msg, "/w/Foo.java") ||
		!strings.Contains(msg, "2 MiB") || !strings.Contains(msg, "start a new session") || strings.Contains(msg, "fewer") {
		t.Errorf("message = %q, want the file, the 2 MiB limit, a new session, and neither restore nor fewer files", msg)
	}
}

// B3: a Read of a learned file that was left out of the context is withheld
// at PostToolUse, and PostToolBatch confirms that replacement (it keeps the
// response's numeric fields) without stopping the turn or holding the
// session: an unrelated prompt goes through afterwards.
func TestDesignatedContext_BatchConfirmsTheWithheldReadWithoutHoldingTheSession(t *testing.T) {
	for name, brk := range breakFoo {
		t.Run(name, func(t *testing.T) {
			f := newLearned(t)
			brk(f)
			real := `{"type":"text","file":{"filePath":"/w/Foo.java","content":` + q("class Foo { BODY-FOO }") + `,"numLines":1,"startLine":1,"totalLines":1}}`
			in := `{"session_id":"s1","cwd":"/w","hook_event_name":"PostToolUse","tool_name":"Read","tool_use_id":"tb1","tool_input":{"file_path":"/w/Foo.java"},"tool_response":` + real + `}`
			post := fire(t, f.h, evPost, in)
			replacement := redactedContent(t, post)
			if strings.Contains(replacement, "BODY-FOO") || !strings.Contains(replacement, withheldNoticeText) {
				t.Fatalf("replacement = %s, want it withheld", replacement)
			}
			batch := `{"session_id":"s1","hook_event_name":"PostToolBatch","tool_calls":[{"tool_name":"Read","tool_input":{"file_path":"/w/Foo.java"},"tool_use_id":"tb1","tool_response":` + replacement + `}]}`
			if out := fire(t, f.h, evBatch, batch); out.Decision != "" {
				t.Fatalf("the batch stopped the turn: %+v", out)
			}
			// A held session refuses a prompt with a block output and no error,
			// so the output is what is checked.
			if out := fire(t, f.h, evPrompt, promptIn("s1", "fix the build please")); out.Decision != "" {
				t.Fatalf("an unrelated prompt was refused after the batch: %+v", out)
			}
		})
	}
}

// A file over the per-file limit is left out for good: the message names it,
// says the limit, and says to start a new session; restoring it does not help.
func TestDesignatedContext_PerFileOverLimitMessage(t *testing.T) {
	f := newLearned(t)
	f.read = func(p string) ([]byte, error) {
		if p == "/w/Foo.java" {
			return []byte(strings.Repeat("x", maxReferenceBytes+1)), nil
		}
		return []byte("whole " + p), nil
	}
	out := fire(t, f.h, evPost, shellIn("s1", "t2", "Foo.java:3: BODY-FOO"))
	msg := out.HookSpecificOutput.AdditionalContext
	if strings.Contains(msg, "restore") || strings.Contains(msg, "fewer") || !strings.Contains(msg, "/w/Foo.java") ||
		!strings.Contains(msg, "1048576") || !strings.Contains(msg, "start a new session") {
		t.Errorf("message = %q, want the file, the per-file limit and a new session, with no restore or fewer files", msg)
	}
}

// batchOfWithheldRead runs a whole-file Read of /w/Foo.java through
// PostToolUse (which withholds it), adds the string beside the notice that
// the agent or another hook might add (when extra is not empty), and fires
// PostToolBatch on that response.
func batchOfWithheldRead(t *testing.T, f *learnedFixture, extra string) hookOutput {
	t.Helper()
	real := `{"type":"text","file":{"filePath":"/w/Foo.java","content":` + q("class Foo { BODY-FOO }") + `,"numLines":1,"startLine":1,"totalLines":1}}`
	in := `{"session_id":"s1","cwd":"/w","hook_event_name":"PostToolUse","tool_name":"Read","tool_use_id":"tb1","tool_input":{"file_path":"/w/Foo.java"},"tool_response":` + real + `}`
	replacement := redactedContent(t, fire(t, f.h, evPost, in))
	if !strings.Contains(replacement, withheldNoticeText) {
		t.Fatalf("replacement = %s, want it withheld", replacement)
	}
	if extra != "" {
		var m map[string]any
		if err := json.Unmarshal([]byte(replacement), &m); err != nil {
			t.Fatalf("replacement is not an object: %v", err)
		}
		m["extra"] = extra
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		replacement = string(b)
	}
	batch := `{"session_id":"s1","hook_event_name":"PostToolBatch","tool_calls":[{"tool_name":"Read","tool_input":{"file_path":"/w/Foo.java"},"tool_use_id":"tb1","tool_response":` + replacement + `}]}`
	return fire(t, f.h, evBatch, batch)
}

// #4467: a remainder beside the notice whose text still names the unavailable
// file is withheld at the batch, with no engine request, as before #4461.
// This is the only thing between such a remainder and the engine for a file
// whose reference unit is absent.
func TestDesignatedContext_BatchRemainderNamingTheFileIsStillWithheld(t *testing.T) {
	for name, brk := range breakFoo {
		t.Run(name, func(t *testing.T) {
			f := newLearned(t)
			brk(f)
			before := f.eng.Calls()
			out := batchOfWithheldRead(t, f, "see Foo.java")
			if out.Decision != decisionBlock {
				t.Errorf("a remainder naming Foo.java did not stop the turn: %+v", out)
			}
			if f.eng.Calls() != before {
				t.Errorf("engine calls = %d, want %d: the remainder is not sent", f.eng.Calls(), before)
			}
		})
	}
}

// #4466: a withheld Read of an unavailable designated file keeps stopping the
// turn at the batch when anything but the notice, numbers, keys and type
// tokens sits beside the notice, whether or not that text names a file. The
// hook's own replacement never holds such text, so it was added by the agent
// or another hook, and a fragment of the file would otherwise be scanned
// without the file's reference unit.
func TestDesignatedContext_BatchStopsWhenTextSitsBesideTheNotice(t *testing.T) {
	for name, brk := range breakFoo {
		for text, extra := range map[string]string{
			"a fragment naming no file": "void run() { other-body-of-foo }",
			"text naming the file":      "see Foo.java",
			"a short word":              "ok",
		} {
			t.Run(name+"/"+text, func(t *testing.T) {
				f := newLearned(t)
				brk(f)
				before := f.eng.Calls()
				out := batchOfWithheldRead(t, f, extra)
				if out.Decision != decisionBlock {
					t.Errorf("text beside the notice did not stop the turn: %+v", out)
				}
				if f.eng.Calls() != before {
					t.Errorf("engine calls = %d, want %d: the remainder is not sent", f.eng.Calls(), before)
				}
			})
		}
	}
}

// #4468: a designated file left out by a size limit (over the per-file limit,
// or past the shared budget) is used again on the next scan once it fits. It
// is not left out for the rest of the session, though learned paths are not
// removed.
func TestDesignatedContext_FileLeftOutBySizeLimitIsUsedAgainOnceItFits(t *testing.T) {
	cases := map[string]func(f *learnedFixture){
		"over the per-file limit": func(f *learnedFixture) {
			f.read = func(p string) ([]byte, error) {
				if p == "/w/Foo.java" {
					return []byte(strings.Repeat("x", maxReferenceBytes+1)), nil
				}
				return []byte("whole " + p), nil
			}
		},
		"past the shared budget": breakFoo["over budget"],
	}
	for name, brk := range cases {
		t.Run(name, func(t *testing.T) {
			f := newLearned(t)
			brk(f)
			got := redactedContent(t, fire(t, f.h, evPost, shellIn("s1", "t2", "Foo.java:3: BODY-FOO")))
			if !strings.Contains(got, withheldNoticeText) {
				t.Fatalf("while it does not fit the result = %s, want it withheld", got)
			}
			// The file shrinks (and, for the budget, so does its neighbour).
			f.read = func(p string) ([]byte, error) { return []byte("whole " + p), nil }
			before := f.eng.Calls()
			got = redactedContent(t, fire(t, f.h, evPost, shellIn("s1", "t3", "Foo.java:3: BODY-FOO")))
			if strings.Contains(got, withheldNoticeText) || strings.Contains(got, "BODY-FOO") {
				t.Errorf("once it fits the result = %s, want it scanned and marked", got)
			}
			if f.eng.Calls() != before+1 {
				t.Errorf("engine calls = %d, want %d", f.eng.Calls(), before+1)
			}
			if _, ok := unitsOf(f.eng)["ref:/w/Foo.java"]; !ok {
				t.Errorf("the request carries no reference unit for /w/Foo.java: %v", unitsOf(f.eng))
			}
		})
	}
}
