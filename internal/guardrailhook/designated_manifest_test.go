package guardrailhook

import (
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

// The manifest and reference units share one budget, maxContextBytes. A scan
// whose context does not fit is not sent in part: the result is withheld.
func TestDesignatedManifest_OverBudgetFailsClosed(t *testing.T) {
	eng := designatedEngine(designatedMark("BODY-FOO", "Foo.run"), designatedMark("BODY-BAR", "Bar.run"))
	size := maxReferenceBytes // each file fits alone; both plus the manifest are over maxContextBytes
	big := strings.Repeat("x", size)
	h := learnTwo(t, eng, func(c *Config) { c.ReadFile = func(string) ([]byte, error) { return []byte(big), nil } })
	out := fire(t, h, evPost, shellIn("s1", "t1", "Foo.java:3: BODY-FOO"))
	got := redactedContent(t, out)
	if strings.Contains(got, "BODY-FOO") || !strings.Contains(got, withheldNoticeText) {
		t.Fatalf("result = %.200s, want it withheld", got)
	}
}
