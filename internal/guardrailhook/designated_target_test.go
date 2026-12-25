package guardrailhook

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/guardrail"
	"github.com/footprintai/containarium/internal/guardrail/guardrailtest"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// writeCalls are the PreToolUse inputs of the three file-write tools on path.
func writeCalls(path string) map[string]string {
	return map[string]string{
		"Write":        `{"file_path":` + q(path) + `,"content":"new"}`,
		"Edit":         `{"file_path":` + q(path) + `,"old_string":"a","new_string":"b"}`,
		"NotebookEdit": `{"notebook_path":` + q(path) + `,"new_source":"b"}`,
	}
}

func writeTemp(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// A partial read that holds a designated finding protects the path.
func TestDesignated_PartialReadProtectsPath(t *testing.T) {
	h, _ := newHandler(t, func(c *Config) { c.Engine = designatedEngine(designatedMark("BODY-FOO", "Foo.run")) })
	// The file is not there, so only what was learned can deny.
	fire(t, h, evPost, readIn("s1", "/w/Gone.java", `,"offset":2,"limit":2`, "BODY-FOO"))
	for tool, in := range writeCalls("/w/Gone.java") {
		if !isDeny(fire(t, h, evPre, preInputIn("s1", tool, in))) {
			t.Errorf("%s was not denied after a partial read", tool)
		}
	}
}

// A file that holds designated code is protected however the session saw it,
// or did not: the file is checked when the write is about to run.
func TestDesignated_WriteTargetIsScanned(t *testing.T) {
	protected := writeTemp(t, "Foo.java", "class Foo { BODY-FOO }")
	plain := writeTemp(t, "Plain.java", "class Plain { "+synthKey+" }")
	absent := filepath.Join(t.TempDir(), "New.java")
	engine := testEngine(designatedMark("BODY-FOO", "Foo.run"))
	h, _ := newHandler(t, func(c *Config) { c.Engine = engine })
	for tool, in := range writeCalls(protected) {
		out := fire(t, h, evPre, preInputIn("s1", tool, in))
		if !isDeny(out) {
			t.Errorf("%s on a designated file never read was not denied", tool)
		} else if r := out.HookSpecificOutput.PermissionDecisionReason; strings.Contains(r, "BODY-FOO") {
			t.Errorf("deny reason holds file text: %q", r)
		}
	}
	// A secret that is not designated code does not stop an edit, and a file
	// that does not exist yet has nothing to check.
	for _, p := range []string{plain, absent, filepath.Dir(plain)} {
		for tool, in := range writeCalls(p) {
			if isDeny(fire(t, h, evPre, preInputIn("s1", tool, in))) {
				t.Errorf("%s on %s was denied", tool, p)
			}
		}
	}
	// What the check found is remembered: the file stays protected after it
	// is gone.
	if err := os.Remove(protected); err != nil {
		t.Fatal(err)
	}
	if !isDeny(fire(t, h, evPre, preInputIn("s1", "Write", writeCalls(protected)["Write"]))) {
		t.Error("the path was not learned from the check")
	}
}

// The unit the check sends is the file under its resolved path. A Read sends
// the path as the tool named it, so an engine that decides by path can answer
// differently for the two when a symlink is read.
func TestDesignated_WriteTargetUnit(t *testing.T) {
	target := writeTemp(t, "Foo.java", "text \xff here")
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	resolved, err := filepath.EvalSymlinks(target)
	if err != nil {
		t.Fatal(err)
	}
	eng := designatedEngine()
	h, _ := newHandler(t, func(c *Config) { c.Engine = eng })
	fire(t, h, evPre, preInputIn("s1", "Write", writeCalls(link)["Write"]))
	units := eng.LastRequest().GetUnits()
	if len(units) != 1 || units[0].GetUnitId() != "0:"+resolved || units[0].GetText() != "text \uFFFD here" {
		t.Errorf("units = %v, want the file as 0:%s", units, resolved)
	}
}

// failAfterReady answers the readiness scan and fails every later one.
type failAfterReady struct{ guardrailtest.Engine }

func (e *failAfterReady) Scan(ctx context.Context, req *pb.GuardrailScanRequest) (*pb.GuardrailScanResponse, error) {
	if u := req.GetUnits(); len(u) == 1 && u[0].GetUnitId() == "ready" {
		return e.Engine.Scan(ctx, req)
	}
	return nil, errors.New("boom")
}

// A target that exists and cannot be checked is not written.
func TestDesignated_WriteTargetNotCheckedIsDenied(t *testing.T) {
	small := writeTemp(t, "Foo.java", "x")
	large := writeTemp(t, "Big.java", strings.Repeat("x", maxTargetBytes+1))
	for name, tc := range map[string]struct {
		path   string
		engine guardrail.Engine
		read   func(string) ([]byte, error)
	}{
		"engine fails": {path: small, engine: &failAfterReady{}},
		"engine gap":   {path: small, engine: &guardrailtest.Engine{GapAll: true}},
		"too large":    {path: large},
		"unreadable":   {path: small, read: func(string) ([]byte, error) { return nil, errors.New("denied") }},
	} {
		t.Run(name, func(t *testing.T) {
			h, _ := newHandler(t, func(c *Config) {
				if tc.engine != nil {
					c.Engine = tc.engine
				}
				c.ReadFile = tc.read
			})
			if !isDeny(fire(t, h, evPre, preInputIn("s1", "Write", writeCalls(tc.path)["Write"]))) {
				t.Error("write was not denied")
			}
		})
	}
}
