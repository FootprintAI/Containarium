package runhook

import (
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #3867: a redirection target is not a matched segment, so a level rule for
// `cat` would otherwise let `cat f > /any/path` through. Output redirection
// is refused except to /dev/null and fd duplication.
func TestDecide_LevelRefusesRedirectTargets(t *testing.T) {
	cfg := Config{
		RunName: "r1", RunID: "id1",
		LevelAllowed: []string{"Bash(cat *)", "Bash(grep *)", "Bash(ls)", "Bash(ls *)"},
	}
	for _, tc := range []struct {
		cmd  string
		want bool // allowed at the level
	}{
		{"cat file", true},
		{"grep -rn foo .", true},
		{"cat file > /dev/null", true},
		{"cat file 2>/dev/null", true},
		{"cat file 2>&1", true},
		{"cat file >/dev/null 2>&1", true},
		{"cat file < other", true},
		{"cat file > /tmp/x", false},
		{"cat file >> x", false},
		{"cat file >x", false},
		{"grep x . > out", false},
		{"cat file 2> err", false},
		{"cat file > /dev/tcp/10.0.0.1/80", false},
		{"cat file > /dev/null/../../tmp/x", false},
		{"cat file >& out", false},
		{"cat file &> out", false},
		{"cat file >| out", false},
		{"cat file <> out", false},
		{"cat file > $T", false},
		{"cat file >(tee x)", false},
		{"cat file >&1$(cat s)", false}, // #3875: expands to >&1out, a file write
		{"cat file >&1`cat s`", false},
		{"cat file > /dev/null$(cat s)", false},
		{"cat file 2>&1$(cat s)", false},
		{"cat file > /dev/null $(ls)", true}, // separated: the substitution is its own segment
		{"cat file >/dev/null 2>&1; ls", true},
		{"ls > /tmp/x", false},
		{"cat file | tee x", false}, // pipe into a program outside the level
		{"cat $(rm x)", false},      // substitution judged per segment
		{"cat `rm x`", false},
	} {
		d := Decide(cfg, tc.cmd)
		got := d.Class == pb.AgentCommandClass_AGENT_COMMAND_CLASS_LEVEL && d.Verdict == VerdictDefer
		if got != tc.want {
			t.Errorf("Decide(%q) level-allowed = %v, want %v (%+v)", tc.cmd, got, tc.want, d)
		}
	}
}
