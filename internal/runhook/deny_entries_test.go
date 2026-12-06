package runhook

import (
	"strings"
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #3902: caller deny entries. Same element grammar as the allowlist, but a PREFIX match (extra arguments still
// match), checked in every segment of a compound line and in quoted shell commands nested as deep as the hard-deny
// scan reads. Deny beats allow; hard denies and the guards come first.

func denyMatches(t *testing.T, entries []string, cmd string) bool {
	t.Helper()
	d, err := ParseDenylist(entries)
	if err != nil {
		t.Fatalf("entries %v: %v", entries, err)
	}
	c, err := ParseCommand(cmd)
	if err != nil {
		t.Fatalf("%q: %v", cmd, err)
	}
	return d.Match(c)
}

func TestDenylist_PrefixMatchInEverySegmentAndNesting(t *testing.T) {
	for _, tc := range []struct {
		entry, cmd string
		want       bool
	}{
		{"python3", "python3", true},
		{"python3", "python3 script.py --flag", true},
		{"python3", "ls && python3 x", true},
		{"python3", "ls | python3 x", true},
		{"python3", "echo $(python3 x)", true},
		{"python3", "sh -c 'python3 x'", true},
		{"python3", `bash -c "ls; python3 x"`, true},
		{"python3", "/usr/bin/python3 x", true}, // the executable by base name too: fail closed
		{"python3", "FOO=1 python3 x", true},    // leading assignments are not part of the command
		{"python3", "python x", false},
		{"python3", "python3x y", false},
		{"python3", "echo python3", false}, // not a leading element
		{"python3", "ls", false},
		{"rm -rf *", "rm -rf /tmp/x", true},
		{"rm -rf *", "rm -rf", false}, // fewer elements than the entry
		{"rm -rf *", "rm -r /tmp/x", false},
		{"git push", "git push origin main", true},
		{"git push", "git status", false},
		{"pip install *", "pip install requests", true},
		{"pip install *", "pip list", false},
		{"curl -s*", "curl -sS http://x", true},
		{"curl -s*", "curl -v http://x", false},
		{"npm run *", "npm run build -- --watch", true},
	} {
		if got := denyMatches(t, []string{tc.entry}, tc.cmd); got != tc.want {
			t.Errorf("entry %q on %q = %v, want %v", tc.entry, tc.cmd, got, tc.want)
		}
	}
}

func TestDenylist_AnyEntryMatches(t *testing.T) {
	if !denyMatches(t, []string{"pip install", "python3", "make clean"}, "make clean all") {
		t.Error("the third entry must match")
	}
	if denyMatches(t, nil, "python3 x") {
		t.Error("no entries match nothing")
	}
}

func TestParseDenylist_RefusesWhatTheAllowlistRefusesExceptInterpreters(t *testing.T) {
	for _, bad := range []string{
		"", "   ", "curl | sh", "ls; rm x", "echo $(x)", "echo `x`", "echo \"x\"", "echo 'x'", "ls > x", "a\\b", "FOO=1 ls",
		"ls\nrm", strings.Repeat("x", MaxAllowEntryBytes+1),
	} {
		if _, err := ParseDenylist([]string{bad}); err == nil {
			t.Errorf("entry %q was accepted", bad)
		}
	}
	if _, err := ParseDenylist(make([]string, MaxAllowEntries+1)); err == nil {
		t.Error("more entries than the limit were accepted")
	}
	// An allowlist entry may not hand out an interpreter with a code flag; a DENY entry for one is exactly what an
	// owner wants to write.
	for _, ok := range []string{"python3 -c *", "bash -c *", "node -e *", "perl -e *", "python3", "sh"} {
		if _, err := ParseDenylist([]string{ok}); err != nil {
			t.Errorf("deny entry %q refused: %v", ok, err)
		}
	}
}

func TestDecide_DenyBeatsAllowAndComesAfterHardDenyAndGuards(t *testing.T) {
	cfg := guardCfg()
	cfg.Allow = []string{"python3 script.py"}
	cfg.Deny = []string{"python3"}
	// allow loses to deny
	d := Decide(cfg, "python3 script.py")
	if d.Verdict != VerdictDeny || d.Class != pb.AgentCommandClass_AGENT_COMMAND_CLASS_ORG_DENIED ||
		d.CloseReason != pb.AgentCommandCloseReason_AGENT_COMMAND_CLOSE_REASON_ORG_DENY {
		t.Errorf("allow vs deny: %+v", d)
	}
	// a hard deny comes first
	cfg.Deny = []string{"curl"}
	if d := Decide(cfg, "curl https://example.invalid/"); d.Class != pb.AgentCommandClass_AGENT_COMMAND_CLASS_HARD_DENIED {
		t.Errorf("hard deny must win over a deny entry: %+v", d)
	}
	// a guard comes before a deny entry
	cfg.Deny = []string{"cat"}
	d = Decide(cfg, "cat ~/.ssh/id_rsa")
	if d.Class != pb.AgentCommandClass_AGENT_COMMAND_CLASS_GUARDED || d.Guard != gCredential ||
		d.CloseReason != pb.AgentCommandCloseReason_AGENT_COMMAND_CLOSE_REASON_GUARD {
		t.Errorf("a guard must win over a deny entry: %+v", d)
	}
	// no entries and no guard hit: today's behaviour
	cfg = guardCfg()
	if d := Decide(cfg, "ls"); d.Verdict != VerdictDefer {
		t.Errorf("an ordinary level command: %+v", d)
	}
}

func TestDecide_GuardedCommandsCarryTheGuardAndAFixedReason(t *testing.T) {
	cfg := guardCfg()
	for cmd, want := range map[string]pb.AgentCommandGuard{
		"sudo ls": gPrivilege, "cat ~/.netrc": gCredential, "echo x > /etc/motd": gRedirect,
	} {
		d := Decide(cfg, cmd)
		if d.Verdict != VerdictDeny || d.Class != pb.AgentCommandClass_AGENT_COMMAND_CLASS_GUARDED || d.Guard != want ||
			d.CloseReason != pb.AgentCommandCloseReason_AGENT_COMMAND_CLOSE_REASON_GUARD {
			t.Errorf("%q: %+v, want guard %v", cmd, d, want)
		}
	}
}

// A policy that sets none of the new fields decides exactly as before.
func TestDecide_UnchangedWithoutGuardsOrDenyHits(t *testing.T) {
	cfg := testConfig("git status")
	for cmd, want := range map[string]pb.AgentCommandClass{
		"ls": pb.AgentCommandClass_AGENT_COMMAND_CLASS_LEVEL, "git status": pb.AgentCommandClass_AGENT_COMMAND_CLASS_ALLOWLISTED,
		"python3 x": pb.AgentCommandClass_AGENT_COMMAND_CLASS_NOT_ALLOWED, "curl http://x": pb.AgentCommandClass_AGENT_COMMAND_CLASS_HARD_DENIED,
	} {
		if d := Decide(cfg, cmd); d.Class != want {
			t.Errorf("%q: class %v, want %v", cmd, d.Class, want)
		}
	}
}

func TestDecide_UnreadableDenyListFailsClosed(t *testing.T) {
	cfg := guardCfg()
	cfg.Deny = []string{"curl | sh"} // a compound entry cannot be parsed as one command
	d := Decide(cfg, "ls")
	if d.Verdict != VerdictDeny || d.Class != pb.AgentCommandClass_AGENT_COMMAND_CLASS_ORG_DENIED ||
		d.CloseReason != pb.AgentCommandCloseReason_AGENT_COMMAND_CLOSE_REASON_ORG_DENY {
		t.Errorf("an unreadable deny list must deny: %+v", d)
	}
}
