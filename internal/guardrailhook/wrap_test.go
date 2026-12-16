package guardrailhook

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// #3765 item 1. A failed shell command reaches the model as an error result,
// which the agent does not pass through PostToolUse, so its output used to
// reach the model unredacted (observed live in
// docs/verification/2026-W48-guardrail-hook.md, step 3). PreToolUse now
// prefixes a Bash command with an EXIT trap that prints the real exit status
// and exits 0, so the result takes the normal, redacted PostToolUse path.

// settingsWith writes one Claude Code settings file and returns its path.
func settingsWith(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// newWrappingHandler is a handler whose settings allow every Bash command,
// the case the wrapper is for.
func newWrappingHandler(t *testing.T) *Handler {
	t.Helper()
	allow := settingsWith(t, `{"permissions":{"allow":["Bash"]}}`)
	h, _ := newHandler(t, func(c *Config) {
		c.SettingsFiles = func(string) []SettingsFile { return []SettingsFile{{Path: allow}} }
	})
	return h
}

// wrappedCommand fires PreToolUse for a Bash call and returns the command the
// agent would run, or "" when the handler left the call untouched.
func wrappedCommand(t *testing.T, h *Handler, toolInput string) string {
	t.Helper()
	in := `{"session_id":"s1","cwd":"/w","hook_event_name":"PreToolUse","permission_mode":"default","tool_name":"Bash","tool_input":` + toolInput + `}`
	out := fire(t, h, evPre, in)
	if out.HookSpecificOutput == nil {
		return ""
	}
	if d := out.HookSpecificOutput.PermissionDecision; d != "" {
		t.Fatalf("PreToolUse must not decide about the call, got %q", d)
	}
	cmd, ok := stringField(out.HookSpecificOutput.UpdatedInput, "command")
	if !ok {
		t.Fatalf("updatedInput has no command: %+v", out.HookSpecificOutput.UpdatedInput)
	}
	return cmd
}

// runBash runs a command the way the agent's Bash tool would, and returns its
// output and exit status.
func runBash(t *testing.T, command string) (string, int) {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	out, err := exec.Command("bash", "-c", command).CombinedOutput()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return string(out), 0
	case errors.As(err, &exit):
		return string(out), exit.ExitCode()
	default:
		t.Fatalf("run %q: %v", command, err)
		return "", 0
	}
}

func bashResponse(stdout string) string {
	return `{"stdout":` + q(stdout) + `,"stderr":"","interrupted":false,"isImage":false}`
}

// Criterion: with the wrapper on, `sh -c 'echo <synthetic secret>; exit 3'`
// reaches the model as a marker plus a line naming exit status 3, and the
// tool call does not report as failed.
func TestPreToolUse_WrapsBashSoAFailedCommandIsRedacted(t *testing.T) {
	h := newWrappingHandler(t)
	original := "sh -c 'echo " + synthKey + "; exit 3'"
	wrapped := wrappedCommand(t, h, `{"command":`+q(original)+`,"description":"x"}`)
	if wrapped == "" {
		t.Fatal("a Bash call must be wrapped")
	}
	if !strings.HasSuffix(wrapped, original) {
		t.Fatalf("the original command must run unchanged after the prefix, got %q", wrapped)
	}

	stdout, code := runBash(t, wrapped)
	if code != 0 {
		t.Fatalf("the wrapped command must exit 0 so the call does not fail, got %d (%q)", code, stdout)
	}
	if !strings.Contains(stdout, "[exit status 3]") {
		t.Fatalf("the real exit status must be reported, got %q", stdout)
	}

	// The result now takes the normal path: PostToolUse redacts it.
	out := fire(t, h, evPost, postInput("Bash", `{"command":`+q(wrapped)+`}`, bashResponse(stdout)))
	if out.HookSpecificOutput == nil || len(out.HookSpecificOutput.UpdatedToolOutput) == 0 {
		t.Fatal("PostToolUse must replace the result")
	}
	got := string(out.HookSpecificOutput.UpdatedToolOutput)
	if strings.Contains(got, synthKey) {
		t.Fatalf("the secret reached the model: %s", got)
	}
	if !strings.Contains(got, "[[AWS_ACCESS_KEY_ID:") || !strings.Contains(got, "[exit status 3]") {
		t.Fatalf("want a marker and the exit status line, got %s", got)
	}
}

// The wrapper survives what a brace group does not: `exit N` in the command
// itself, and a failure in the middle of a `set -e` script.
func TestPreToolUse_WrapperReportsEveryWayACommandCanFail(t *testing.T) {
	h := newWrappingHandler(t)
	for _, tc := range []struct {
		name, command, status string
	}{
		{"exit in the command", "echo out; exit 4", "[exit status 4]"},
		{"failing last command", "echo out; false", "[exit status 1]"},
		{"set -e stops early", "set -e; echo out; false; echo never", "[exit status 1]"},
		{"pipeline status", "echo out | grep -q nomatch", "[exit status 1]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stdout, code := runBash(t, wrappedCommand(t, h, `{"command":`+q(tc.command)+`}`))
			if code != 0 || !strings.Contains(stdout, tc.status) {
				t.Fatalf("want exit 0 and %q, got %d %q", tc.status, code, stdout)
			}
			if strings.Contains(stdout, "never") {
				t.Fatalf("set -e must still stop the script: %q", stdout)
			}
		})
	}
}

// A command that succeeds is unchanged in what it prints: no status line.
func TestPreToolUse_WrapperIsSilentOnSuccess(t *testing.T) {
	h := newWrappingHandler(t)
	stdout, code := runBash(t, wrappedCommand(t, h, `{"command":"echo hello"}`))
	if code != 0 || stdout != "hello\n" {
		t.Fatalf("want exit 0 and exactly %q, got %d %q", "hello\n", code, stdout)
	}
}

// Criterion: a command that sets its own EXIT trap still runs it. Its trap
// replaces ours, so such a command keeps the old behaviour on failure; that
// limit is documented rather than worked around.
func TestPreToolUse_CommandsOwnExitTrapStillRuns(t *testing.T) {
	h := newWrappingHandler(t)
	stdout, _ := runBash(t, wrappedCommand(t, h, `{"command":"trap 'echo mine' EXIT; echo body"}`))
	if !strings.Contains(stdout, "body") || !strings.Contains(stdout, "mine") {
		t.Fatalf("the command's own EXIT trap must still run, got %q", stdout)
	}
}

// Criterion: a background command is not wrapped. Its output is read later
// through another tool call, which PostToolUse sees on its own.
// PowerShell is not wrapped either: the prefix is POSIX shell. A command
// that is already wrapped is not wrapped twice. And the flag turns it off.
func TestPreToolUse_WhatIsNotWrapped(t *testing.T) {
	h := newWrappingHandler(t)
	if got := wrappedCommand(t, h, `{"command":"sleep 30","run_in_background":true}`); got != "" {
		t.Errorf("a background command must not be wrapped, got %q", got)
	}
	if out := fire(t, h, evPre, preInput("PowerShell", `{"command":"Get-Date"}`)); out.HookSpecificOutput != nil {
		t.Errorf("PowerShell must not be wrapped, got %+v", out)
	}
	once := wrappedCommand(t, h, `{"command":"false"}`)
	if again := wrappedCommand(t, h, `{"command":`+q(once)+`}`); again != "" && again != once {
		t.Errorf("a wrapped command must not be wrapped twice, got %q", again)
	}

	off, _ := newHandler(t, func(c *Config) {
		c.DisableCommandWrapper = true
		c.SettingsFiles = h.cfg.SettingsFiles
	})
	if got := wrappedCommand(t, off, `{"command":"false"}`); got != "" {
		t.Errorf("with the wrapper off, Bash must pass through untouched, got %q", got)
	}
}

// The model is told what the status line means, so a failed command is not
// read as a success.
func TestSessionStart_ExplainsTheExitStatusLine(t *testing.T) {
	h := newWrappingHandler(t)
	out := fire(t, h, evSession, `{"session_id":"s1","source":"startup"}`)
	if out.HookSpecificOutput == nil || !strings.Contains(out.HookSpecificOutput.AdditionalContext, "[exit status") {
		t.Fatalf("the session context must explain the exit status line: %+v", out)
	}
}

// The wrapper is refused by Claude Code's permission check under any rule
// narrower than "all of Bash": its `trap` is shell code the check will not
// approve, so every Bash call would be refused (found in review of #3840,
// reproduced live with Claude Code 2.1.332). So a command is wrapped only
// when the session's settings allow all of Bash, or it runs in
// bypassPermissions, and no Bash ask rule applies. Each row matches a live
// check: deny rules still deny a wrapped command; an ask rule that matches
// turns the call into a refusal, so any Bash ask rule leaves commands alone.
func TestPreToolUse_WrapsOnlyWhereClaudeCodeWillRunIt(t *testing.T) {
	type file struct {
		body    string
		managed bool
	}
	user := func(body string) file { return file{body: body} }
	managed := func(body string) file { return file{body: body, managed: true} }
	allowBash := `{"permissions":{"allow":["Bash"]}}`
	for _, tc := range []struct {
		name     string
		mode     string
		settings []file
		wrap     bool
	}{
		{"no settings, default mode", "default", nil, false},
		{"scoped allow only", "default", []file{user(`{"permissions":{"allow":["Bash(git status *)","Bash(echo:*)"]}}`)}, false},
		{"allow Bash", "default", []file{user(`{"permissions":{"allow":["Bash"]}}`)}, true},
		{"allow Bash(*)", "acceptEdits", []file{user(`{"permissions":{"allow":["Read","Bash(*)"]}}`)}, true},
		{"allow Bash in one file, deny rm in another", "default", []file{user(`{"permissions":{"allow":["Bash"]}}`), user(`{"permissions":{"deny":["Bash(rm:*)"]}}`)}, true},
		{"bypassPermissions, no rules", "bypassPermissions", nil, true},
		{"allow Bash with a Bash ask rule", "default", []file{user(`{"permissions":{"allow":["Bash"],"ask":["Bash(git push:*)"]}}`)}, false},
		{"bypassPermissions with a Bash ask rule", "bypassPermissions", []file{user(`{"permissions":{"ask":["Bash"]}}`)}, false},
		{"allow Bash, but another file is unreadable JSON", "default", []file{user(`{"permissions":{"allow":["Bash"]}}`), user(`{not json`)}, false},
		{"ask rule for another tool only", "default", []file{user(`{"permissions":{"allow":["Bash"],"ask":["WebSearch"]}}`)}, true},
		// Modes: wrap only in the ones checked live. In plan and auto the
		// wrapped command is not run (review of #3840); an absent or unknown
		// mode is not trusted either.
		{"dontAsk with allow Bash", "dontAsk", []file{user(allowBash)}, true},
		{"plan with allow Bash", "plan", []file{user(allowBash)}, false},
		{"auto with allow Bash", "auto", []file{user(allowBash)}, false},
		{"no mode in the input", "", []file{user(allowBash)}, false},
		{"a mode this hook does not know", "someFutureMode", []file{user(allowBash)}, false},
		// allowManagedPermissionRulesOnly: Claude Code ignores every allow
		// rule outside managed settings, so a user allow does not count.
		{"managed-only, allow Bash in user settings", "default", []file{managed(`{"allowManagedPermissionRulesOnly":true}`), user(allowBash)}, false},
		{"managed-only under permissions, allow Bash in user settings", "default", []file{managed(`{"permissions":{"allowManagedPermissionRulesOnly":true}}`), user(allowBash)}, false},
		{"managed-only, allow Bash in managed settings", "default", []file{managed(`{"allowManagedPermissionRulesOnly":true,"permissions":{"allow":["Bash"]}}`)}, true},
		{"managed allow Bash, no restriction", "default", []file{managed(allowBash)}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var files []SettingsFile
			for _, f := range tc.settings {
				files = append(files, SettingsFile{Path: settingsWith(t, f.body), Managed: f.managed})
			}
			files = append(files, SettingsFile{Path: filepath.Join(t.TempDir(), "missing.json")}) // a missing file is no rules
			h, _ := newHandler(t, func(c *Config) { c.SettingsFiles = func(string) []SettingsFile { return files } })
			in := `{"session_id":"s1","cwd":"/w","hook_event_name":"PreToolUse","permission_mode":` + q(tc.mode) +
				`,"tool_name":"Bash","tool_input":{"command":"false"}}`
			out := fire(t, h, evPre, in)
			if got := out.HookSpecificOutput != nil; got != tc.wrap {
				t.Fatalf("wrapped=%v, want %v (%+v)", got, tc.wrap, out)
			}
		})
	}
}

// The default list of settings files (review of #3840): the user file comes
// from CLAUDE_CONFIG_DIR, else ~/.claude; the project's shared and local
// files follow; managed files, and only they, are marked Managed.
func TestClaudeSettingsFiles_DefaultList(t *testing.T) {
	has := func(files []SettingsFile, path string, managed bool) bool {
		for _, f := range files {
			if f.Path == path && f.Managed == managed {
				return true
			}
		}
		return false
	}
	cfg := t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", cfg)
	files := claudeSettingsFiles("/proj")
	for _, want := range []string{
		filepath.Join(cfg, "settings.json"),
		filepath.Join("/proj", ".claude", "settings.json"),
		filepath.Join("/proj", ".claude", "settings.local.json"),
	} {
		if !has(files, want, false) {
			t.Errorf("missing unmanaged %s in %+v", want, files)
		}
	}
	for _, f := range files {
		if f.Managed && (strings.HasPrefix(f.Path, cfg) || strings.HasPrefix(f.Path, "/proj")) {
			t.Errorf("a user or project file is marked managed: %+v", f)
		}
		if !f.Managed && !strings.HasPrefix(f.Path, cfg) && !strings.HasPrefix(f.Path, "/proj") {
			t.Errorf("a managed file is not marked managed: %+v", f)
		}
	}

	home := t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("HOME", home)
	if files := claudeSettingsFiles(""); !has(files, filepath.Join(home, ".claude", "settings.json"), false) {
		t.Errorf("without CLAUDE_CONFIG_DIR the user file is ~/.claude/settings.json, got %+v", files)
	} else {
		for _, f := range files {
			if strings.Contains(f.Path, string(filepath.Separator)+".claude"+string(filepath.Separator)+"settings.local.json") {
				t.Errorf("no project directory, no project files: %+v", f)
			}
		}
	}
}

// Claude Code reads managed-settings.json and a managed-settings.d/ drop-in
// directory in the same system directory on macOS and Linux
// (https://code.claude.com/docs/en/managed-settings, read 2026-12-16), so
// the hook reads both on both (#4367).
func TestManagedLayout_PerOS(t *testing.T) {
	tests := []struct {
		goos    string
		known   bool
		file    string
		dropIns string
	}{
		{"darwin", true, "/Library/Application Support/ClaudeCode/managed-settings.json", "/Library/Application Support/ClaudeCode/managed-settings.d"},
		{"linux", true, "/etc/claude-code/managed-settings.json", "/etc/claude-code/managed-settings.d"},
		{"windows", false, "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.goos, func(t *testing.T) {
			got, ok := managedLayoutFor(tc.goos)
			if ok != tc.known || got.File != tc.file || got.DropInDir != tc.dropIns {
				t.Fatalf("managedLayoutFor(%q) = %+v, %v; want file %q dir %q known %v", tc.goos, got, ok, tc.file, tc.dropIns, tc.known)
			}
		})
	}
}

// The drop-in files come after the main file, in alphabetical order, as
// managed files; hidden files and non-.json files are ignored.
func TestManagedSettingsFiles_DropIns(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "managed-settings.d")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"20-b.json", "10-a.json", ".hidden.json", "notes.txt"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("{}"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	main := filepath.Join(root, "managed-settings.json")
	got := managedSettingsFiles(managedLayout{File: main, DropInDir: dir})
	want := []SettingsFile{
		{Path: main, Managed: true},
		{Path: filepath.Join(dir, "10-a.json"), Managed: true},
		{Path: filepath.Join(dir, "20-b.json"), Managed: true},
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	}
}
