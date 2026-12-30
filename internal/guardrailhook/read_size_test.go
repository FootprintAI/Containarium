package guardrailhook

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// writeLines writes a file of n lines of exactly width bytes each.
func writeLines(t *testing.T, name string, n, width int) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(strings.Repeat(strings.Repeat("a", width-1)+"\n", n)), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPreToolUse_ReadSizeLimit_UTF16(t *testing.T) {
	h, _ := newHandler(t, nil)
	for _, data := range []string{
		"\xff\xfe" + strings.Repeat("a\x00\n\x00", 6000),
		"\xfe\xff" + strings.Repeat("\x00a\x00\n", 6000),
	} {
		p := filepath.Join(t.TempDir(), "a.txt")
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		out := fire(t, h, evPre, preInput("Read", `{"file_path":`+q(p)+`,"offset":2,"limit":1}`))
		if out.HookSpecificOutput == nil || out.HookSpecificOutput.PermissionDecision != permissionDeny {
			t.Fatal("expected denial for oversized UTF-16 file")
		}
		reason := out.HookSpecificOutput.PermissionDecisionReason
		if !strings.Contains(reason, "shell command") || strings.Contains(reason, "offset") {
			t.Errorf("unexpected advice: %q", reason)
		}
	}
}

func TestPreToolUse_ReadSizeLimit(t *testing.T) {
	const w = 100 // bytes per line
	cases := []struct {
		name  string
		file  string
		lines int
		width int
		input string // fields after file_path
		env   string // CLAUDE_CODE_FILE_READ_MAX_OUTPUT_TOKENS
		deny  bool
	}{
		{name: "whole file at the limit", file: "a.txt", lines: 240, width: w},
		{name: "whole file over the limit", file: "a.txt", lines: 241, width: w, deny: true},
		{name: "one long line", file: "a.min.js", lines: 1, width: 24001, deny: true},
		{name: "no extension", file: "a", lines: 241, width: w, deny: true},
		{name: "json at its limit", file: "a.json", lines: 120, width: w},
		{name: "json over its limit", file: "a.json", lines: 121, width: w, deny: true},
		{name: "jsonl, upper case", file: "a.JSONL", lines: 121, width: w, deny: true},
		{name: "jsonc", file: "a.jsonc", lines: 121, width: w, deny: true},
		{name: "notebook", file: "a.ipynb", lines: 121, width: w, deny: true},
		{name: "notebook over the limit, limit", file: "a.ipynb", lines: 121, width: w, input: `,"limit":10`, deny: true},
		{name: "notebook over the limit, offset and limit", file: "a.ipynb", lines: 121, width: w, input: `,"offset":2,"limit":3`, deny: true},
		{name: "notebook over the limit, offset past the end", file: "a.IPYNB", lines: 121, width: w, input: `,"offset":900000`, deny: true},
		{name: "notebook at the limit, with a range", file: "a.ipynb", lines: 120, width: w, input: `,"offset":2,"limit":3`},
		{name: "small part of a large file", file: "a.txt", lines: 5000, width: w, input: `,"offset":100,"limit":240`},
		{name: "large part of a large file", file: "a.txt", lines: 5000, width: w, input: `,"offset":100,"limit":241`, deny: true},
		{name: "limit alone", file: "a.txt", lines: 5000, width: w, input: `,"limit":240`},
		{name: "offset near the end", file: "a.txt", lines: 5000, width: w, input: `,"offset":4761`},
		{name: "offset far from the end", file: "a.txt", lines: 5000, width: w, input: `,"offset":4760`, deny: true},
		{name: "offset zero", file: "a.txt", lines: 5000, width: w, input: `,"offset":0,"limit":240`},
		{name: "numbers as strings", file: "a.txt", lines: 5000, width: w, input: `,"offset":"2","limit":"240"`},
		{name: "limit zero is no limit", file: "a.txt", lines: 5000, width: w, input: `,"limit":0`, deny: true},
		{name: "unusable offset measures the whole file", file: "a.txt", lines: 5000, width: w, input: `,"offset":"x","limit":1`, deny: true},
		{name: "unusable limit measures the whole file", file: "a.txt", lines: 5000, width: w, input: `,"limit":1.5`, deny: true},
		{name: "large-file override does not lift it", file: "a.txt", lines: 5000, width: w, input: `,"allow_large":true`, deny: true},
		{name: "large-file override with a large part", file: "a.txt", lines: 5000, width: w, input: `,"limit":1000,"allow_large":true`, deny: true},
		{name: "lower output budget", file: "a.txt", lines: 77, width: w, env: "8000", deny: true},
		{name: "within a lower output budget", file: "a.txt", lines: 76, width: w, env: "8000"},
		{name: "lower output budget, json", file: "a.json", lines: 39, width: w, env: "8000", deny: true},
		{name: "higher output budget does not raise the limit", file: "a.txt", lines: 241, width: w, env: "100000", deny: true},
		{name: "budget that is not a number is ignored", file: "a.txt", lines: 240, width: w, env: "lots"},
		{name: "budget read up to the first non-digit", file: "a.txt", lines: 2, width: w, env: "1e5", deny: true},
		{name: "image is not text", file: "a.PNG", lines: 1000, width: w},
		{name: "pdf is not text", file: "a.pdf", lines: 1000, width: w},
		{name: "svg is text", file: "a.svg", lines: 241, width: w, deny: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, dir := newHandler(t, func(c *Config) {
				c.Getenv = func(k string) string {
					if k == readBudgetEnv {
						return tc.env
					}
					return ""
				}
			})
			p := writeLines(t, tc.file, tc.lines, tc.width)
			out := fire(t, h, evPre, preInput("Read", `{"file_path":`+q(p)+tc.input+`}`))
			denied := out.HookSpecificOutput != nil && out.HookSpecificOutput.PermissionDecision == permissionDeny
			if denied != tc.deny {
				t.Fatalf("denied = %v, want %v (%+v)", denied, tc.deny, out.HookSpecificOutput)
			}
			if !denied {
				return
			}
			reason := out.HookSpecificOutput.PermissionDecisionReason
			// A notebook is measured whole, so a range is not advised for it.
			notebook := strings.EqualFold(filepath.Ext(tc.file), ".ipynb")
			wants := []string{"offset", "limit", "bytes"}
			if notebook {
				wants = []string{"limit", "bytes", "shell command"}
			}
			for _, want := range wants {
				if !strings.Contains(reason, want) {
					t.Errorf("reason %q does not mention %q", reason, want)
				}
			}
			if notebook && strings.Contains(reason, "offset") {
				t.Errorf("reason %q advises a range for a notebook", reason)
			}
			if !hasRow(spoolRows(t, dir), pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_DENIED, "") {
				t.Error("no DENIED row")
			}
		})
	}
}

// The path is measured as the Read tool would open it: relative to the
// session's directory, under the home directory, or through a link.
func TestPreToolUse_ReadSizeLimit_Paths(t *testing.T) {
	big := writeLines(t, "big.txt", 1000, 100)
	link := filepath.Join(t.TempDir(), "link.txt")
	if err := os.Symlink(big, link); err != nil {
		t.Skip("no symlinks here")
	}
	home := filepath.Dir(big)
	t.Setenv("HOME", home)
	for name, p := range map[string]string{
		"link":            link,
		"home":            "~/big.txt",
		"surrounding gap": " " + big + " ",
	} {
		t.Run(name, func(t *testing.T) {
			h, _ := newHandler(t, nil)
			out := fire(t, h, evPre, preInput("Read", `{"file_path":`+q(p)+`}`))
			if out.HookSpecificOutput == nil || out.HookSpecificOutput.PermissionDecision != permissionDeny {
				t.Fatalf("not denied: %+v", out.HookSpecificOutput)
			}
		})
	}
	for name, p := range map[string]string{
		"missing file": filepath.Join(home, "absent.txt"),
		"directory":    home,
		"null device":  os.DevNull,
	} {
		t.Run(name, func(t *testing.T) {
			h, _ := newHandler(t, nil)
			if out := fire(t, h, evPre, preInput("Read", `{"file_path":`+q(p)+`}`)); out.HookSpecificOutput != nil {
				t.Fatalf("the tool reports this itself, got %+v", out.HookSpecificOutput)
			}
		})
	}
}
