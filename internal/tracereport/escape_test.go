package tracereport

import (
	"bytes"
	"strings"
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func TestEscape(t *testing.T) {
	for _, tc := range []struct {
		name, in, want string
	}{
		{"plain text is unchanged", "/workspace/a b.txt", "/workspace/a b.txt"},
		{"printable unicode is unchanged", "/tmp/café-日本", "/tmp/café-日本"},
		{"ESC", "a\x1b[2Jb", `a\x1b[2Jb`},
		{"NUL and BEL", "\x00\x07", `\x00\x07`},
		{"newline, tab, carriage return", "a\nb\tc\rd", `a\nb\tc\rd`},
		{"DEL", "a\x7fb", `a\x7fb`},
		{"C1 CSI as a rune", "a\u009b2Jb", `a\u009b2Jb`},
		{"C1 NEL", "a\u0085b", `a\u0085b`},
		{"invalid UTF-8 byte", "a\x9bb", `a\x9bb`},
		{"bidi override", "evil\u202etxt.exe", `evil\u202etxt.exe`},
		{"bidi isolate", "a\u2066b\u2069", `a\u2066b\u2069`},
		{"line separator", "a\u2028b", `a\u2028b`},
		{"backslash is escaped so escapes are unambiguous", `a\x1b`, `a\\x1b`},
		{"rune above the BMP", "a\U000E0001b", `a\U000e0001b`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := escape(tc.in); got != tc.want {
				t.Errorf("escape(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// Every value recorded from the box reaches the terminal escaped: a path, an
// argument, a process name, a tool name, a tool-use id and a prompt id.
func TestRender_EscapesControlCharactersInRecordedValues(t *testing.T) {
	const esc = "\x1b]0;owned\x07\x1b[2J"
	const shown = `\x1b]0;owned\x07\x1b[2J`
	pid := "p" + esc
	call := toolCall("tu"+esc, pid, "Bash"+esc, 1, "ls"+esc)
	call.Path = "/workspace/tool" + esc
	run := exec("e", pid, lin, 2, "/usr/bin/x"+esc, "arg"+esc)
	noArgv := exec("n", pid, lin, 3, "/usr/bin/y"+esc)
	noArgv.Argv = nil
	open := &pb.TraceEvent{EventId: "f", SessionId: "s1", PromptId: pid, Type: pb.TraceEventType_TRACE_EVENT_TYPE_FILE_OPEN,
		Source: ebpf, Attribution: boxInf, IdentitySource: boxRep, OccurredAt: at(4), Path: "/workspace/f" + esc,
		AccessMode: pb.TraceAccessMode_TRACE_ACCESS_MODE_READ, Process: &pb.TraceProcess{HostPid: 7, Comm: "comm" + esc}}
	r := &Report{Container: "box" + esc, Session: "s" + esc, Prompt: pid, Total: 5,
		Events: []*pb.TraceEvent{prompt(pid, 0), call, run, noArgv, open}}

	var buf bytes.Buffer
	if err := Render(&buf, r); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, c := range out {
		if c != '\n' && (c < 0x20 || c == 0x7f || (c >= 0x80 && c < 0xa0)) {
			t.Fatalf("output carries control character %U:\n%q", c, out)
		}
	}
	for _, want := range []string{
		"session s" + shown + " on box" + shown + ", prompt p" + shown, // header
		"p" + shown,               // PROMPT column
		"Bash" + shown,            // tool name
		"(tu" + shown + ")",       // tool-use id
		"/workspace/tool" + shown, // tool path
		"ls" + shown,              // tool argument
		"/usr/bin/x" + shown,      // exec argv[0]
		"arg" + shown,             // exec argument
		"/usr/bin/y" + shown,      // exec path with no argv
		"/workspace/f" + shown,    // file path
		"by comm" + shown,         // process name
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}
