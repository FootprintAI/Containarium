package guardrailhook

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

const evFailure = pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_POST_TOOL_USE_FAILURE

func failureInput(tool, text string) string {
	return `{"session_id":"s1","cwd":"/w","hook_event_name":"PostToolUseFailure","tool_name":` + q(tool) +
		`,"tool_use_id":"t1","tool_input":{"command":"x"},"error":` + q(text) + `,"is_interrupt":false,"duration_ms":14}`
}

// failThenBatch fires the hooks of a failed command the way the agent does:
// PostToolUseFailure gets the text as it is, and what is sent has a space for
// each NUL character.
func failThenBatch(t *testing.T, h *Handler, text string) (stopped bool) {
	t.Helper()
	if out := fire(t, h, evFailure, failureInput("Bash", text)); out != (hookOutput{}) {
		t.Errorf("PostToolUseFailure can change nothing, yet it answered %+v", out)
	}
	return fire(t, h, evBatch, batchCall("Bash", "t1", q(strings.ReplaceAll(text, "\x00", " ")))).Decision == decisionBlock
}

// failOrders are the hooks an agent fires for a failed command before the
// batch. Hooks in the managed settings get PostToolUse too; the tests do not
// rely on which of the two comes first.
var failOrders = map[string][]pb.GuardrailHookEvent{
	"failure only":         {evFailure},
	"failure, PostToolUse": {evFailure, evPost},
	"PostToolUse, failure": {evPost, evFailure},
}

// failInOrder fires the hooks of a failed command in one of failOrders. The
// text has the agent's own prefix at PostToolUse, whose replacement, a string,
// the agent does not use. It returns whether the turn was stopped.
func failInOrder(t *testing.T, h *Handler, order []pb.GuardrailHookEvent, prefix, text string) (stopped bool) {
	t.Helper()
	for _, ev := range order {
		if ev == evFailure {
			fire(t, h, ev, failureInput("Bash", text))
		} else {
			fire(t, h, ev, postInput("Bash", `{"command":"x"}`, q(prefix+text)))
		}
	}
	return fire(t, h, evBatch, batchCall("Bash", "t1", q(strings.ReplaceAll(text, "\x00", " ")))).Decision == decisionBlock
}

func utf16BE(s string) string {
	var b strings.Builder
	for _, u := range utf16.Encode([]rune(s)) {
		b.WriteByte(byte(u >> 8))
		b.WriteByte(byte(u & 0xff))
	}
	return b.String()
}

// cutMiddle is what is left of output too long to send.
func cutMiddle(s string, head, tail int) string {
	return s[:head] + "\n\n... [20011 characters truncated] ...\n\n" + s[len(s)-tail:]
}

func TestFailedCommand_ValueInAnotherFormStopsTheTurn(t *testing.T) {
	split := synthKey[:9] + "\x00" + synthKey[9:]
	text := "line one\nID " + synthKey + "\nline three\n"
	long := strings.Repeat("an ordinary line of text\n", 900)
	for name, out := range map[string]string{
		"NUL in the value":             "Exit code 1\nline\nID " + split,
		"NUL after each character":     "Exit code 1\n" + strings.Join(strings.Split(text, ""), "\x00") + "\x00",
		"UTF-16BE":                     "Exit code 1\n" + utf16BE(text),
		"timed out":                    "Exit code 143\nCommand timed out after 1s\nID " + split,
		"base64 in lines":              "Exit code 1\n" + mimeB64(strings.Repeat(text, 4)),
		"base64 in one line":           "Exit code 1\n" + b64(text),
		"base64 without padding":       "Exit code 1\n" + base64.RawURLEncoding.EncodeToString([]byte(text)),
		"base64 of UTF-16BE":           "Exit code 1\n" + b64(utf16BE(text)),
		"base64, CRLF":                 "Exit code 1\r\n" + strings.ReplaceAll(mimeB64(strings.Repeat(text, 4)), "\n", "\r\n"),
		"base64, then an error":        "Exit code 1\n" + mimeB64(text) + "cat: b.txt: No such file or directory",
		"an error, then base64":        "Exit code 1\ncat: b.txt: No such file or directory\n" + mimeB64(text),
		"timed out, base64":            "Exit code 143\nCommand timed out after 1s\n" + mimeB64(text),
		"base64, then a word":          "Exit code 1\n" + strings.TrimRight(b64("ID "+synthKey+" ab"), "=") + "\nfailed",
		"a SHA-256, then base64":       "Exit code 1\n" + hexSHA256 + "\n" + wrapB64(text+text, 64),
		"a SHA-1, then base64":         "Exit code 1\n" + hexSHA1 + "\n" + wrapB64(synthKey+" ab", 0),
		"base64 from a cut line":       "Exit code 1\n" + wrapB64(strings.Repeat("a", 45)+" "+synthKey+" "+text, 76)[50:],
		"the same, wrapped command":    wrapB64(strings.Repeat("a", 45)+" "+synthKey+" "+text, 76)[50:] + "\n[exit status 1]",
		"base64 cut, value at the end": "Exit code 1\n" + cutMiddle(b64(long+text), 5000, 4998),
		"base64 lines cut, at the end": "Exit code 1\n" + cutMiddle(mimeB64(long+text), 5000, 4999),
		"base64 cut, value at the top": "Exit code 1\n" + cutMiddle(b64(text+long), 5000, 4998),
	} {
		t.Run(name, func(t *testing.T) {
			for order, events := range failOrders {
				// The second is one no agent uses today.
				for _, prefix := range []string{"Error: ", "Failed: "} {
					h, dir := newHandler(t, nil)
					if !failInOrder(t, h, events, prefix, out) {
						t.Errorf("%s, %q: the turn went on", order, prefix)
						continue
					}
					if stateContains(t, dir, synthKey) || stateContains(t, dir, synthKey[:9]) || stateContains(t, dir, synthKey[9:]) {
						t.Errorf("%s: the state directory holds a part of the value", order)
					}
					rows := spoolRows(t, dir)
					if !hasRow(rows, pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_NOT_SCANNED_TURN_STOPPED, "") &&
						!hasRow(rows, pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_UNREDACTED_AT_BATCH, "AWS_ACCESS_KEY_ID") {
						t.Errorf("%s: no row says why: %v", order, rows)
					}
				}
			}
		})
	}
}

func TestFailedCommand_OrdinaryOutputGoesOn(t *testing.T) {
	bin := ""
	for i := 0; i < 256; i++ {
		bin += string(rune(i))
	}
	for name, out := range map[string]string{
		"ls of a missing file": "Exit code 2\nls: cannot access '/nonexistent': No such file or directory",
		"nothing":              "Exit code 1",
		"a listing":            "Exit code 1\nMakefile\nREADME\nlongerdirectoryname\nanotherdirectory\n",
		"git":                  "Exit code 128\nfatal: not a git repository (or any of the parent directories): .git",
		"a test run":           "Exit code 1\n" + strings.Repeat("--- FAIL: TestThing (0.00s)\n    thing_test.go:12: got 1, want 2\n", 150),
		"a compiler":           "Exit code 1\n./main.go:3:8: undefined: thing\n",
		"binary":               "Exit code 1\n" + strings.Repeat(bin, 8),
		"NUL-separated paths":  "Exit code 1\n./a.txt\x00./b/c.txt\x00",
		"base64 of clean text": "Exit code 1\n" + mimeB64(strings.Repeat("an ordinary line\n", 60)),
		"base64 of binary":     "Exit code 1\n" + mimeB64(strings.Repeat("\x89PNG\x00\xff\xfe", 60)),
		"hashes":               "Exit code 1\n" + strings.Repeat("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\n", 5),
		"NUL, long":            "Exit code 1\na\x00b\n" + strings.Repeat("an ordinary line\n", 2000),
		"MCP, NUL":             "failed\x00here",
	} {
		t.Run(name, func(t *testing.T) {
			for order, events := range failOrders {
				h, dir := newHandler(t, nil)
				if failInOrder(t, h, events, "Error: ", out) {
					t.Errorf("%s: the turn was stopped: %v", order, spoolRows(t, dir))
				}
			}
		})
	}
}

// The text as it is reaches the batch, so PostToolUseFailure asks the engine
// only when it holds a NUL character. When the engine cannot scan such a text,
// the batch cannot make up for it.
func TestFailedCommand_NotScannedAtTheFailure(t *testing.T) {
	for name, tc := range map[string]struct {
		text string
		stop bool
	}{
		"NUL":    {"Exit code 1\na\x00b", true},
		"no NUL": {"Exit code 1\na b", false},
	} {
		t.Run(name, func(t *testing.T) {
			eng := &breakableEngine{Engine: testEngine(), broken: true}
			h, dir := newHandler(t, func(c *Config) { c.Engine = eng })
			fire(t, h, evFailure, failureInput("Bash", tc.text))
			eng.broken = false
			out := fire(t, h, evBatch, batchCall("Bash", "t1", q(strings.ReplaceAll(tc.text, "\x00", " "))))
			if (out.Decision == decisionBlock) != tc.stop {
				t.Errorf("stopped %v, want %v: %v", !tc.stop, tc.stop, spoolRows(t, dir))
			}
		})
	}
}

// PostToolUseFailure and PostToolUse share the call's note: a text one of them
// could not scan stops the turn, whichever comes first.
func TestFailedCommand_TwoEventsOneNote(t *testing.T) {
	const text = "Exit code 1\na\x00b"
	for order, events := range failOrders {
		for _, broken := range []pb.GuardrailHookEvent{evFailure, evPost} {
			if len(events) == 1 && broken == evPost {
				continue
			}
			t.Run(order+", not scanned at "+broken.String(), func(t *testing.T) {
				eng := &breakableEngine{Engine: testEngine()}
				h, dir := newHandler(t, func(c *Config) { c.Engine = eng })
				for _, ev := range events {
					eng.broken = ev == broken
					if ev == evFailure {
						fire(t, h, ev, failureInput("Bash", text))
					} else {
						fire(t, h, ev, postInput("Bash", `{"command":"x"}`, q("Error: "+text)))
					}
				}
				eng.broken = false
				if fire(t, h, evBatch, batchCall("Bash", "t1", q("Exit code 1\na b"))).Decision != decisionBlock {
					t.Errorf("the turn went on: %v", spoolRows(t, dir))
				}
			})
		}
	}
}

// A finding at the batch in the output of a failed command stops the turn when
// PostToolUse found nothing; when its replacement is what is sent, and in any
// other result, the finding is recorded.
func TestFailedCommand_FindingAtTheBatch(t *testing.T) {
	const left = "\nleft " + synthEmail
	for name, tc := range map[string]struct {
		post, sent string
		stop       bool
	}{
		"nothing found before": {"Exit code 1\nok", "Exit code 1\nok" + left, true},
		"replacement is sent":  {"Exit code 1\nID " + synthKey, "", false},
		"another result":       {"ok", "ok" + left, false},
	} {
		t.Run(name, func(t *testing.T) {
			h, dir := newHandler(t, nil)
			out := fire(t, h, evPost, postInput("Bash", `{"command":"x"}`, q(tc.post)))
			sent := tc.sent
			if sent == "" {
				if json.Unmarshal(out.HookSpecificOutput.UpdatedToolOutput, &sent) != nil {
					t.Fatalf("no replacement: %+v", out)
				}
				sent += left
			}
			if got := fire(t, h, evBatch, batchCall("Bash", "t1", q(sent))).Decision == decisionBlock; got != tc.stop {
				t.Errorf("stopped %v, want %v: %v", got, tc.stop, spoolRows(t, dir))
			}
		})
	}
}

// The note for a failed call is a flag: the same for any value.
func TestFailedCommand_NoteHoldsNoValue(t *testing.T) {
	h, dir := newHandler(t, nil)
	fire(t, h, evFailure, failureInput("Bash", "Exit code 1\n"+synthKey[:9]+"\x00"+synthKey[9:]))
	entries, _ := os.ReadDir(filepath.Join(dir, callsDir))
	if len(entries) != 1 {
		t.Fatalf("%d notes", len(entries))
	}
	b, err := os.ReadFile(filepath.Join(dir, callsDir, entries[0].Name()))
	if err != nil || string(b) != `{"failed_hidden":true}` {
		t.Errorf("note %s, %v", b, err)
	}
	// A value in plain text needs no note: the batch finds it.
	h, dir = newHandler(t, nil)
	if !failThenBatch(t, h, "Exit code 1\nID "+synthKey) {
		t.Error("a value in plain text no longer stops the turn")
	}
	if entries, _ := os.ReadDir(filepath.Join(dir, callsDir)); len(entries) != 0 {
		t.Errorf("%d notes for a text the batch can read", len(entries))
	}
}

// The status line of a wrapped command is not part of its output: the encoded
// text is replaced and the line stays.
func TestWrappedCommand_EncodedOutputIsRedacted(t *testing.T) {
	h, _ := newHandler(t, nil)
	enc := mimeB64(strings.Repeat("ID "+synthKey+"\n", 6))
	got := resultText(t, h, "Bash", `{"stdout":`+q("caf\u00e9 one\n"+enc+"\n[exit status 1]")+`,"stderr":"","interrupted":false,"isImage":false}`)
	if got = markerRE.ReplaceAllString(got, "MARKER"); !strings.Contains(got, `"stdout":`+q("caf\u00e9 one\nMARKER\n\n[exit status 1]")) {
		t.Errorf("got %s", got)
	}
}

// One view for all the encoded lines, however many there are.
func TestEncodedLines_OneView(t *testing.T) {
	start := time.Now()
	views := textViews("Exit code 1\n" + strings.Repeat("QUJDREVGR0hJSktMTU5PUA==\n- x y\n", 5000))
	if len(views) != 1 || strings.Count(views[0].text, "ABCDEFGHIJKLMNOP\n") != 5000 {
		t.Errorf("%d views", len(views))
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("took %v", d)
	}
	// Not next to other text, two encoded parts one after the other, and a
	// character cut in two: none hides the value.
	enc := mimeB64(strings.Repeat("\u00e9 ID "+synthKey+"\n", 9))
	short := strings.TrimRight(b64("ID "+synthKey+" ab"), "=")
	for name, text := range map[string]string{
		"words beside it":     "Done\n" + enc + "Done",
		"two parts, padded":   b64("abcdefghijklmnopqrstuvw") + "\n" + b64("ID "+synthKey+"\n") + "\n",
		"a shorter line ends": mimeB64(strings.Repeat("abc", 25)) + b64("ID "+synthKey+"abcdefghij") + "\nabc",
		"short, then a word":  short + "\n" + short[:8] + "\nword\n",
		"cut at both ends":    "x y\n" + b64("xx\u00e9 ID " + synthKey + " \u00e9")[1:38],
	} {
		if v := textViews("Exit code 1\n" + text); len(v) != 1 || !strings.Contains(v[0].text, synthKey) {
			t.Errorf("%s: %+v", name, v)
		}
	}
	// Only in the output of a failed command.
	for _, text := range []string{"x y\n" + enc, "Exit code one\n" + enc, "x y\n" + enc + "[exit status x]", enc + "[exit status 1] [", ""} {
		if v := textViews(text); len(v) != 0 {
			t.Errorf("other text %q: %+v", text, v)
		}
	}
}
