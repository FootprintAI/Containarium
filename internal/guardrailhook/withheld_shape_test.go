package guardrailhook

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/guardrail"
	"github.com/footprintai/containarium/internal/guardrail/guardrailtest"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// The agent checks a replacement against the shape of the tool's result and
// keeps the original when it does not fit. So a replacement leaves the
// agent's own fixed values alone, and PostToolBatch stops the turn when a
// replacement it can expect is missing, whatever the reason.

// breakableEngine answers until it is broken: PostToolUse and PostToolBatch
// of one call can then meet different engines.
type breakableEngine struct {
	guardrail.Engine
	broken bool
}

func (e *breakableEngine) Scan(ctx context.Context, req *pb.GuardrailScanRequest) (*pb.GuardrailScanResponse, error) {
	if e.broken {
		return downEngine{}.Scan(ctx, req)
	}
	return e.Engine.Scan(ctx, req)
}

// postThenBatch fires PostToolUse with resp, the engine broken when withhold
// is set, and then PostToolBatch with sent and a working engine.
func postThenBatch(t *testing.T, tool, resp, sent string, withhold bool) (replacement string, stopped bool, dir string) {
	t.Helper()
	eng := &breakableEngine{Engine: testEngine(), broken: withhold}
	h, dir := newHandler(t, func(c *Config) { c.Engine = eng })
	replacement = resultText(t, h, tool, resp)
	eng.broken = false
	out := fire(t, h, evBatch, batchCall(tool, "t1", sent))
	return replacement, out.Decision == decisionBlock, dir
}

func readWithNotText(content, notText string) string {
	return `{"type":"text","file":{"filePath":"/w/a","content":` + q(content) + `,"numLines":1,"startLine":1,"totalLines":1,"notText":` + q(notText) + `}}`
}

func gitWith(op string) string {
	return `{"stdout":` + q("on it "+synthKey) + `,"stderr":"","interrupted":false,"isImage":false,"gitOperation":` + op + `}`
}

func TestReplacement_KeepsTheAgentsFixedValues(t *testing.T) {
	for name, tc := range map[string]struct{ tool, resp, keep string }{
		"notText nul":      {"Read", readWithNotText("a "+synthKey, "nul"), `"notText":"nul"`},
		"notText utf16be":  {"Read", readWithNotText("a "+synthKey, "utf16be"), `"notText":"utf16be"`},
		"notText not_utf8": {"Read", readWithNotText("a "+synthKey, "not_utf8"), `"notText":"not_utf8"`},
		"commit":           {"Bash", gitWith(`{"commit":{"sha":"590a449","kind":"cherry-picked","branch":"master"}}`), `"kind":"cherry-picked"`},
		"branch":           {"Bash", gitWith(`{"branch":{"ref":"other","action":"merged"}}`), `"action":"merged"`},
		"pull request":     {"Bash", gitWith(`{"pr":{"number":12,"url":"https://example.com/12","action":"created"}}`), `"action":"created"`},
	} {
		for _, withhold := range []bool{true, false} {
			got, _, _ := postThenBatch(t, tc.tool, tc.resp, `"x"`, withhold)
			want := "[[AWS_ACCESS_KEY_ID:"
			if withhold {
				want = withheldNoticeText
			}
			if !strings.Contains(got, tc.keep) || !strings.Contains(got, want) || strings.Contains(got, synthKey) {
				t.Errorf("%s, withheld %v: got %q", name, withhold, got)
			}
		}
	}
	// Nor does a marker go there, whatever the engine finds.
	h, _ := newHandler(t, func(c *Config) {
		c.Engine = testEngine(guardrailtest.Mark{Literal: "merged", Kind: pb.GuardrailKind_GUARDRAIL_KIND_PII, Type: "PERSON"})
	})
	if got := resultText(t, h, "Bash", gitWith(`{"branch":{"ref":"other","action":"merged"}}`)); !strings.Contains(got, `"action":"merged"`) {
		t.Errorf("got %q", got)
	}
	// The value in the same place that is no such word, and the same field
	// anywhere else, are text.
	for name, tc := range map[string]struct{ tool, resp string }{
		"not a word":        {"Read", readWithNotText("a", "key "+synthKey)},
		"too long":          {"Read", readWithNotText("a", "abcdefghijklmnopqrstu")},
		"another tool":      {"Bash", readWithNotText("a", "nul")},
		"another place":     {"Read", `{"type":"text","notText":"nul","file":{"content":"a"}}`},
		"another field":     {"Bash", gitWith(`{"commit":{"branch":"master"}}`)},
		"another operation": {"Bash", `{"stdout":"a","kind":"committed"}`},
	} {
		got, _, _ := postThenBatch(t, tc.tool, tc.resp, `"x"`, true)
		for _, raw := range []string{synthKey, "abcdefghijklmnopqrstu", `"nul"`, `"master"`, `"committed"`} {
			if strings.Contains(got, raw) {
				t.Errorf("%s: %s is left in %q", name, raw, got)
			}
		}
	}
}

// A withheld result the agent did not use. By then the agent has written a
// space for each NUL, so the engine finds nothing in it.
func TestBatch_StopsWhenTheNoticeIsMissing(t *testing.T) {
	split := strings.Join(strings.Split(synthKey, ""), "\x00")
	spaced := q("1\tkey " + strings.ReplaceAll(split, "\x00", " "))
	for name, tc := range map[string]struct{ tool, resp, sent string }{
		"Read":                    {"Read", readWithNotText(split, "nul"), spaced},
		"a shape not known today": {"Bash", `{"stdout":` + q(split) + `,"newField":"one_of_three"}`, spaced},
		"clean text":              {"Bash", `{"stdout":"an ordinary line","newField":"one_of_three"}`, `"an ordinary line"`},
		"MCP":                     {"mcp__srv__get", `[{"type":"text","text":` + q(split) + `}]`, `[{"type":"text","text":` + spaced + `}]`},
		"no replacement asked":    {"FutureTool", `{"data":` + q(split) + `}`, spaced},
	} {
		_, stopped, dir := postThenBatch(t, tc.tool, tc.resp, tc.sent, true)
		if !stopped {
			t.Errorf("%s: the turn went on", name)
		}
		if !hasRow(spoolRows(t, dir), pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_NOT_SCANNED_TURN_STOPPED, "") {
			t.Errorf("%s: rows %v", name, spoolRows(t, dir))
		}
	}
}

// Results in which the notice cannot show, because the agent sends none of
// the text it replaced: the scan at the batch decides, as before.
func TestBatch_GoesOnWhenNoNoticeCanShow(t *testing.T) {
	for name, tc := range map[string]struct{ tool, resp, sent string }{
		"empty file":     {"Read", `{"type":"text","file":{"filePath":"/w/a","content":"","numLines":1}}`, `"Warning: the file exists but is empty"`},
		"unchanged file": {"Read", `{"type":"file_unchanged","file":{"filePath":"/w/a"}}`, `"File unchanged since last read"`},
		"no match":       {"Bash", `{"stdout":"","stderr":"","returnCodeInterpretation":"No matches found","exitMeaning":"no_match"}`, `"(Bash completed with no output)"`},
		"quiet git":      {"Bash", `{"stdout":"","stderr":"","gitOperation":{"branch":{"ref":"other","action":"merged"}}}`, `"(Bash completed with no output)"`},
		"other tool":     {"FutureTool", `{"data":"an ordinary line"}`, `"an ordinary line"`},
	} {
		if _, stopped, _ := postThenBatch(t, tc.tool, tc.resp, tc.sent, true); stopped {
			t.Errorf("%s: the turn was stopped", name)
		}
	}
}

// A redacted result the agent did not use. The engine finds a plain value
// again. In the other forms it finds nothing: a space for each NUL, or line
// numbers in encoded text.
func TestBatch_StopsWhenARedactionWasNotUsed(t *testing.T) {
	const unredacted, stoppedRow = pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_UNREDACTED_AT_BATCH, pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_NOT_SCANNED_TURN_STOPPED
	split := strings.Join(strings.Split(synthKey, ""), "\x00")
	enc := mimeB64("the key is " + synthKey + strings.Repeat(" more text", 20))
	numbered := "1\t" + strings.ReplaceAll(strings.TrimSpace(enc), "\n", "\n2\t")
	bash := func(s string) string { return `{"stdout":` + q(s) + `,"stderr":"","isImage":false}` }
	for name, tc := range map[string]struct {
		tool, resp, sent string
		row              pb.GuardrailHookOutcome
	}{
		"Read, plain":  {"Read", readWithNotText("key "+synthKey, "nul"), "1\tkey " + synthKey, unredacted},
		"Read, NUL":    {"Read", readWithNotText("key "+split, "nul"), "1\tkey " + strings.ReplaceAll(split, "\x00", " "), stoppedRow},
		"Read, base64": {"Read", readWithNotText(enc, "nul"), numbered, stoppedRow},
		"Bash, plain":  {"Bash", bash("key " + synthKey), "key " + synthKey, unredacted},
		"Bash, NUL":    {"Bash", bash("key " + split), "key " + strings.ReplaceAll(split, "\x00", " "), stoppedRow},
		"Edit, plain":  {"Edit", `{"filePath":` + q("/w/"+synthKey) + `}`, "updated /w/" + synthKey, unredacted},
	} {
		got, stopped, dir := postThenBatch(t, tc.tool, tc.resp, q(tc.sent), false)
		if !strings.Contains(got, "[[AWS_ACCESS_KEY_ID:") || !stopped {
			t.Errorf("%s: replacement %q, stopped %v", name, got, stopped)
		}
		if !hasRow(spoolRows(t, dir), tc.row, "") {
			t.Errorf("%s: rows %v", name, spoolRows(t, dir))
		}
	}
}

// passwordEngine finds its value only after "=", as an engine finds a password
// in a settings file: the same word in a path or a sentence is no finding.
func passwordEngine(value string) guardrail.Engine {
	return testEngine(guardrailtest.Mark{Literal: "=" + value, Kind: pb.GuardrailKind_GUARDRAIL_KIND_SECRET, Type: "PASSWORD"})
}

// The markers of a redaction are missing because the agent does not send that
// text, or cuts it off. No reason to stop, also when the redacted word is in
// what it does send.
func TestBatch_GoesOnWhenNoMarkerCanShow(t *testing.T) {
	split := func(s string) string { return strings.Join(strings.Split(s, ""), "\x00") }
	edit := func(path, file string) string {
		return `{"filePath":` + q(path) + `,"oldString":"x","newString":"y","originalFile":` + q(file) + `,"structuredPatch":[]}`
	}
	updated := func(path string) string { return q("The file " + path + " has been updated successfully.") }
	const persisted = `,"stderr":"","isImage":false,"persistedOutputPath":"/s/out.txt","persistedOutputSize":113000}`
	cut := q("Output too large (113KB). Preview:\nservice inventory-db starts\n...")
	for name, tc := range map[string]struct{ value, tool, resp, sent string }{
		"compose.yml":      {"inventory-db", "Edit", edit("/w/inventory-db/compose.yml", "POSTGRES_PASSWORD=inventory-db\n"), updated("/w/inventory-db/compose.yml")},
		"app.env":          {"containarium", "Edit", edit("/w/containarium/app.env", "DB_PASSWORD=containarium\n"), updated("/w/containarium/app.env")},
		"conf.toml":        {"Inventory42", "Edit", edit("/w/Inventory42/conf.toml", "password =Inventory42\n"), updated("/w/Inventory42/conf.toml")},
		"README":           {"Containarium", "Edit", edit("/w/Containarium/README.md", "By =Containarium.\n"), updated("/w/Containarium/README.md")},
		"Edit, with NULs":  {"containarium", "Edit", edit("/w/containarium/app.env", "x"+split("=containarium")), updated("/w/containarium/app.env")},
		"Write, with NULs": {"containarium", "Write", `{"type":"create","filePath":"/w/containarium/a","content":` + q(split("=containarium")) + `}`, updated("/w/containarium/a")},
		"a plain value":    {"containarium", "Bash", `{"stdout":"DB_PASSWORD=containarium","stderr":""}`, q("containarium")},
		"cut log":          {"inventory-db", "Bash", `{"stdout":` + q("service inventory-db starts\nDB_PASSWORD=inventory-db\n") + persisted, cut},
		// With a raised output limit PostToolUse gets no persistedOutputPath, and
		// the agent saves the output after it.
		"saved later, NULs": {"inventory-db", "Bash", `{"stdout":` + q("service starts\nDB_PASSWORD"+split("=inventory-db")) + `,"stderr":"","isImage":false}`,
			q("<persisted-output>\nOutput too large (58.6KB). Full output saved to: /s/out.txt\n\nPreview (first 2KB):\nservice starts\n...\n</persisted-output>")},
		"cut log, NULs": {"inventory-db", "Bash", `{"stdout":` + q("service inventory-db starts\nDB_PASSWORD"+split("=inventory-db")) + persisted, cut},
	} {
		h, _ := newHandler(t, func(c *Config) { c.Engine = passwordEngine(tc.value) })
		if got := resultText(t, h, tc.tool, tc.resp); !strings.Contains(got, "[[PASSWORD:") {
			t.Errorf("%s: no marker in %q", name, got)
		}
		if out := fire(t, h, evBatch, batchCall(tc.tool, "t1", tc.sent)); out.Decision != "" {
			t.Errorf("%s: the turn was stopped: %+v", name, out)
		}
	}
	h, _ := newHandler(t, nil)
	sent := resultText(t, h, "Read", readWithNotText("a "+synthKey+" b", "nul"))
	if out := fire(t, h, evBatch, batchCall("Read", "t1", sent)); out.Decision != "" {
		t.Errorf("a used redaction stopped the turn: %+v", out)
	}
}

// The note of a call and the records hold nothing that comes from a value but
// its marker: with the markers taken out they are the same for two values.
// Once the batch is decided the markers are gone too.
func TestCallNote_HoldsNothingOfAValue(t *testing.T) {
	notes := func(dir string) (all string) {
		entries, _ := os.ReadDir(filepath.Join(dir, callsDir))
		for _, e := range entries {
			b, err := os.ReadFile(filepath.Join(dir, callsDir, e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			all += string(b)
		}
		return all
	}
	seen := map[string]bool{}
	for _, value := range []string{"hunter42", "zebra-19", strings.Join(strings.Split("tiger777", ""), "\x00")} {
		h, dir := newHandler(t, func(c *Config) { c.Engine = passwordEngine(strings.ReplaceAll(value, "\x00", "")) })
		sent := resultText(t, h, "Read", readWithNotText("\x00P="+value, "nul"))
		note := markerRE.ReplaceAllString(notes(dir), "<M>")
		note = strings.Replace(note, `,"hidden_value":true`, "", 1)
		if note == "" {
			t.Fatal("no note")
		}
		rows := ""
		for _, r := range spoolRows(t, dir) {
			rows += markerRE.ReplaceAllString(strings.Join([]string{r.GetOutcome().String(), r.GetType(), r.GetExcerpt(), r.GetDetail()}, "|"), "<M>") + "\n"
		}
		seen[note+rows] = true
		fire(t, h, evBatch, batchCall("Read", "t1", sent))
		if left := notes(dir); left != `{"scanned":true}` {
			t.Errorf("the note of a decided batch: %s", left)
		}
	}
	if len(seen) != 1 {
		t.Errorf("notes and records differ with the value: %v", seen)
	}
	// Also when the turn was stopped.
	if _, stopped, dir := postThenBatch(t, "Read", readWithNotText("a", "nul"), `"a"`, true); !stopped || markerRE.MatchString(notes(dir)) {
		t.Errorf("stopped %v, note %q", stopped, notes(dir))
	}
}

// With the hook installed twice on one state directory, the second
// PostToolBatch decides like the first: a finding in a result PostToolUse
// scanned is recorded and does not stop the turn.
func TestBatch_TwiceForOneCall(t *testing.T) {
	h, dir := newHandler(t, nil)
	sent := resultText(t, h, "mcp__srv__get", `[{"type":"text","text":`+q("a "+synthKey)+`}]`)
	sent = strings.Replace(sent, `"a `, `"saved to /s/`+synthEmail+`.txt, a `, 1)
	for i := 1; i <= 2; i++ {
		if out := fire(t, h, evBatch, batchCall("mcp__srv__get", "t1", sent)); out.Decision != "" {
			t.Errorf("batch %d stopped the turn: %+v", i, out)
		}
	}
	if !hasRow(spoolRows(t, dir), pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_UNREDACTED_AT_BATCH, "EMAIL") {
		t.Error("the finding is not recorded")
	}
	// No note is written for a call that had none.
	h, dir = newHandler(t, nil)
	fire(t, h, evBatch, batchCall("Bash", "t1", q("a")))
	if entries, _ := os.ReadDir(filepath.Join(dir, callsDir)); len(entries) != 0 {
		t.Errorf("%d notes", len(entries))
	}
}

func TestSavedOutput_OnlyOfACommand(t *testing.T) {
	sent := []byte(q("<persisted-output>\nOutput too large (58.6KB)."))
	if !savedOutput(bashTool, sent) || savedOutput("Read", sent) || savedOutput(bashTool, []byte(`"Output too large"`)) {
		t.Error("savedOutput")
	}
}
