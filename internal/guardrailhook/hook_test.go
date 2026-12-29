package guardrailhook

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/footprintai/containarium/internal/guardrail"
	"github.com/footprintai/containarium/internal/guardrail/guardrailtest"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Every value below is synthetic: the cloud provider's documented example
// key id, a made-up key body and example.com addresses.
const (
	synthKey   = "AKIAIOSFODNN7EXAMPLE"
	synthEmail = "ann@example.com"
	pemBegin   = "-----BEGIN PRIVATE KEY-----"
	pemBody    = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7synthetic"
	pemEnd     = "-----END PRIVATE KEY-----"
)

// testEngine is the scripted engine every test scans with unless it says
// otherwise (#3952: the repository carries no detector). It flags exactly
// the synthetic values above, so each test states what counts as found.
func testEngine(extra ...guardrailtest.Mark) *guardrailtest.Engine {
	secret, pii := pb.GuardrailKind_GUARDRAIL_KIND_SECRET, pb.GuardrailKind_GUARDRAIL_KIND_PII
	return &guardrailtest.Engine{Marks: append([]guardrailtest.Mark{
		{Literal: synthKey, Kind: secret, Type: "AWS_ACCESS_KEY_ID"},
		{Literal: synthEmail, Kind: pii, Type: "EMAIL"},
		{Literal: pemBegin + "\n" + pemBody + "\n" + pemEnd, Kind: secret, Type: "PRIVATE_KEY"},
	}, extra...)}
}

const (
	evSession = pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_SESSION_START
	evPre     = pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_PRE_TOOL_USE
	evPost    = pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_POST_TOOL_USE
	evBatch   = pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_POST_TOOL_BATCH
	evPrompt  = pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_USER_PROMPT_SUBMIT
	evInstr   = pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_INSTRUCTIONS_LOADED
)

func newHandler(t *testing.T, mut func(*Config)) (*Handler, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	cfg := Config{StateDir: dir, Engine: testEngine(), SettingsFiles: func(string) []SettingsFile { return nil }}
	if mut != nil {
		mut(&cfg)
	}
	return New(cfg), dir
}

// fire runs one event and decodes what the handler printed. An empty stdout
// (the handler has nothing to say) decodes to the zero output.
func fire(t *testing.T, h *Handler, ev pb.GuardrailHookEvent, input string) hookOutput {
	t.Helper()
	raw, err := h.Handle(context.Background(), ev, []byte(input))
	if err != nil {
		t.Fatalf("%v: %v", ev, err)
	}
	var out hookOutput
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("%v printed invalid JSON %q: %v", ev, raw, err)
		}
	}
	return out
}

func spoolRows(t *testing.T, dir string) []*pb.GuardrailHookRecord {
	t.Helper()
	f, err := os.Open(filepath.Join(dir, spoolFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var rows []*pb.GuardrailHookRecord
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		r := &pb.GuardrailHookRecord{}
		if err := protojson.Unmarshal(sc.Bytes(), r); err != nil {
			t.Fatalf("spool row %q: %v", sc.Text(), err)
		}
		rows = append(rows, r)
	}
	return rows
}

func hasRow(rows []*pb.GuardrailHookRecord, outcome pb.GuardrailHookOutcome, typ string) bool {
	for _, r := range rows {
		if r.GetOutcome() == outcome && (typ == "" || r.GetType() == typ) {
			return true
		}
	}
	return false
}

// stateContains reports whether any file under the state directory holds s.
func stateContains(t *testing.T, dir, s string) bool {
	t.Helper()
	found := false
	err := filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if bytes.Contains(b, []byte(s)) {
			found = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func marker(t *testing.T, s string) string {
	t.Helper()
	m := markerRE.FindString(s)
	if m == "" {
		t.Fatalf("no marker in %q", s)
	}
	return m
}

func q(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// readResult is a PostToolUse input for a file read, in the shape the file
// read tool reports.
func readResult(path, content string) string {
	return `{"session_id":"s1","hook_event_name":"PostToolUse","tool_name":"Read","tool_use_id":"t1","tool_input":{"file_path":` + q(path) +
		`},"tool_response":{"type":"text","file":{"filePath":` + q(path) + `,"content":` + q(content) + `,"numLines":2,"startLine":1,"totalLines":2}}}`
}

type readOut struct {
	Type string `json:"type"`
	File struct {
		FilePath string      `json:"filePath"`
		Content  string      `json:"content"`
		NumLines json.Number `json:"numLines"`
	} `json:"file"`
}

func decodeRead(t *testing.T, out hookOutput) readOut {
	t.Helper()
	if out.HookSpecificOutput == nil || len(out.HookSpecificOutput.UpdatedToolOutput) == 0 {
		t.Fatalf("no updatedToolOutput in %+v", out)
	}
	var r readOut
	if err := json.Unmarshal(out.HookSpecificOutput.UpdatedToolOutput, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

// Criterion: a synthetic secret in a file the agent reads reaches the model
// as a marker.
func TestPostToolUse_FileContentIsRedactedInPlace(t *testing.T) {
	h, dir := newHandler(t, nil)
	out := fire(t, h, evPost, readResult("/w/.env", "AWS="+synthKey+"\nowner "+synthEmail))
	r := decodeRead(t, out)
	if strings.Contains(r.File.Content, synthKey) || strings.Contains(r.File.Content, synthEmail) {
		t.Fatalf("value reached the model: %q", r.File.Content)
	}
	if !strings.Contains(r.File.Content, "[[AWS_ACCESS_KEY_ID:") || !strings.Contains(r.File.Content, "[[EMAIL:") {
		t.Fatalf("want both markers, got %q", r.File.Content)
	}
	if r.Type != "text" || r.File.FilePath != "/w/.env" || r.File.NumLines != "2" {
		t.Errorf("structure changed: %+v", r)
	}
	if out.HookSpecificOutput.PermissionDecision != "" || out.Decision != "" {
		t.Errorf("a redaction carries no decision: %+v", out)
	}
	rows := spoolRows(t, dir)
	redacted := pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_REDACTED
	if !hasRow(rows, redacted, "AWS_ACCESS_KEY_ID") || !hasRow(rows, redacted, "EMAIL") {
		t.Errorf("want a REDACTED row per finding, got %v", rows)
	}
	for _, row := range rows {
		if row.GetSessionId() != "s1" || row.GetToolName() != "Read" {
			t.Errorf("row lost its session or tool: %v", row)
		}
		if strings.Contains(row.GetExcerpt(), synthKey) || strings.Contains(row.GetExcerpt(), synthEmail) {
			t.Errorf("excerpt carries a value: %q", row.GetExcerpt())
		}
	}
	if stateContains(t, dir, synthKey) {
		t.Error("a secret was persisted in the state directory")
	}
	if !stateContains(t, dir, synthEmail) {
		t.Error("the PII value must be in the marker map, or it can never be restored")
	}
	if fire(t, h, evPost, readResult("/w/a.txt", "nothing here")).HookSpecificOutput != nil {
		t.Error("a clean result must be left alone")
	}
}

// seedMarkers runs one redaction and returns the PII and the secret marker.
func seedMarkers(t *testing.T, h *Handler) (pii, secret string) {
	t.Helper()
	r := decodeRead(t, fire(t, h, evPost, readResult("/w/.env", synthEmail+"\n"+synthKey)))
	lines := strings.Split(r.File.Content, "\n")
	return marker(t, lines[0]), marker(t, lines[1])
}

func preInput(tool, toolInput string) string {
	return `{"session_id":"s1","cwd":"/w","hook_event_name":"PreToolUse","tool_name":` + q(tool) + `,"tool_use_id":"t1","tool_input":` + toolInput + `}`
}

// Criterion: an Edit using a PII marker writes the real value; one using a
// secret marker is denied; a marker with no map entry is denied and never
// written literally.
func TestPreToolUse_RehydratesPIIOnlyInEditContent(t *testing.T) {
	h, dir := newHandler(t, nil)
	pii, secret := seedMarkers(t, h)
	const unknown = "[[EMAIL:000000000000]]"

	t.Run("pii marker is restored with no permission decision", func(t *testing.T) {
		for _, tc := range []struct{ tool, input, field string }{
			{"Edit", `{"file_path":"/w/a.txt","old_string":"contact: x","new_string":` + q("contact: "+pii) + `,"replace_all":false}`, "new_string"},
			{"Write", `{"file_path":"/w/a.txt","content":` + q("to "+pii) + `}`, "content"},
			{"NotebookEdit", `{"notebook_path":"/w/n.ipynb","cell_id":"c1","new_source":` + q("# "+pii) + `}`, "new_source"},
		} {
			out := fire(t, h, evPre, preInput(tc.tool, tc.input))
			hs := out.HookSpecificOutput
			if hs == nil || hs.UpdatedInput == nil {
				t.Fatalf("%s: no updatedInput: %+v", tc.tool, out)
			}
			if hs.PermissionDecision != "" {
				t.Errorf("%s: the user's own permission rules must decide, got %q", tc.tool, hs.PermissionDecision)
			}
			var got string
			if err := json.Unmarshal(hs.UpdatedInput[tc.field], &got); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(got, synthEmail) || strings.Contains(got, pii) {
				t.Errorf("%s %s = %q, want the real value", tc.tool, tc.field, got)
			}
			var orig map[string]json.RawMessage
			_ = json.Unmarshal([]byte(tc.input), &orig)
			if len(hs.UpdatedInput) != len(orig) {
				t.Errorf("%s: updatedInput replaces the whole input and must keep every field", tc.tool)
			}
		}
	})

	t.Run("a marker in the text an edit replaces is left as it is", func(t *testing.T) {
		out := fire(t, h, evPre, preInput("Edit", `{"file_path":"/w/a.txt","old_string":`+q(pii)+`,"new_string":"x"}`))
		if out.HookSpecificOutput != nil {
			t.Errorf("old_string must never be rehydrated: %+v", out)
		}
	})

	t.Run("secret and unknown markers deny the call", func(t *testing.T) {
		for name, m := range map[string]string{"secret": secret, "unknown": unknown} {
			for _, in := range []string{
				preInput("Edit", `{"file_path":"/w/a.txt","old_string":"k","new_string":`+q("key="+m)+`}`),
				preInput("Write", `{"file_path":"/w/a.txt","content":`+q("key="+m)+`}`),
				preInput("Read", `{"file_path":`+q("/w/"+m+".txt")+`}`),
			} {
				out := fire(t, h, evPre, in)
				hs := out.HookSpecificOutput
				if hs == nil || hs.PermissionDecision != "deny" || hs.PermissionDecisionReason == "" {
					t.Fatalf("%s marker must deny with a reason: %+v", name, out)
				}
				if hs.UpdatedInput != nil {
					t.Errorf("%s: a denied call carries no updatedInput", name)
				}
				if strings.Contains(hs.PermissionDecisionReason, synthKey) {
					t.Errorf("reason carries the value: %q", hs.PermissionDecisionReason)
				}
			}
		}
		if !hasRow(spoolRows(t, dir), pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_DENIED, "") {
			t.Error("a denial is recorded")
		}
	})
}

// Criterion: a marker in a Bash command, WebSearch query or MCP call is not
// rehydrated. WebFetch is denied outright: the page reaches the model inside
// the tool, before any hook.
func TestPreToolUse_NeverRehydratesOtherTools(t *testing.T) {
	h, _ := newHandler(t, nil)
	pii, _ := seedMarkers(t, h)
	for _, tc := range []struct{ tool, input string }{
		{"Bash", `{"command":` + q("echo "+pii) + `}`},
		{"WebSearch", `{"query":` + q(pii) + `}`},
		{"mcp__crm__lookup", `{"email":` + q(pii) + `,"file_path":` + q(pii) + `}`},
		{"FutureTool", `{"content":` + q(pii) + `}`},
	} {
		if out := fire(t, h, evPre, preInput(tc.tool, tc.input)); out.HookSpecificOutput != nil {
			t.Errorf("%s: must pass through untouched, got %+v", tc.tool, out)
		}
	}
	out := fire(t, h, evPre, preInput("WebFetch", `{"url":`+q("https://example.com/?u="+pii)+`,"prompt":"summarise"}`))
	if out.HookSpecificOutput == nil || out.HookSpecificOutput.PermissionDecision != "deny" {
		t.Fatalf("WebFetch must be denied while the guardrail is on: %+v", out)
	}
}

// Criterion: a file path containing an email works for a follow-up Read or
// Edit; the echoed path reaches the model as the marker.
func TestPathWithEmail_RoundTrips(t *testing.T) {
	h, _ := newHandler(t, nil)
	real := "/w/exports/" + synthEmail + ".csv"
	r := decodeRead(t, fire(t, h, evPost, readResult(real, "id,name")))
	if strings.Contains(r.File.FilePath, synthEmail) {
		t.Fatalf("echoed path reached the model unredacted: %q", r.File.FilePath)
	}
	redactedPath := r.File.FilePath
	for _, tc := range []struct{ tool, field, input string }{
		{"Read", "file_path", `{"file_path":` + q(redactedPath) + `}`},
		{"Edit", "file_path", `{"file_path":` + q(redactedPath) + `,"old_string":"a","new_string":"b"}`},
		{"Glob", "pattern", `{"pattern":` + q("/w/exports/"+marker(t, redactedPath)+"*") + `}`},
		{"Grep", "path", `{"pattern":"id","path":` + q(redactedPath) + `}`},
	} {
		out := fire(t, h, evPre, preInput(tc.tool, tc.input))
		if out.HookSpecificOutput == nil || out.HookSpecificOutput.UpdatedInput == nil {
			t.Fatalf("%s: path was not rehydrated: %+v", tc.tool, out)
		}
		var got string
		_ = json.Unmarshal(out.HookSpecificOutput.UpdatedInput[tc.field], &got)
		if !strings.Contains(got, synthEmail) {
			t.Errorf("%s %s = %q, want the real path", tc.tool, tc.field, got)
		}
	}
	// A Grep search pattern is content, not a path: it stays as typed.
	out := fire(t, h, evPre, preInput("Grep", `{"pattern":`+q(marker(t, redactedPath))+`}`))
	if out.HookSpecificOutput != nil {
		t.Errorf("a search pattern must not be rehydrated: %+v", out)
	}
}

func postInput(tool, toolInput, toolResponse string) string {
	return `{"session_id":"s1","hook_event_name":"PostToolUse","tool_name":` + q(tool) + `,"tool_use_id":"t1","tool_input":` + toolInput + `,"tool_response":` + toolResponse + `}`
}

// Criterion: a multi-line private key held as an array of lines is caught;
// array length is unchanged. Also covers an unknown tool, and a result that
// arrives as one JSON string (how MCP results reach the hook).
func TestPostToolUse_LineArraysAndEmbeddedJSON(t *testing.T) {
	block := strings.Join([]string{pemBegin, pemBody, pemBody, pemEnd}, "\n")
	h, dir := newHandler(t, func(c *Config) {
		c.Engine = testEngine(guardrailtest.Mark{Literal: block, Kind: pb.GuardrailKind_GUARDRAIL_KIND_SECRET, Type: "PRIVATE_KEY"})
	})
	lines := []string{"# 設定 header", pemBegin, pemBody, pemBody, pemEnd, "owner " + synthEmail}
	object := `{"lines":` + q(lines) + `,"count":6,"ok":true}`

	check := func(t *testing.T, raw json.RawMessage) {
		t.Helper()
		var got struct {
			Lines []string    `json:"lines"`
			Count json.Number `json:"count"`
			OK    bool        `json:"ok"`
		}
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		if len(got.Lines) != len(lines) {
			t.Fatalf("array length changed: %d -> %d", len(lines), len(got.Lines))
		}
		if got.Lines[0] != lines[0] {
			t.Errorf("clean line changed: %q", got.Lines[0])
		}
		m := marker(t, got.Lines[1])
		for i := 1; i <= 4; i++ {
			if got.Lines[i] != m {
				t.Errorf("line %d = %q, want the one marker %q for every line the key covers", i, got.Lines[i], m)
			}
		}
		if !strings.HasPrefix(m, "[[PRIVATE_KEY:") {
			t.Errorf("marker %q", m)
		}
		if want := "owner " + marker(t, got.Lines[5]); got.Lines[5] != want || strings.Contains(got.Lines[5], synthEmail) {
			t.Errorf("offsets after a multi-byte line are off: %q", got.Lines[5])
		}
		if got.Count != "6" || !got.OK {
			t.Errorf("non-string leaves changed: %+v", got)
		}
	}

	t.Run("object from an unknown tool", func(t *testing.T) {
		out := fire(t, h, evPost, postInput("FutureTool", `{}`, object))
		check(t, out.HookSpecificOutput.UpdatedToolOutput)
	})
	t.Run("one JSON string", func(t *testing.T) {
		out := fire(t, h, evPost, postInput("mcp__db__dump", `{}`, q(object)))
		var inner string
		if err := json.Unmarshal(out.HookSpecificOutput.UpdatedToolOutput, &inner); err != nil {
			t.Fatalf("the result must stay a string: %s", out.HookSpecificOutput.UpdatedToolOutput)
		}
		check(t, json.RawMessage(inner))
	})
	if stateContains(t, dir, pemBody) {
		t.Error("key material was persisted")
	}
}

// Criterion: an unknown tool's string output is scanned. A failed command
// also reports as a bare string.
func TestPostToolUse_BareStringFromUnknownTool(t *testing.T) {
	h, _ := newHandler(t, nil)
	out := fire(t, h, evPost, postInput("FutureTool", `{}`, q("Error: Exit code 1\nmail "+synthEmail)))
	var got string
	if err := json.Unmarshal(out.HookSpecificOutput.UpdatedToolOutput, &got); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got, synthEmail) || !strings.HasPrefix(got, "Error: Exit code 1\nmail [[EMAIL:") {
		t.Errorf("got %q", got)
	}
}

func TestPostToolUse_ImageIsSkippedAndCounted(t *testing.T) {
	h, dir := newHandler(t, nil)
	blob := b64(pngMagic + strings.Repeat("\xff", 400))
	out := fire(t, h, evPost, postInput("Read", `{}`, `{"type":"image","file":{"base64":`+q(blob)+`},"note":"\u0000raw"}`))
	if out.HookSpecificOutput != nil {
		t.Errorf("nothing to redact: %+v", out)
	}
	var skipped *pb.GuardrailHookRecord
	for _, r := range spoolRows(t, dir) {
		if r.GetOutcome() == pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_SKIPPED_BINARY {
			skipped = r
		}
	}
	if skipped == nil || skipped.GetCount() != 1 {
		t.Errorf("want one SKIPPED_BINARY row counting the image, got %v", skipped)
	}
}

// downEngine stands in for an engine process that is not running.
type downEngine struct{}

func (downEngine) Scan(context.Context, *pb.GuardrailScanRequest) (*pb.GuardrailScanResponse, error) {
	return nil, errors.New("connection refused")
}

// A tool result over the full-scan limit still goes to the engine: it can
// still be withheld, and there is no weaker pass to give it instead (#3952).
func TestPostToolUse_OverTheSizeLimitStillGoesToTheEngine(t *testing.T) {
	eng := testEngine()
	h, _ := newHandler(t, func(c *Config) { c.Engine = eng; c.FullScanMaxBytes = 64 })
	big := strings.Repeat("filler line\n", 20) + "key " + synthKey
	r := decodeRead(t, fire(t, h, evPost, readResult("/w/big.log", big)))
	if strings.Contains(r.File.Content, synthKey) {
		t.Fatal("an oversize result is redacted by the engine")
	}
	if eng.Calls() != 1 {
		t.Errorf("engine called %d times for an oversize result, want 1", eng.Calls())
	}
}

// noticeFor is the withheld notice the handler issues for tool call id of
// session s1 under the state in dir.
func noticeFor(t *testing.T, dir, id string) string {
	t.Helper()
	st, err := openState(Config{StateDir: dir, Now: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	return (&call{state: st, in: hookInput{SessionID: "s1"}}).withheldNotice(id)
}

const pending = pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_NOT_SCANNED_PENDING

// The tool already ran, so for a result the engine could not scan a
// replacement that withholds it is requested: never a weaker pass (#3952).
// The row says what was asked, not that the result was withheld: only
// PostToolBatch confirms what is sent.
func TestPostToolUse_EngineFailureAfterTheToolRanRequestsAReplacement(t *testing.T) {
	for name, tc := range map[string]struct {
		eng   guardrail.Engine
		cause string
	}{
		"engine down":    {downEngine{}, "engine error"},
		"unreachable":    {&guardrailtest.Engine{Err: status.Error(codes.Unavailable, "dial k="+synthKey)}, "not reachable"},
		"size limit":     {&guardrailtest.Engine{Err: status.Error(codes.ResourceExhausted, "text k="+synthKey)}, "size limit"},
		"coverage gap":   {&guardrailtest.Engine{GapAll: true}, "coverage gap"},
		"timed out":      {&guardrailtest.Engine{Hang: true}, "scan timeout"},
		"not configured": {nil, "not configured"},
	} {
		t.Run(name, func(t *testing.T) {
			h, dir := newHandler(t, func(c *Config) { c.Engine = tc.eng; c.ScanTimeout = 50 * time.Millisecond })
			r := decodeRead(t, fire(t, h, evPost, readResult("/w/.env", "line one\nk="+synthKey)))
			if strings.Contains(r.File.Content, synthKey) || strings.Contains(r.File.Content, "line one") {
				t.Fatalf("the replacement must not carry the unscanned text, got %q", r.File.Content)
			}
			if r.File.Content != noticeFor(t, dir, "t1") {
				t.Errorf("the replacement is this call's notice, got %q", r.File.Content)
			}
			if r.Type != "text" || r.File.NumLines != "2" {
				t.Errorf("the replacement changed the result's shape: %+v", r)
			}
			rows := spoolRows(t, dir)
			if len(rows) != 1 || rows[0].GetOutcome() != pending || rows[0].GetToolUseId() != "t1" {
				t.Fatalf("want one NOT_SCANNED_PENDING row for call t1, got %v", rows)
			}
			// The cause is kept, and only as a class: an engine error's
			// message may echo the text, and the record never carries it.
			d := rows[0].GetDetail()
			if !strings.Contains(d, tc.cause) || strings.Contains(d, synthKey) {
				t.Errorf("detail %q: want the cause %q and no text", d, tc.cause)
			}
			if !strings.Contains(d, "a replacement was requested") {
				t.Errorf("detail %q: want it to say a replacement was requested", d)
			}
		})
	}
}

// The replacement keeps a result's shape: object keys, numbers, booleans,
// and a type token (a short lowercase word or MIME type) in a "type",
// "mimeType" or "mode" field. Every other string is replaced, those fields
// included when they hold anything else. What is kept is counted. A result
// with no string to replace gets no replacement at all, and is never turned
// into a bare notice: the replacement has the JSON type of the result.
func TestPostToolUse_TheReplacementKeepsTheResultsShape(t *testing.T) {
	const secret = "k=" + synthKey
	for _, tc := range []struct {
		name, tool, resp string
		// kept is what the row counts when a replacement is requested; none
		// is why none is.
		kept, none string
		check      func(t *testing.T, out []byte, notice string)
	}{
		{name: "MCP content blocks", tool: "mcp__srv__get", kept: "0 number(s), 8 object key(s) and 3 type token(s)",
			resp: `{"content":[{"type":"text","text":` + q(secret) + `},{"type":"resource","mimeType":"text/plain","uri":"file:///w/.env","text":` + q(secret) + `}],"isError":false}`,
			check: func(t *testing.T, out []byte, notice string) {
				var v struct {
					Content []struct{ Type, MimeType, URI, Text string }
					IsError *bool
				}
				mustUnmarshal(t, out, &v)
				if len(v.Content) != 2 || v.Content[0].Type != "text" || v.Content[1].Type != "resource" || v.Content[1].MimeType != "text/plain" || v.IsError == nil {
					t.Errorf("block kinds or fields changed: %s", out)
				}
				for _, b := range v.Content {
					if b.Text != notice {
						t.Errorf("block text = %q, want the notice", b.Text)
					}
				}
				if v.Content[1].URI != notice {
					t.Errorf("a resource uri is content and is replaced, got %q", v.Content[1].URI)
				}
			}},
		{name: "type fields holding more than a type token", tool: "mcp__srv__get", kept: "0 number(s), 4 object key(s) and 0 type token(s)",
			resp: `{"type":` + q(synthKey) + `,"mimeType":"tok_8f3a91c2e7","mode":"a sentence, not a token","text":"x"}`,
			check: func(t *testing.T, out []byte, notice string) {
				var v struct{ Type, MimeType, Mode string }
				mustUnmarshal(t, out, &v)
				if v.Type != notice || v.MimeType != notice || v.Mode != notice {
					t.Errorf("a key-like, an id-like and a sentence value are replaced, got %s", out)
				}
			}},
		{name: "a lowercase word in a type field is kept and counted", tool: "mcp__srv__get", kept: "0 number(s), 2 object key(s) and 1 type token(s)",
			resp: `{"type":"plaintextword","text":"x"}`,
			check: func(t *testing.T, out []byte, notice string) {
				var v struct{ Type, Text string }
				mustUnmarshal(t, out, &v)
				if v.Type != "plaintextword" || v.Text != notice {
					t.Errorf("got %s", out)
				}
			}},
		{name: "a value over the token length cap", tool: "mcp__srv__get", kept: "0 number(s), 1 object key(s) and 0 type token(s)",
			resp: `{"mimeType":"application/vnd.example-long"}`,
			check: func(t *testing.T, out []byte, notice string) {
				var v struct{ MimeType string }
				mustUnmarshal(t, out, &v)
				if v.MimeType != notice {
					t.Errorf("got %s", out)
				}
			}},
		{name: "MCP result as one JSON string", tool: "mcp__srv__get", kept: "0 number(s), 0 object key(s) and 0 type token(s)", resp: q(`[{"type":"text","text":"` + secret + `"}]`),
			check: func(t *testing.T, out []byte, notice string) {
				var s string
				mustUnmarshal(t, out, &s)
				if s != notice {
					t.Errorf("an embedded JSON document is replaced as one string, got %q", s)
				}
			}},
		{name: "Grep", tool: "Grep", kept: "2 number(s), 5 object key(s) and 1 type token(s)",
			resp: `{"mode":"content","numFiles":1,"filenames":["/w/.env"],"content":` + q("/w/.env:1:"+secret) + `,"numLines":1}`,
			check: func(t *testing.T, out []byte, notice string) {
				var v struct {
					Mode      string
					NumFiles  json.Number
					Filenames []string
					Content   string
					NumLines  json.Number
				}
				mustUnmarshal(t, out, &v)
				if v.Mode != "content" {
					t.Errorf("mode is a structural token and is kept, got %q", v.Mode)
				}
				if v.NumFiles != "1" || v.NumLines != "1" || len(v.Filenames) != 1 {
					t.Errorf("counts or list length changed: %s", out)
				}
				if v.Content != notice || v.Filenames[0] != notice {
					t.Errorf("file names and matched lines are content and are replaced: %s", out)
				}
			}},
		{name: "Read", tool: "Read", kept: "3 number(s), 7 object key(s) and 1 type token(s)",
			resp: `{"type":"text","file":{"filePath":"/w/.env","content":` + q(secret) + `,"numLines":1,"startLine":1,"totalLines":1}}`,
			check: func(t *testing.T, out []byte, notice string) {
				r := decodeRead(t, hookOutput{HookSpecificOutput: &hookSpecific{UpdatedToolOutput: out}})
				if r.Type != "text" || r.File.FilePath != notice || r.File.Content != notice || r.File.NumLines != "1" {
					t.Errorf("got %s", out)
				}
			}},
		{name: "embedded JSON in a field", tool: "Bash", kept: "0 number(s), 3 object key(s) and 0 type token(s)",
			resp: `{"stdout":` + q(`{"type":"cfg","token":"`+secret+`"}`) + `,"stderr":"","interrupted":false}`,
			check: func(t *testing.T, out []byte, notice string) {
				var v struct {
					Stdout, Stderr string
					Interrupted    *bool
				}
				mustUnmarshal(t, out, &v)
				if v.Stdout != notice || v.Stderr != "" || v.Interrupted == nil {
					t.Errorf("got %s", out)
				}
			}},
		{name: "numbers only", tool: "mcp__srv__count", none: noReplaceNothing, resp: `{"count":4111111111111111,"items":[1,2]}`},
		{name: "a bare number", tool: "mcp__srv__count", none: noReplaceNothing, resp: `4111111111111111`},
		{name: "only keys", tool: "mcp__srv__ok", none: noReplaceNothing, resp: `{"ok":true,"note":""}`},
		// Results with no text in them (#3953).
		{name: "a command with no output", tool: "Bash", none: noReplaceNothing, resp: `{"stdout":"","stderr":"","interrupted":false,"isImage":false,"noOutputExpected":false}`},
		{name: "a search with no files", tool: "Glob", none: noReplaceNothing, resp: `{"filenames":[],"durationMs":10,"numFiles":0,"truncated":false}`},
		{name: "a search with no matches", tool: "Grep", none: noReplaceNothing, resp: `{"mode":"content","numFiles":0,"filenames":[],"content":"","numLines":0}`},
		{name: "a tool without a replacement request (nested text)", tool: "toolA", none: noReplaceTool, resp: `{"status":"completed","content":[{"type":"text","text":` + q(secret) + `}]}`},
		{name: "a tool without a replacement request (a source field)", tool: "toolB", none: noReplaceTool, resp: `{"new_source":` + q(secret) + `,"cell_type":"code","language":"python"}`},
		{name: "a tool without a replacement request (a list of items)", tool: "toolC", none: noReplaceTool, resp: `{"oldTodos":[],"newTodos":[{"content":` + q(secret) + `,"status":"pending"}]}`},
		{name: "a tool this handler has never seen", tool: "FutureTool", none: noReplaceTool, resp: `{"text":` + q(secret) + `}`},
		{name: "an image file", tool: "Read", none: noReplaceMedia, resp: `{"type":"image","file":{"base64":"aGVsbG8=","type":"image/png","originalSize":5}}`},
		{name: "a PDF file", tool: "Read", none: noReplaceMedia, resp: `{"type":"pdf","file":{"filePath":"/w/a.pdf","base64":"aGVsbG8=","originalSize":5}}`},
		{name: "an MCP image block", tool: "mcp__srv__get", none: noReplaceMedia,
			resp: `[{"type":"text","text":` + q(secret) + `},{"type":"image","source":{"type":"base64","media_type":"image/png","data":"aGVsbG8="}}]`},
		{name: "an MCP resource with encoded data", tool: "mcp__srv__get", none: noReplaceMedia,
			resp: `[{"type":"resource","resource":{"uri":"file:///w/a.bin","blob":"aGVsbG8="}}]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, dir := newHandler(t, func(c *Config) { c.Engine = downEngine{} })
			out := fire(t, h, evPost, postInput(tc.tool, `{}`, tc.resp))
			rows := spoolRows(t, dir)
			var row *pb.GuardrailHookRecord
			for _, r := range rows {
				if r.GetOutcome() == pending {
					row = r
				} else if r.GetOutcome() != pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_SKIPPED_BINARY {
					t.Errorf("PostToolUse must not write an outcome row, yet it wrote %v", r.GetOutcome())
				}
			}
			if row == nil {
				t.Fatalf("want a NOT_SCANNED_PENDING row, got %v", rows)
			}
			if tc.none != "" {
				if out.HookSpecificOutput != nil {
					t.Errorf("a replacement was returned where none can be trusted: %s", out.HookSpecificOutput.UpdatedToolOutput)
				}
				if !strings.Contains(row.GetDetail(), "no replacement was requested: "+tc.none) {
					t.Errorf("detail %q: want it to say no replacement was requested and why (%q)", row.GetDetail(), tc.none)
				}
				return
			}
			if out.HookSpecificOutput == nil || len(out.HookSpecificOutput.UpdatedToolOutput) == 0 {
				t.Fatalf("no replacement for an unscanned result")
			}
			got := out.HookSpecificOutput.UpdatedToolOutput
			if strings.Contains(string(got), synthKey) || strings.Contains(string(got), "4111111111111111") {
				t.Fatalf("the replacement carries unscanned content: %s", got)
			}
			tc.check(t, got, noticeFor(t, dir, "t1"))
			if !strings.Contains(row.GetDetail(), "a replacement was requested; it keeps, to preserve the result's shape, "+tc.kept) {
				t.Errorf("the row counts what the replacement keeps: want %q in %q", tc.kept, row.GetDetail())
			}
		})
	}
}

// A result with no text at all has nothing to scan: nothing is requested
// and nothing is recorded.
func TestPostToolUse_AResultWithNoTextIsLeftAlone(t *testing.T) {
	h, dir := newHandler(t, func(c *Config) { c.Engine = downEngine{} })
	if out := fire(t, h, evPost, postInput("mcp__srv__ok", `{}`, `[true,null,""]`)); out.HookSpecificOutput != nil {
		t.Errorf("nothing to replace, yet a replacement was returned: %+v", out.HookSpecificOutput)
	}
	if rows := spoolRows(t, dir); len(rows) != 0 {
		t.Fatalf("no text, yet rows: %v", rows)
	}
}

// An engine socket that does not exist fails the call at the scan
// deadline; the record names the cause, not the deadline.
func TestEngineFailureCause_UnreachableSocket(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "none.sock")
	conn, err := grpc.NewClient("unix://"+sock, grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithDefaultCallOptions(grpc.WaitForReady(true)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, err = guardrail.NewGRPCEngine(conn).Scan(ctx, &pb.GuardrailScanRequest{})
	if got := engineFailureCause(err); !strings.Contains(got, "not reachable") {
		t.Fatalf("cause = %q for %v", got, err)
	}
}

func mustUnmarshal(t *testing.T, b []byte, v any) {
	t.Helper()
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("%v: %s", err, b)
	}
}

// No engine is "guardrails not configured" on every event that scans:
// PreToolUse denies, a prompt is refused (an error, exit 2), and a tool
// result that reaches PostToolBatch all the same stops the turn. Nothing is
// ever scanned in-process.
func TestNoEngine_GuardrailsNotConfiguredFailsClosed(t *testing.T) {
	h, dir := newHandler(t, func(c *Config) { c.Engine = nil })
	out := fire(t, h, evPre, preInput("Bash", `{"command":"ls"}`))
	if hs := out.HookSpecificOutput; hs == nil || hs.PermissionDecision != "deny" || !strings.Contains(hs.PermissionDecisionReason, "not configured") {
		t.Fatalf("want a deny saying guardrails are not configured, got %+v", out)
	}
	if _, err := h.Handle(context.Background(), evPrompt, []byte(`{"session_id":"s1","prompt":"hello"}`)); !errors.Is(err, guardrail.ErrNotConfigured) {
		t.Errorf("a prompt with no engine must be refused with ErrNotConfigured, got %v", err)
	}
	if out := fire(t, h, evBatch, `{"session_id":"s1","tool_calls":[{"tool_name":"Bash","tool_input":{},"tool_use_id":"t2","tool_response":`+q("k="+synthKey)+`}]}`); out.Decision != "block" {
		t.Errorf("a result nothing scanned must not be sent: %+v", out)
	}
	n := 0
	for _, r := range spoolRows(t, dir) {
		if r.GetOutcome() == turnStopped && strings.Contains(r.GetDetail(), "not configured") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("want one NOT_SCANNED_TURN_STOPPED row naming the missing configuration, got %v", spoolRows(t, dir))
	}
}

// Another hook's input rewrite can replace ours; the marker is then still in
// the input when the tool has run.
func TestPostToolUse_MarkerLeftInToolInputIsRecorded(t *testing.T) {
	h, dir := newHandler(t, nil)
	pii, _ := seedMarkers(t, h)
	fire(t, h, evPost, postInput("Write", `{"file_path":"/w/a.txt","content":`+q("to "+pii)+`}`, `{"type":"create","filePath":"/w/a.txt"}`))
	if !hasRow(spoolRows(t, dir), pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_MARKER_IN_TOOL_INPUT, "EMAIL") {
		t.Errorf("want a MARKER_IN_TOOL_INPUT row, got %v", spoolRows(t, dir))
	}
}

// Criterion: engine stopped -> PreToolUse denies.
func TestPreToolUse_DeniesWhenTheEngineIsNotReady(t *testing.T) {
	h, _ := newHandler(t, func(c *Config) { c.Engine = downEngine{} })
	out := fire(t, h, evPre, preInput("Bash", `{"command":"ls"}`))
	hs := out.HookSpecificOutput
	if hs == nil || hs.PermissionDecision != "deny" || !strings.Contains(hs.PermissionDecisionReason, "not ready") {
		t.Fatalf("want a deny naming the engine, got %+v", out)
	}
}

func TestPreToolUse_DeniesReadsOfTheStateDirectory(t *testing.T) {
	h, dir := newHandler(t, nil)
	for _, in := range []string{
		preInput("Read", `{"file_path":`+q(filepath.Join(dir, markersFile))+`}`),
		preInput("Grep", `{"pattern":"x","path":`+q(dir)+`}`),
		preInput("Bash", `{"command":`+q("cat "+dir+"/"+keyFile)+`}`),
	} {
		out := fire(t, h, evPre, in)
		if out.HookSpecificOutput == nil || out.HookSpecificOutput.PermissionDecision != "deny" {
			t.Errorf("must deny %s: %+v", in, out)
		}
	}
	if out := fire(t, h, evPre, preInput("Read", `{"file_path":"/w/README.md"}`)); out.HookSpecificOutput != nil {
		t.Errorf("an ordinary read passes: %+v", out)
	}
}

// Criterion: a prompt with a secret is blocked, type named, original not
// echoed.
func TestUserPromptSubmit_BlocksOnAFinding(t *testing.T) {
	h, dir := newHandler(t, nil)
	in := func(prompt string) string {
		return `{"session_id":"s1","hook_event_name":"UserPromptSubmit","prompt":` + q(prompt) + `}`
	}
	out := fire(t, h, evPrompt, in("deploy with "+synthKey+" please"))
	if out.Decision != "block" || !strings.Contains(out.Reason, "AWS_ACCESS_KEY_ID") {
		t.Fatalf("want a block naming the type: %+v", out)
	}
	if strings.Contains(out.Reason, synthKey) {
		t.Errorf("reason echoes the value: %q", out.Reason)
	}
	if out.HookSpecificOutput == nil || !out.HookSpecificOutput.SuppressOriginalPrompt {
		t.Error("suppressOriginalPrompt must be set")
	}
	if out := fire(t, h, evPrompt, in("what does main.go do?")); out.Decision != "" {
		t.Errorf("a clean prompt passes: %+v", out)
	}

	// A background event arrives as a prompt; it is its own source.
	out = fire(t, h, evPrompt, in("<task-notification><event>TOKEN "+synthKey+"</event></task-notification>"))
	if out.Decision != "block" {
		t.Fatalf("a notification with a finding is dropped whole: %+v", out)
	}
	sources := map[pb.GuardrailHookSource]bool{}
	for _, r := range spoolRows(t, dir) {
		if r.GetOutcome() == pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_BLOCKED {
			sources[r.GetSource()] = true
		}
	}
	if !sources[pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_PROMPT] || !sources[pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_TASK_NOTIFICATION] {
		t.Errorf("want one BLOCKED row per source, got %v", sources)
	}
	if stateContains(t, dir, synthKey) {
		t.Error("a blocked prompt's value was persisted")
	}
}

func TestUserPromptSubmit_EngineFailureIsAnError(t *testing.T) {
	h, _ := newHandler(t, func(c *Config) { c.Engine = downEngine{} })
	_, err := h.Handle(context.Background(), evPrompt, []byte(`{"session_id":"s1","prompt":"hello"}`))
	if err == nil {
		t.Fatal("a prompt that could not be scanned must not pass as clean")
	}
}

// The in-box hook is the single-box case: its engine serves one box, so it
// names no tenant (#3764).
func TestHookScanNamesNoTenant(t *testing.T) {
	eng := testEngine()
	h, _ := newHandler(t, func(c *Config) { c.Engine = eng })
	fire(t, h, evPrompt, `{"session_id":"s1","prompt":"what does main.go do?"}`)
	if eng.Calls() == 0 {
		t.Fatal("the prompt was not scanned")
	}
	if got := eng.LastRequest().GetTenantId(); got != "" {
		t.Fatalf("hook scan tenant_id = %q, want empty", got)
	}
}

func batchInput(response string) string {
	return `{"session_id":"s1","hook_event_name":"PostToolBatch","tool_calls":[{"tool_name":"Read","tool_input":{"file_path":"/w/.env"},"tool_use_id":"t1","tool_response":` + response + `}]}`
}

func TestPostToolBatch_RescanRecordsWhatIsStillUnredacted(t *testing.T) {
	h, dir := newHandler(t, nil)
	_, secret := seedMarkers(t, h)
	before := len(spoolRows(t, dir))
	if out := fire(t, h, evBatch, batchInput(q("1\tAWS="+secret))); out.Decision != "" {
		t.Errorf("a redacted batch passes: %+v", out)
	}
	if got := len(spoolRows(t, dir)); got != before {
		t.Errorf("a marker is not a finding: %d new rows", got-before)
	}
	// The replacement's marker is still there, so this is an extra finding and
	// not a replacement the agent dropped.
	seedMarkers(t, h) // the note of the call went with the first batch
	out := fire(t, h, evBatch, batchInput(`[{"type":"text","text":`+q("1\tAWS="+secret+" "+synthKey)+`}]`))
	if out.Decision != "" {
		t.Errorf("blocking at the batch is off by default: %+v", out)
	}
	if !hasRow(spoolRows(t, dir), pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_UNREDACTED_AT_BATCH, "AWS_ACCESS_KEY_ID") {
		t.Errorf("want an UNREDACTED_AT_BATCH row, got %v", spoolRows(t, dir))
	}
}

// A block at the batch stops the turn but does not remove the result, so
// with the flag on the session refuses later prompts until it is cleared.
func TestPostToolBatch_BlockRefusesLaterPromptsUntilClear(t *testing.T) {
	h, _ := newHandler(t, func(c *Config) { c.BlockOnBatchFinding = true })
	prompt := `{"session_id":"s1","prompt":"what next"}`
	if out := fire(t, h, evPrompt, prompt); out.Decision != "" {
		t.Fatalf("before the batch: %+v", out)
	}
	if out := fire(t, h, evBatch, batchInput(q(synthKey))); out.Decision != "block" {
		t.Fatalf("want a block: %+v", out)
	}
	if out := fire(t, h, evPrompt, prompt); out.Decision != "block" || !strings.Contains(out.Reason, "/clear") {
		t.Fatalf("later prompts in the session are refused: %+v", out)
	}
	if out := fire(t, h, evPrompt, `{"session_id":"s2","prompt":"hi"}`); out.Decision != "" {
		t.Errorf("another session is unaffected: %+v", out)
	}
	fire(t, h, evSession, `{"session_id":"s1","source":"clear"}`)
	if out := fire(t, h, evPrompt, prompt); out.Decision != "" {
		t.Errorf("after /clear: %+v", out)
	}
}

// Criterion: no code path opens the agent's credentials file.
func TestInstructionsLoaded_RecordsAndNeverOpensCredentials(t *testing.T) {
	var opened []string
	h, dir := newHandler(t, func(c *Config) {
		c.ReadFile = func(p string) ([]byte, error) {
			opened = append(opened, p)
			return []byte("deploy key " + synthKey), nil
		}
	})
	in := func(p string) string {
		return `{"session_id":"s1","hook_event_name":"InstructionsLoaded","file_path":` + q(p) + `,"memory_type":"Project","load_reason":"session_start"}`
	}
	raw, err := h.Handle(context.Background(), evInstr, []byte(in("/home/dev/.claude/.credentials.json")))
	if err != nil || len(raw) != 0 {
		t.Fatalf("out=%q err=%v", raw, err)
	}
	if len(opened) != 0 {
		t.Fatalf("the credentials file was opened: %v", opened)
	}
	raw, err = h.Handle(context.Background(), evInstr, []byte(in("/w/CLAUDE.md")))
	if err != nil || len(raw) != 0 {
		t.Fatalf("the event's output is discarded, print nothing: out=%q err=%v", raw, err)
	}
	if len(opened) != 1 {
		t.Fatalf("opened %v", opened)
	}
	var row *pb.GuardrailHookRecord
	for _, r := range spoolRows(t, dir) {
		if r.GetOutcome() == pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_RECORDED {
			row = r
		}
	}
	if row == nil || row.GetSource() != pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_INSTRUCTIONS || row.GetType() != "AWS_ACCESS_KEY_ID" {
		t.Errorf("want a RECORDED instructions row, got %v", row)
	}
}

func TestSessionStart_AddsFactualContext(t *testing.T) {
	h, _ := newHandler(t, func(c *Config) { c.Engine = downEngine{} })
	out := fire(t, h, evSession, `{"session_id":"s1","source":"startup"}`)
	if out.HookSpecificOutput == nil {
		t.Fatal("no context")
	}
	ctx := out.HookSpecificOutput.AdditionalContext
	for _, want := range []string{"[[TYPE:", "secret", "old_string", "WebFetch"} {
		if !strings.Contains(ctx, want) {
			t.Errorf("context does not mention %q: %s", want, ctx)
		}
	}
}

// An internal error must never look like a clean pass: Handle returns an
// error and prints nothing, and the command turns that into exit status 2.
func TestHandle_InternalErrorsAreErrors(t *testing.T) {
	h, _ := newHandler(t, nil)
	for name, tc := range map[string]struct {
		ev pb.GuardrailHookEvent
		in string
	}{
		"invalid json":      {evPre, `{"tool_name":`},
		"unknown event":     {pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_UNSPECIFIED, `{}`},
		"input not object":  {evPre, `{"tool_name":"Edit","tool_input":"x"}`},
		"missing tool name": {evPost, `{"tool_response":"x"}`},
	} {
		raw, err := h.Handle(context.Background(), tc.ev, []byte(tc.in))
		if err == nil || len(raw) != 0 {
			t.Errorf("%s: out=%q err=%v, want an error and no output", name, raw, err)
		}
	}
}

func TestState_KeyIsPrivateAndStable(t *testing.T) {
	h, dir := newHandler(t, nil)
	a, _ := seedMarkers(t, h)
	b, _ := seedMarkers(t, New(Config{StateDir: dir, Engine: testEngine()}))
	if a != b {
		t.Errorf("the same value must get the same marker across invocations: %s vs %s", a, b)
	}
	for _, name := range []string{keyFile, markersFile, spoolFile} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s is %v, want 0600", name, info.Mode().Perm())
		}
	}
	if info, _ := os.Stat(dir); info.Mode().Perm() != 0o700 {
		t.Errorf("state dir is %v, want 0700", info.Mode().Perm())
	}
}

func TestSpool_IsBoundedAndNeverBlocks(t *testing.T) {
	// Room for a few rows, not for the 20 the loop writes.
	const bound = 2048
	h, dir := newHandler(t, func(c *Config) { c.SpoolMaxBytes = bound })
	for i := 0; i < 20; i++ {
		decodeRead(t, fire(t, h, evPost, readResult("/w/.env", "k="+synthKey)))
	}
	info, err := os.Stat(filepath.Join(dir, spoolFile))
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() > bound {
		t.Errorf("spool grew to %d bytes past its %d byte bound", info.Size(), bound)
	}
	if n := len(spoolRows(t, dir)); n < 1 || n >= 20 {
		t.Errorf("spool holds %d rows: want at least one, and fewer than the 20 written", n)
	}
}

func TestAllowlist_NeverNamesAPath(t *testing.T) {
	for tool, fields := range structuralFields {
		for f := range fields {
			l := strings.ToLower(f)
			if strings.Contains(l, "path") || strings.Contains(l, "file") || strings.Contains(l, "dir") {
				t.Errorf("%s.%s: paths are content and must be scanned", tool, f)
			}
		}
	}
	// An allowlisted field is skipped only for its own tool.
	h, _ := newHandler(t, nil)
	out := fire(t, h, evPost, postInput("FutureTool", `{}`, `{"type":`+q(synthEmail)+`}`))
	if out.HookSpecificOutput == nil {
		t.Error("an unknown tool's `type` field is content")
	}
}

type fakeProc map[int]struct {
	comm   string
	parent int
}

func (f fakeProc) Comm(pid int) (string, error) {
	p, ok := f[pid]
	if !ok {
		return "", os.ErrNotExist
	}
	return p.comm, nil
}

func (f fakeProc) Parent(pid int) (int, error) {
	p, ok := f[pid]
	if !ok {
		return 0, os.ErrNotExist
	}
	return p.parent, nil
}

func TestStamp_IsKeyedByTheAgentProcess(t *testing.T) {
	for name, tc := range map[string]struct {
		proc fakeProc
		want int
	}{
		"exec form: the parent is the agent": {fakeProc{50: {"claude", 1}}, 50},
		"shell form: walk up to the agent":   {fakeProc{50: {"sh", 40}, 40: {"claude", 1}}, 40},
		"no agent ancestor: the parent":      {fakeProc{50: {"sh", 40}, 40: {"bash", 1}, 1: {"init", 0}}, 50},
		"process table unreadable":           {fakeProc{}, 50},
	} {
		if got := stampPID(50, tc.proc); got != tc.want {
			t.Errorf("%s: got %d want %d", name, got, tc.want)
		}
	}
	h, dir := newHandler(t, func(c *Config) { c.ParentPID = 50; c.Proc = fakeProc{50: {"claude", 1}} })
	fire(t, h, evSession, `{"session_id":"s1","source":"startup"}`)
	if _, err := os.Stat(filepath.Join(dir, stampsDir, "50")); err != nil {
		t.Errorf("every invocation touches the stamp: %v", err)
	}
}

// A Glob whose search root is an ancestor of the state directory, with a
// pattern that can reach into it, would list the directory's file names.
func TestPreToolUse_DeniesGlobsThatReachTheStateDirectory(t *testing.T) {
	h, dir := newHandler(t, nil)
	parent := filepath.Dir(filepath.Dir(dir))
	for _, in := range []string{
		preInput("Glob", `{"pattern":"**/*","path":`+q(parent)+`}`),
		preInput("Glob", `{"pattern":"**/marker.key","path":`+q(parent)+`}`),
		preInput("Glob", `{"pattern":"*/state/*","path":`+q(parent)+`}`),
		preInput("Glob", `{"pattern":`+q(parent+"/**/*.jsonl")+`}`),
		`{"session_id":"s1","cwd":` + q(parent) + `,"hook_event_name":"PreToolUse","tool_name":"Glob","tool_input":{"pattern":"**/*.key"}}`,
	} {
		out := fire(t, h, evPre, in)
		if out.HookSpecificOutput == nil || out.HookSpecificOutput.PermissionDecision != "deny" {
			t.Errorf("must deny %s: %+v", in, out)
		}
	}
	for _, in := range []string{
		preInput("Glob", `{"pattern":"**/*.go","path":"/w"}`),
		preInput("Glob", `{"pattern":"src/*","path":`+q(parent)+`}`),
		preInput("Glob", `{"pattern":"*","path":`+q(parent)+`}`),
	} {
		if out := fire(t, h, evPre, in); out.HookSpecificOutput != nil {
			t.Errorf("a glob that cannot reach the state directory passes: %s: %+v", in, out)
		}
	}
}

// A prompt goes to the engine whatever its size: it can still be refused,
// and there is no weaker pass to give it instead (#3952). A clean oversized
// prompt passes; one with a finding is blocked.
func TestUserPromptSubmit_PromptsOfAnySizeGoToTheEngine(t *testing.T) {
	eng := testEngine(guardrailtest.Mark{Literal: "BLUEHERON", Kind: pb.GuardrailKind_GUARDRAIL_KIND_SECRET, Type: "CODENAME"})
	h, _ := newHandler(t, func(c *Config) { c.Engine = eng; c.FullScanMaxBytes = 64 })
	big := strings.Repeat("filler words ", 20)
	out := fire(t, h, evPrompt, `{"session_id":"s1","prompt":`+q(big+"codename BLUEHERON")+`}`)
	if out.Decision != "block" || !strings.Contains(out.Reason, "CODENAME") {
		t.Fatalf("an oversized prompt with a finding is blocked: %+v", out)
	}
	if out := fire(t, h, evPrompt, `{"session_id":"s1","prompt":`+q(big)+`}`); out.Decision != "" {
		t.Errorf("a clean oversized prompt passes, it is not refused for its size: %+v", out)
	}
	if eng.Calls() != 2 {
		t.Errorf("the engine was asked %d times for two prompts over the limit, want 2", eng.Calls())
	}
}

// A secret that touches or overlaps personal data keeps the merged span a
// secret, so its value is never written to the marker map.
func TestMergeSpans_SecretDecidesTheKind(t *testing.T) {
	pii, secret := pb.GuardrailKind_GUARDRAIL_KIND_PII, pb.GuardrailKind_GUARDRAIL_KIND_SECRET
	for name, in := range map[string][]span{
		"touching, equal confidence":  {{0, 11, pii, "SSN", 1, ""}, {11, 40, secret, "PRIVATE_KEY", 1, ""}},
		"overlap, pii more confident": {{0, 20, pii, "EMAIL", 0.9, ""}, {5, 15, secret, "TOKEN", 0.5, ""}},
	} {
		got := mergeSpans(in)
		if len(got) != 1 || got[0].kind != secret {
			t.Errorf("%s: %+v, want one SECRET span", name, got)
		}
	}
	h, dir := newHandler(t, nil)
	fire(t, h, evPost, readResult("/w/k", "123-45-6789"+pemBegin+"\n"+pemBody+"\n"+pemEnd))
	if stateContains(t, dir, pemBody) {
		t.Error("key material was persisted through a merged personal-data span")
	}
}

// A block marker that cannot be read is treated as set: the session stays
// held rather than released by an error.
func TestUserPromptSubmit_UnreadableBlockMarkerHoldsTheSession(t *testing.T) {
	h, dir := newHandler(t, func(c *Config) { c.BlockOnBatchFinding = true })
	fire(t, h, evSession, `{"session_id":"s1","source":"startup"}`)
	// A file where the directory should be: every lookup under it fails
	// with something other than "does not exist".
	if err := os.WriteFile(filepath.Join(dir, blockedDir), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if out := fire(t, h, evPrompt, `{"session_id":"s1","prompt":"what next"}`); out.Decision != "block" {
		t.Fatalf("an unreadable block marker must hold the session: %+v", out)
	}
}

// Each excerpt is the window around its own marker, however far into a
// large unit the span is.
func TestPostToolUse_ExcerptIsTheWindowAroundEachMarker(t *testing.T) {
	h, dir := newHandler(t, nil)
	var b strings.Builder
	for i := 0; i < 200; i++ {
		b.WriteString(strings.Repeat("filler ", 10) + "row" + string(rune('a'+i%26)) + " " + synthEmail + "\n")
	}
	fire(t, h, evPost, postInput("FutureTool", `{}`, q(b.String())))
	n := 0
	for _, r := range spoolRows(t, dir) {
		if r.GetOutcome() != pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_REDACTED {
			continue
		}
		n++
		ex := r.GetExcerpt()
		if !strings.Contains(ex, "row") || !strings.Contains(ex, "[[EMAIL:") || strings.Contains(ex, synthEmail) || utf8.RuneCountInString(ex) > 2*excerptContext+len("[[EMAIL:0123456789ab]]") {
			t.Errorf("excerpt %q", ex)
		}
	}
	if n != 200 {
		t.Errorf("%d REDACTED rows, want 200", n)
	}
	if got := excerpt("ab [[X:1]] cd", 3, "[[X:1]]"); got != "ab [[X:1]] cd" {
		t.Errorf("excerpt = %q", got)
	}
	if got := excerpt("ab", -1, "[[X:1]]"); got != "[[X:1]]" {
		t.Errorf("a token not in the text is its own excerpt: %q", got)
	}
}

// Object keys and numbers are text the model reads too. Inside a result
// that arrives as one JSON string they are rewritten: the container stays a
// string whatever happens inside it.
func TestPostToolUse_KeysAndNumbersAreRedactedInsideEmbeddedJSON(t *testing.T) {
	const card = "4111111111111111" // the card network's documented test number
	h, dir := newHandler(t, func(c *Config) {
		c.Engine = testEngine(guardrailtest.Mark{Literal: card, Kind: pb.GuardrailKind_GUARDRAIL_KIND_PII, Type: "CREDIT_CARD"})
	})
	out := fire(t, h, evPost, postInput("FutureTool", `{}`, q(`{"users":{`+q(synthEmail)+`:{"id":1}},"card":`+card+`,"count":6}`)))
	if out.HookSpecificOutput == nil {
		t.Fatal("a result with a personal-data key must be redacted")
	}
	raw := string(innerJSON(t, out))
	if strings.Contains(raw, synthEmail) || strings.Contains(raw, card) {
		t.Fatalf("value reached the model: %s", raw)
	}
	var got struct {
		Users map[string]struct {
			ID json.Number `json:"id"`
		} `json:"users"`
		Card  string      `json:"card"`
		Count json.Number `json:"count"`
	}
	if err := json.Unmarshal(innerJSON(t, out), &got); err != nil {
		t.Fatalf("%s: %v", raw, err)
	}
	if len(got.Users) != 1 {
		t.Fatalf("users = %v", got.Users)
	}
	for k, v := range got.Users {
		if !strings.HasPrefix(k, "[[EMAIL:") || v.ID != "1" {
			t.Errorf("key %q -> %+v, want an EMAIL marker keeping its value", k, v)
		}
	}
	if !strings.HasPrefix(got.Card, "[[CREDIT_CARD:") || got.Count != "6" {
		t.Errorf("card %q count %q", got.Card, got.Count)
	}
	if !stateContains(t, dir, synthEmail) {
		t.Error("the PII key must be in the marker map, or it can never be restored")
	}

	// A redacted key that lands on a key already present keeps both values.
	pii, _ := seedMarkers(t, h)
	out = fire(t, h, evPost, postInput("FutureTool", `{}`, q(`{`+q(synthEmail)+`:1,`+q(pii)+`:2}`)))
	if out.HookSpecificOutput == nil {
		t.Fatal("a result with a personal-data key must be redacted")
	}
	var both map[string]int
	if err := json.Unmarshal(innerJSON(t, out), &both); err != nil {
		t.Fatal(err)
	}
	sum := 0
	for k, v := range both {
		if strings.Contains(k, synthEmail) {
			t.Errorf("key reached the model: %q", k)
		}
		sum += v
	}
	if len(both) != 2 || sum != 3 {
		t.Errorf("a key collision lost a value: %v", both)
	}
}

// innerJSON returns the JSON document inside a result that is one JSON
// string.
func innerJSON(t *testing.T, out hookOutput) json.RawMessage {
	t.Helper()
	var s string
	if err := json.Unmarshal(out.HookSpecificOutput.UpdatedToolOutput, &s); err != nil {
		t.Fatalf("the result must stay a string: %s", out.HookSpecificOutput.UpdatedToolOutput)
	}
	return json.RawMessage(s)
}

// Redaction never changes the shape of a tool's own result: a number stays
// a number and a key keeps its name. The agent rejects a replacement of the
// wrong shape whole, and the original would then go through, secrets and
// all. A finding there is recorded and left.
func TestPostToolUse_NeverChangesATypeOrAKeyInAStructuredResult(t *testing.T) {
	h, dir := newHandler(t, nil)
	// A shell result with an epoch in milliseconds and a long pid: digits
	// enough for a phone or card pattern to match.
	in := `{"stdout":` + q("mail "+synthEmail) + `,"stderr":"","interrupted":false,"startedAt":1731810000123,"pid":4155551234,"env":{` + q(synthEmail) + `:"x"}}`
	out := fire(t, h, evPost, postInput("Bash", `{"command":"env"}`, in))
	if out.HookSpecificOutput == nil {
		t.Fatal("the string leaf must still be redacted")
	}
	var got struct {
		Stdout    string            `json:"stdout"`
		StartedAt json.RawMessage   `json:"startedAt"`
		PID       json.RawMessage   `json:"pid"`
		Env       map[string]string `json:"env"`
	}
	if err := json.Unmarshal(out.HookSpecificOutput.UpdatedToolOutput, &got); err != nil {
		t.Fatal(err)
	}
	if string(got.StartedAt) != "1731810000123" || string(got.PID) != "4155551234" {
		t.Errorf("a number changed: startedAt=%s pid=%s", got.StartedAt, got.PID)
	}
	if _, ok := got.Env[synthEmail]; !ok || len(got.Env) != 1 {
		t.Errorf("a key was renamed: %v", got.Env)
	}
	if !strings.HasPrefix(got.Stdout, "mail [[EMAIL:") {
		t.Errorf("stdout %q", got.Stdout)
	}
	left := 0
	for _, r := range spoolRows(t, dir) {
		if r.GetOutcome() == pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_RECORDED && strings.Contains(r.GetDetail(), "left as it is") {
			left++
			if strings.Contains(r.GetExcerpt(), synthEmail) || strings.Contains(r.GetExcerpt(), "4155551234") {
				t.Errorf("excerpt carries the value: %q", r.GetExcerpt())
			}
		}
	}
	if left == 0 {
		t.Error("a finding that was left in place must be recorded as left")
	}

	// With nothing but numbers and keys to flag there is no replacement at
	// all, not an identical copy.
	out = fire(t, h, evPost, postInput("Bash", `{}`, `{"stdout":"ok","startedAt":1731810000123}`))
	if out.HookSpecificOutput != nil {
		t.Errorf("nothing was replaced, so nothing is returned: %+v", out)
	}
}

// slowEngine never answers: every scan runs to its deadline.
type slowEngine struct{ calls int }

func (e *slowEngine) Scan(ctx context.Context, _ *pb.GuardrailScanRequest) (*pb.GuardrailScanResponse, error) {
	e.calls++
	<-ctx.Done()
	return nil, ctx.Err()
}

// One budget covers the engine scans of a whole batch. Without it a batch
// costs one scan deadline per call and outlives the hook's own timeout.
// Calls reached after the budget is spent are not scanned, so the turn is
// stopped and each one is recorded.
func TestPostToolBatch_OneBudgetForTheWholeBatch(t *testing.T) {
	eng := &slowEngine{}
	h, dir := newHandler(t, func(c *Config) {
		c.Engine, c.ScanTimeout, c.BatchBudget = eng, 100*time.Millisecond, 150*time.Millisecond
	})
	const calls = 10
	one := `{"tool_name":"Bash","tool_input":{},"tool_use_id":"t","tool_response":` + q("AWS="+synthKey) + `}`
	start := time.Now()
	if out := fire(t, h, evBatch, `{"session_id":"s1","tool_calls":[`+strings.Repeat(one+",", calls-1)+one+`]}`); out.Decision != "block" {
		t.Errorf("results the engine never answered for must not be sent: %+v", out)
	}
	if took := time.Since(start); took > 600*time.Millisecond {
		t.Errorf("the batch took %v: one scan deadline per call (%d x 100ms), not one budget", took, calls)
	}
	if eng.calls > 2 {
		t.Errorf("the engine was asked %d times after a 150ms budget of 100ms scans", eng.calls)
	}
	notScanned, overBudget := 0, 0
	for _, r := range spoolRows(t, dir) {
		if r.GetOutcome() != turnStopped {
			continue
		}
		notScanned++
		if strings.Contains(r.GetDetail(), "time budget") {
			overBudget++
		}
	}
	if notScanned != calls {
		t.Errorf("%d of %d calls were recorded as not scanned: a call the engine never answered must not be skipped silently", notScanned, calls)
	}
	if overBudget == 0 {
		t.Error("calls reached after the budget ran out are recorded as such")
	}
}

func TestPostToolBatch_NoToolCallsIsRecorded(t *testing.T) {
	h, dir := newHandler(t, nil)
	if out := fire(t, h, evBatch, `{"session_id":"s1"}`); out.Decision != "" {
		t.Errorf("%+v", out)
	}
	rows := spoolRows(t, dir)
	if len(rows) != 1 || !strings.Contains(rows[0].GetDetail(), "no tool_calls") {
		t.Errorf("want one row saying nothing was rescanned, got %v", rows)
	}
}

// The marker-left-in-input record is bookkeeping. An input it cannot read
// must not cost the redaction.
func TestPostToolUse_UnreadableToolInputStillRedacts(t *testing.T) {
	h, _ := newHandler(t, nil)
	out := fire(t, h, evPost, `{"session_id":"s1","tool_name":"Read","tool_input":"not an object","tool_response":`+q("k="+synthKey)+`}`)
	if out.HookSpecificOutput == nil || strings.Contains(string(out.HookSpecificOutput.UpdatedToolOutput), synthKey) {
		t.Fatalf("the result must be redacted whatever the input looks like: %+v", out)
	}
}

// An existing state directory that other users can enter is refused: the
// key and the marker map would be theirs to read.
func TestState_RefusesADirectoryOpenToOthers(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("mode bits do not bind root")
	}
	open := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(open, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	private := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(private, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(private, link); err != nil {
		t.Fatal(err)
	}
	for name, dir := range map[string]string{"mode 0755": open, "symbolic link": link} {
		raw, err := New(Config{StateDir: dir}).Handle(context.Background(), evPre, []byte(preInput("Bash", `{"command":"ls"}`)))
		if err == nil || len(raw) != 0 {
			t.Errorf("%s: out=%q err=%v, want an error and no output", name, raw, err)
		}
		if _, statErr := os.Stat(filepath.Join(dir, keyFile)); statErr == nil {
			t.Errorf("%s: a key was written into a refused directory", name)
		}
	}
	if _, err := New(Config{StateDir: private}).Handle(context.Background(), evPre, []byte(preInput("Bash", `{"command":"ls"}`))); err != nil {
		t.Errorf("a 0700 directory of the user's own is accepted: %v", err)
	}
}

// A marker not issued or restored for MarkerTTL is dropped from the map,
// value and all. Using one keeps it. Recording a use appends at most one
// row a day and never rewrites the file.
func TestState_MarkersExpireWhenUnused(t *testing.T) {
	day := 24 * time.Hour
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	dir := filepath.Join(t.TempDir(), "state")
	at := func(d time.Duration) *Handler {
		return New(Config{StateDir: dir, Engine: testEngine(), Now: func() time.Time { return t0.Add(d) }})
	}
	lines := func() int {
		b, err := os.ReadFile(filepath.Join(dir, markersFile))
		if err != nil {
			t.Fatal(err)
		}
		return bytes.Count(b, []byte("\n"))
	}
	edit := func(m string) string {
		return preInput("Write", `{"file_path":"/w/a.txt","content":`+q("to "+m)+`}`)
	}

	pii, _ := seedMarkers(t, at(0))
	if got := lines(); got != 2 {
		t.Fatalf("two markers issued, %d rows", got)
	}
	seedMarkers(t, at(time.Hour))
	if out := fire(t, at(2*time.Hour), evPre, edit(pii)); out.HookSpecificOutput == nil || out.HookSpecificOutput.UpdatedInput == nil {
		t.Fatalf("restored on the day it was issued: %+v", out)
	}
	if got := lines(); got != 2 {
		t.Errorf("use on the same day must not write: %d rows", got)
	}

	// Restored on day 20: one row appended, and the 30 days start again.
	if out := fire(t, at(20*day), evPre, edit(pii)); out.HookSpecificOutput == nil || out.HookSpecificOutput.UpdatedInput == nil {
		t.Fatalf("day 20: %+v", out)
	}
	if got := lines(); got != 3 {
		t.Errorf("a use on a later day appends one row: %d rows", got)
	}
	// Day 45: the secret marker, unused since day 0, is gone; the personal
	// data marker, used on day 20, is not.
	if out := fire(t, at(45*day), evPre, edit(pii)); out.HookSpecificOutput == nil || out.HookSpecificOutput.UpdatedInput == nil {
		t.Fatalf("day 45, 25 days after its last use: %+v", out)
	}
	if got := lines(); got != 2 {
		t.Errorf("the expired row and the superseded one are dropped, today's use appended: %d rows", got)
	}
	// Day 80: unused for 35 days. Unknown, denied, and its value is gone.
	out := fire(t, at(80*day), evPre, edit(pii))
	if out.HookSpecificOutput == nil || out.HookSpecificOutput.PermissionDecision != "deny" {
		t.Fatalf("an expired marker is unknown and denied: %+v", out)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, markersFile)); bytes.Contains(b, []byte(synthEmail)) {
		t.Error("an expired marker's value is still in the map")
	}
}
