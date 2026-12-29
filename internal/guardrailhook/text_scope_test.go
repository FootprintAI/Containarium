package guardrailhook

import (
	"encoding/base64"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/footprintai/containarium/internal/guardrail/guardrailtest"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Every string of a result goes to the engine (text_scope.go): text is not
// taken for binary by its alphabet or for a NUL byte in it. Only an image or
// a PDF, in a field where the agent puts one, is not scanned.

// settingsFile is NAME=value lines only: 281 bytes, all in the base64
// alphabet and "=", "_".
func settingsFile() string {
	s := "API_KEY=" + synthKey + "\n"
	for len(s) < 270 {
		s += "NAME=abcDEF123\n"
	}
	return s[:280] + "\n"
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// mimeB64 is base64 in lines of 76, as the base64 command prints it.
func mimeB64(s string) string {
	e, out := b64(s), ""
	for len(e) > 76 {
		out, e = out+e[:76]+"\n", e[76:]
	}
	return out + e + "\n"
}

const pngMagic = "\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR"

// resultText fires PostToolUse for a result and returns what replaces it,
// "" when nothing does.
func resultText(t *testing.T, h *Handler, tool, resp string) string {
	t.Helper()
	out := fire(t, h, evPost, postInput(tool, `{}`, resp))
	if out.HookSpecificOutput == nil {
		return ""
	}
	return string(out.HookSpecificOutput.UpdatedToolOutput)
}

func TestTextScope_TextIsNotTakenForBinary(t *testing.T) {
	secretText := "the key is " + synthKey + " and nothing else"
	for name, text := range map[string]string{
		"settings file":                settingsFile(),
		"list of keys":                 synthKey + "\n" + strings.Repeat("ABCDEF1234\n", 380),
		"NUL before":                   "a\x00b\n" + synthKey + "\n",
		"NUL beside the value":         "\x00" + synthKey + "\x00",
		"NUL in the value":             "key " + synthKey[:7] + "\x00" + synthKey[7:] + " end",
		"NUL at each char":             strings.Join(strings.Split("key "+synthKey+" end", ""), "\x00"),
		"data URI of text":             "data:text/plain;base64," + b64(secretText),
		"base64":                       b64(secretText),
		"base64 in lines":              mimeB64(secretText + strings.Repeat(" more text", 40)),
		"base64, URL alphabet":         base64.RawURLEncoding.EncodeToString([]byte("a?>a??" + secretText)), // "-" and "_"
		"base64, cut in a group":       b64(secretText + "..")[:len(b64(secretText+".."))/4*4-3],
		"base64 of NUL-separated text": b64("PATH=/bin\x00ID=" + synthKey + "\x00HOME=/root\x00"),
		"base64 of UTF-16":             b64(strings.Join(strings.Split(secretText, ""), "\x00") + "\x00"),
	} {
		t.Run(name, func(t *testing.T) {
			for tool, resp := range map[string]string{
				"Read":          `{"type":"text","file":{"filePath":"/w/a","content":` + q(text) + `,"numLines":1}}`,
				"Bash":          `{"stdout":` + q(text) + `,"stderr":"","isImage":false}`,
				"mcp__srv__get": `[{"type":"text","text":` + q(text) + `}]`,
				"FutureTool":    `{"data":` + q(text) + `,"base64":` + q(text) + `}`,
			} {
				h, dir := newHandler(t, nil)
				got := resultText(t, h, tool, resp)
				if !strings.Contains(got, "[[AWS_ACCESS_KEY_ID:") {
					t.Errorf("%s: no marker in %q", tool, got)
				}
				if strings.Contains(strings.ReplaceAll(got, `\u0000`, ""), synthKey) || stateContains(t, dir, synthKey) {
					t.Errorf("%s: the value is in the result or the state directory", tool)
				}
				if !strings.Contains(text, synthKey) && !strings.ContainsRune(text, 0) && strings.Contains(got, text[len(text)-40:len(text)-10]) {
					t.Errorf("%s: the encoded text is still in %q", tool, got)
				}
				if hasRow(spoolRows(t, dir), pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_SKIPPED_BINARY, "") {
					t.Errorf("%s: text was recorded as skipped", tool)
				}
				if out := fire(t, h, evPrompt, `{"session_id":"s2","prompt":`+q(text)+`}`); out.Decision != decisionBlock {
					t.Errorf("a prompt with the text was not blocked")
				}
			}
		})
	}
}

// A marker replaces the value only, wherever NUL bytes are.
func TestTextScope_MarkersArePlacedAroundNUL(t *testing.T) {
	h, _ := newHandler(t, nil)
	text := "é\x00a " + synthEmail[:3] + "\x00\x00" + synthEmail[3:] + " b\x00 " + synthKey + "\x00é"
	var got string
	mustUnmarshal(t, []byte(resultText(t, h, "FutureTool", q(text))), &got)
	if plain := markerRE.ReplaceAllString(got, "<M>"); plain != "é\x00a <M> b\x00 <M>\x00é" {
		t.Errorf("got %q", plain)
	}
}

// Personal data found in encoded text: the marker stands for the encoded
// string, so an edit that uses it writes back what the file held.
func TestTextScope_EncodedTextIsRestoredAsItWas(t *testing.T) {
	h, _ := newHandler(t, nil)
	enc := b64("mail to " + synthEmail + " today")
	var got string
	mustUnmarshal(t, []byte(resultText(t, h, "FutureTool", q(enc))), &got)
	if marker(t, got) != got {
		t.Fatalf("got %q, want one marker", got)
	}
	out := fire(t, h, evPre, preInput("Write", `{"file_path":"/w/new.txt","content":`+q(got)+`}`))
	if out.HookSpecificOutput == nil || string(out.HookSpecificOutput.UpdatedInput["content"]) != q(enc) {
		t.Errorf("want the encoded text back, got %+v", out.HookSpecificOutput)
	}
}

// Clean text of the same shapes is left as it is.
func TestTextScope_CleanTextIsLeftAlone(t *testing.T) {
	for name, text := range map[string]string{
		"base64 of text":   b64(strings.Repeat("ordinary words ", 40)),
		"base64 of binary": b64(strings.Repeat("\xff\x00\xfe\x01", 200)),
		"image in stdout":  b64(pngMagic + strings.Repeat("\xff\x00", 300)),
		"NUL":              "a\x00b",
	} {
		h, dir := newHandler(t, nil)
		if got := resultText(t, h, "Bash", `{"stdout":`+q(text)+`,"isImage":false}`); got != "" {
			t.Errorf("%s: replaced by %q", name, got)
		}
		if rows := spoolRows(t, dir); len(rows) != 0 {
			t.Errorf("%s: rows %v", name, rows)
		}
	}
}

// notebookResult is a Read of a notebook as the agent returns it: one cell
// with one output, a picture with out as its text.
func notebookResult(data, typ, out string) string {
	return `{"type":"notebook","file":{"filePath":"/w/a.ipynb","cells":[{"cellType":"code","source":"plot()","cell_id":"c0","outputs":[` +
		`{"output_type":"display_data","text":` + q(out) + `,"image":{"image_data":` + q(data) + `,"media_type":` + q(typ) + `}}]}]}}`
}

// notebookImage returns the text and the image of the output of
// notebookResult; image is nil when it has none.
func notebookImage(t *testing.T, result string) (text string, image map[string]any) {
	t.Helper()
	var r struct {
		File struct {
			Cells []struct {
				Outputs []struct {
					Text  string
					Image map[string]any
				}
			}
		}
	}
	mustUnmarshal(t, []byte(result), &r)
	o := r.File.Cells[0].Outputs[0]
	return o.Text, o.Image
}

var plotData = b64(pngMagic + strings.Repeat("\xff\x00", 300))

// Text beside a picture is redacted, and the picture stays as it was, in
// every shape.
func TestTextScope_TextBesideAnImage(t *testing.T) {
	for name, tc := range map[string]struct{ tool, resp string }{
		"notebook":   {"Read", notebookResult(plotData, "image/png", "key "+synthKey)},
		"Read image": {"Read", `{"type":"image","note":` + q(synthKey) + `,"file":{"base64":` + q(plotData) + `}}`},
		"block":      {"mcp__srv__get", `[{"type":"text","text":` + q(synthKey) + `},{"type":"image","source":{"type":"base64","media_type":"image/png","data":` + q(plotData) + `}}]`},
		"Bash image": {"Bash", `{"stdout":` + q("data:image/png;base64,"+plotData) + `,"stderr":` + q(synthKey) + `,"isImage":true}`},
	} {
		h, _ := newHandler(t, nil)
		got := resultText(t, h, tc.tool, tc.resp)
		if !strings.Contains(got, "[[AWS_ACCESS_KEY_ID:") || strings.Contains(got, synthKey) || !strings.Contains(got, plotData) {
			t.Errorf("%s: got %q", name, got)
		}
	}
	h, _ := newHandler(t, nil)
	got := strings.Replace(notebookResult(plotData, "image/png", ""), "plot()", synthKey, 1)
	if got = resultText(t, h, "Read", got); !strings.Contains(got, `"source":"[[AWS_ACCESS_KEY_ID:`) {
		t.Errorf("the source of a cell: got %q", got)
	}
}

// Neither a marker nor the notice is written into an image field: the agent
// would send a broken image.
func TestTextScope_ImageFieldsHoldAnImageOrNothing(t *testing.T) {
	for name, tc := range map[string]struct{ data, typ, text string }{
		"value in the data": {plotData + " " + synthKey, "image/png", ""},
		"value in the type": {plotData, "image/" + synthKey, "Figure"},
		"with text":         {plotData + " " + synthKey, "image/png", "key " + synthKey},
	} {
		h, _ := newHandler(t, nil)
		text, image := notebookImage(t, resultText(t, h, "Read", notebookResult(tc.data, tc.typ, tc.text)))
		if image != nil || !strings.Contains(text, "[[AWS_ACCESS_KEY_ID:") || strings.Contains(text, synthKey) || strings.Contains(text, plotData) {
			t.Errorf("%s: text %q, image %v", name, text, image)
		}
	}
	// A content block becomes a text block.
	h, _ := newHandler(t, nil)
	for _, source := range []string{`"media_type":"image/png","data":` + q(synthKey), `"media_type":` + q("image/"+synthKey) + `,"data":` + q(plotData)} {
		var blocks []map[string]any
		mustUnmarshal(t, []byte(resultText(t, h, "mcp__srv__get", `[{"type":"image","source":{"type":"base64",`+source+`}}]`)), &blocks)
		if text, _ := blocks[0]["text"].(string); blocks[0]["type"] != "text" || blocks[0]["source"] != nil || !strings.HasPrefix(text, "[[AWS_ACCESS_KEY_ID:") {
			t.Errorf("block = %v", blocks[0])
		}
	}

	// The engine does not answer. A result with a picture is not replaced,
	// and PostToolBatch decides, as for any other picture.
	down := func(c *Config) { c.Engine = downEngine{} }
	h, _ = newHandler(t, down)
	for tool, resp := range map[string]string{
		"Read": notebookResult(plotData, "image/png", "Figure"),
		"Bash": `{"stdout":` + q("data:image/png;base64,"+plotData) + `,"stderr":"x","isImage":true}`,
	} {
		if got := resultText(t, h, tool, resp); got != "" {
			t.Errorf("%s: a result with a picture was replaced by %q", tool, got)
		}
	}
	// What only looks like a picture goes, and the notice is in the text.
	for _, out := range []string{"", "Figure"} {
		h, _ = newHandler(t, down)
		text, image := notebookImage(t, resultText(t, h, "Read", notebookResult(plotData+" x", "image/png", out)))
		if image != nil || !strings.HasPrefix(text, withheldNoticeText) || strings.Count(text, withheldNoticeText) != 1 {
			t.Errorf("text %q, image %v", text, image)
		}
	}
}

// The agent reads UTF-32LE with its byte order mark as UTF-16LE: the text it
// gets has a NUL after each character.
func TestTextScope_UTF32(t *testing.T) {
	text := "key " + synthKey + " end\n"
	utf32le := "\xff\xfe\x00\x00"
	for _, r := range text {
		utf32le += string(r) + "\x00\x00\x00"
	}
	for name, content := range map[string]string{
		"read as UTF-16LE": strings.Join(strings.Split(text, ""), "\x00") + "\x00",
		"read as UTF-8":    strings.ToValidUTF8(utf32le, "\ufffd"),
	} {
		h, _ := newHandler(t, nil)
		got := resultText(t, h, "Read", `{"type":"text","file":{"filePath":"/w/a","content":`+q(content)+`}}`)
		if !strings.Contains(got, "[[AWS_ACCESS_KEY_ID:") || strings.Contains(strings.ReplaceAll(got, `\u0000`, ""), synthKey) {
			t.Errorf("%s: got %q", name, got)
		}
	}
}

// The media shapes the agent sends: passed, not sent to the engine, counted.
func TestTextScope_ImagesAndPDFsPass(t *testing.T) {
	png, pdf := b64(pngMagic+strings.Repeat("\xff\x00", 300)), b64("%PDF-1.4\n"+synthKey)
	for name, tc := range map[string]struct {
		tool, resp, data string
	}{
		"Read image":  {"Read", `{"type":"image","file":{"base64":` + q(png) + `,"type":"image/png","originalSize":5}}`, png},
		"Read PDF":    {"Read", `{"type":"pdf","file":{"filePath":"/w/a.pdf","base64":` + q(pdf) + `,"originalSize":5}}`, pdf},
		"block image": {"mcp__srv__get", `[{"type":"image","source":{"type":"base64","media_type":"image/png","data":` + q(png) + `}}]`, png},
		"block PDF":   {"Read", `[{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":` + q(pdf) + `}}]`, pdf},
		"notebook":    {"Read", notebookResult(png, "image/png", "Figure"), png},
		"Bash image":  {"Bash", `{"stdout":` + q("data:image/png;base64,"+png) + `,"stderr":"","isImage":true}`, png},
	} {
		t.Run(name, func(t *testing.T) {
			eng := testEngine()
			h, dir := newHandler(t, func(c *Config) { c.Engine = eng })
			if got := resultText(t, h, tc.tool, tc.resp); got != "" {
				t.Errorf("replaced by %q", got)
			}
			if out := fire(t, h, evBatch, batchCall(tc.tool, "t1", tc.resp)); out.Decision != "" {
				t.Errorf("the batch stopped the turn: %+v", out)
			}
			for _, u := range eng.LastRequest().GetUnits() {
				if strings.Contains(u.GetText(), tc.data) {
					t.Error("the media data went to the engine")
				}
			}
			if !hasRow(spoolRows(t, dir), pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_SKIPPED_BINARY, "") {
				t.Error("want a SKIPPED_BINARY row")
			}
		})
	}
}

// The same fields holding anything else, and media in any other field, are
// scanned.
func TestTextScope_MediaFieldsHoldingTextAreScanned(t *testing.T) {
	png := b64(pngMagic + strings.Repeat("\xff\x00", 300))
	enc := b64("the key is " + synthKey + " here")
	pdf, gif := b64("%PDF-1.4\n"+synthKey), b64("GIF89a "+synthKey)
	for name, tc := range map[string]struct{ tool, resp string }{
		"text in Read base64":       {"Read", `{"type":"image","file":{"base64":` + q(enc) + `}}`},
		"plain text in the field":   {"Read", `{"type":"image","file":{"base64":` + q(synthKey) + `}}`},
		"text after the image":      {"Read", `{"type":"image","file":{"base64":` + q(png+" "+synthKey) + `}}`},
		"text in a source":          {"mcp__srv__get", `[{"type":"image","source":{"type":"base64","data":` + q(enc) + `}}]`},
		"stdout that is no image":   {"Bash", `{"stdout":` + q("data:image/png;base64,"+enc) + `,"isImage":true}`},
		"stdout not named as one":   {"Bash", `{"stdout":` + q("data:image/png;base64,"+png+" "+synthKey) + `,"isImage":false}`},
		"another tool's isImage":    {"mcp__srv__get", `{"stdout":` + q("data:text/plain;base64,"+enc) + `,"isImage":true}`},
		"a field named like Read's": {"mcp__srv__get", `{"base64":` + q(enc) + `}`},
		"a block that is no image":  {"mcp__srv__get", `[{"type":"text","source":{"type":"base64","data":` + q(enc) + `}}]`},
		// PDF data with a value after it: each is one condition away from a
		// shape that passes.
		"Read's shape, another tool":  {"mcp__srv__get", `{"type":"pdf","file":{"base64":` + q(pdf) + `}}`},
		"Read's shape, another type":  {"Read", `{"type":"text","file":{"base64":` + q(pdf) + `}}`},
		"a block of another type":     {"mcp__srv__get", `[{"type":"text","source":{"type":"base64","data":` + q(pdf) + `}}]`},
		"a source of another type":    {"mcp__srv__get", `[{"type":"document","source":{"type":"text","data":` + q(pdf) + `}}]`},
		"Bash's shape, another tool":  {"mcp__srv__get", `{"stdout":` + q("data:application/pdf;base64,"+pdf) + `,"isImage":true}`},
		"Bash's shape, not isImage":   {"Bash", `{"stdout":` + q("data:application/pdf;base64,"+pdf) + `,"isImage":false}`},
		"notebook's, another tool":    {"mcp__srv__get", notebookResult(gif, "image/gif", "")},
		"notebook's, another type":    {"Read", strings.Replace(notebookResult(gif, "image/gif", ""), `"notebook"`, `"text"`, 1)},
		"a PDF as a notebook's image": {"Read", notebookResult(pdf, "image/png", "")},
		"text as a notebook's image":  {"Read", notebookResult(enc, "image/png", "")},
		"text after its image":        {"Read", notebookResult(png+" "+synthKey, "image/png", "")},
		"a block inside JSON text":    {"mcp__srv__get", q(`[{"type":"document","source":{"type":"base64","data":` + q(b64("%PDF-1.4 "+synthKey)) + `}}]`)},
	} {
		t.Run(name, func(t *testing.T) {
			h, _ := newHandler(t, nil)
			if got := resultText(t, h, tc.tool, tc.resp); !strings.Contains(got, "[[AWS_ACCESS_KEY_ID:") {
				t.Errorf("no marker in %q", got)
			}
		})
	}
	// Image data in a field that is not one of them goes to the engine.
	eng := testEngine()
	h, _ := newHandler(t, func(c *Config) { c.Engine = eng })
	resultText(t, h, "Bash", `{"stdout":`+q(png)+`,"isImage":false}`)
	found := false
	for _, u := range eng.LastRequest().GetUnits() {
		found = found || u.GetText() == png
	}
	if !found {
		t.Error("base64 in stdout was not sent to the engine")
	}
}

// Decoded text is scanned with its NUL characters and without them: with
// them removed, two words run together.
func TestTextScope_DecodedTextGoesInBothForms(t *testing.T) {
	eng := testEngine()
	h, _ := newHandler(t, func(c *Config) { c.Engine = eng })
	text := "PATH=/bin\x00ID=abcdef\x00HOME=/root\x00"
	resultText(t, h, "FutureTool", q(b64(text)))
	sent := map[string]bool{}
	for _, u := range eng.LastRequest().GetUnits() {
		sent[u.GetText()] = true
	}
	if !sent[text] || !sent[strings.ReplaceAll(text, "\x00", "")] {
		t.Errorf("units sent: %v", sent)
	}
}

// What is not UTF-8 cannot be sent: base64 of it is scanned as written, and
// an instruction file with its invalid bytes replaced.
func TestTextScope_UnitsAreUTF8(t *testing.T) {
	eng := testEngine()
	h, _ := newHandler(t, func(c *Config) { c.Engine = eng })
	resultText(t, h, "FutureTool", q(b64(strings.Repeat("caf\xe9 \xff", 20))))
	units := eng.LastRequest().GetUnits()
	fire(t, h, evInstr, `{"session_id":"s1","file_path":`+q(writeTemp(t, "CLAUDE.md", "caf\xe9"))+`}`)
	for _, u := range append(units, eng.LastRequest().GetUnits()...) {
		if !utf8.ValidString(u.GetText()) {
			t.Errorf("sent %q", u.GetText())
		}
	}
}

// A long object key is scanned as any key is.
func TestTextScope_LongKeyIsScanned(t *testing.T) {
	h, dir := newHandler(t, nil)
	resultText(t, h, "FutureTool", `{`+q(synthKey+strings.Repeat("A", 300))+`:1}`)
	if !hasRow(spoolRows(t, dir), pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_RECORDED, "AWS_ACCESS_KEY_ID") {
		t.Error("the finding in the key was not recorded")
	}
}

// What the engine cannot scan is withheld, text of these shapes included.
func TestTextScope_NotScannedIsWithheld(t *testing.T) {
	for name, text := range map[string]string{"settings file": settingsFile(), "NUL": "a\x00" + synthKey, "base64": b64(strings.Repeat("x"+synthKey, 30))} {
		h, _ := newHandler(t, func(c *Config) { c.Engine = downEngine{} })
		got := resultText(t, h, "Bash", `{"stdout":`+q(text)+`,"isImage":false}`)
		if !strings.Contains(got, withheldNoticeText) || strings.Contains(got, synthKey) {
			t.Errorf("%s: got %q, want the notice", name, got)
		}
		if out := fire(t, h, evBatch, batchCall("Bash", "t1", q(text))); out.Decision != decisionBlock {
			t.Errorf("%s: the batch let it through", name)
		}
	}
}

// An instruction file that is not all UTF-8 is scanned like one that is.
func TestTextScope_InstructionFileNotUTF8(t *testing.T) {
	h, dir := newHandler(t, nil)
	p := writeTemp(t, "CLAUDE.md", "caf\xe9 "+synthKey)
	fire(t, h, evInstr, `{"session_id":"s1","file_path":`+q(p)+`}`)
	if !hasRow(spoolRows(t, dir), pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_RECORDED, "AWS_ACCESS_KEY_ID") {
		t.Errorf("rows = %v, want the finding", spoolRows(t, dir))
	}
}

// The units stay in order, with the extra views after them, and a finding's
// own replacement text survives a second view of the same text.
func TestTextScope_ReplacementTextSurvivesAView(t *testing.T) {
	h, _ := newHandler(t, func(c *Config) {
		c.Engine = &guardrailtest.Engine{Marks: []guardrailtest.Mark{{Literal: "BODY", Kind: pb.GuardrailKind_GUARDRAIL_KIND_SECRET, Type: "T", Replacement: "return 0;"}}}
	})
	var got string
	mustUnmarshal(t, []byte(resultText(t, h, "FutureTool", q("x\x00{ BODY }"))), &got)
	if !strings.HasPrefix(got, "x\x00{ return 0; /* [[T:") {
		t.Errorf("got %q", got)
	}
	// Not of a finding in encoded text, which replaces more than its own span.
	mustUnmarshal(t, []byte(resultText(t, h, "FutureTool", q(b64("some text { BODY }")))), &got)
	if !strings.HasPrefix(got, "[[T:") {
		t.Errorf("encoded text: got %q", got)
	}
}
