package guardrailhook

import (
	"encoding/base64"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/footprintai/containarium/internal/guardrail/unitid"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// What goes to the engine. Every string of a tool result is text and is
// scanned: neither its alphabet nor a NUL byte in it makes it binary. The one
// exception is an image or a PDF in a field where the agent puts one
// (mediaIn), which the model gets as a picture or a document.
//
// Some text is scanned in a second form too (textViews), because a detector
// reads a value only as it is written.

// mediaTypes are the types of the data that is passed without a scan: the
// ones the agent sends as an image or a document.
var mediaTypes = map[string]bool{
	"image/png": true, "image/jpeg": true, "image/gif": true, "image/webp": true, "application/pdf": true,
}

// mediaField is a field of a result where the agent puts an image or a PDF.
type mediaField struct {
	holder map[string]any
	key    string
	// pass is set when the field holds nothing but base64 data that opens as
	// one of mediaTypes: it is not scanned.
	pass bool
	// drop takes the whole image out of the result and leaves text in its
	// place. A marker or a notice in the data would be sent as a broken image.
	// nil where the agent takes the field for text when it is not an image.
	drop func(text string)
}

// mediaIn returns the media fields of t, a part of the result of tool. These
// are the shapes the agent uses:
//
//   - a Read: {"type":"image" or "pdf","file":{"base64":...}};
//   - a Read of a notebook: {"type":"notebook","file":{"cells":[{"outputs":[{"text":...,"image":{"image_data":...,"media_type":...}}]}]}};
//   - a content block: {"type":"image" or "document","source":{"type":"base64","data":...}};
//   - a Bash call: {"isImage":true,"stdout":"data:<type>;base64,..."}.
//
// Text inside the image or the document is not looked at.
func mediaIn(tool string, t map[string]any) []mediaField {
	typ, _ := t["type"].(string)
	file, _ := t["file"].(map[string]any)
	source, _ := t["source"].(map[string]any)
	switch {
	case tool == "Read" && file != nil && (typ == "image" || typ == "pdf"):
		return []mediaField{{holder: file, key: "base64", pass: isMedia(file["base64"])}}
	case tool == "Read" && file != nil && typ == "notebook":
		var fields []mediaField
		for _, out := range notebookOutputs(file) {
			if image, ok := out["image"].(map[string]any); ok {
				fields = append(fields, mediaField{holder: image, key: "image_data", pass: isImage(image["image_data"]) && isMediaType(image["media_type"]),
					drop: func(text string) {
						delete(out, "image")
						if have, _ := out["text"].(string); have == "" {
							out["text"] = text
						} else if !strings.Contains(have, text) {
							out["text"] = have + "\n" + text
						}
					}})
			}
		}
		return fields
	case source != nil && (typ == "image" || typ == "document") && source["type"] == "base64":
		return []mediaField{{holder: source, key: "data", pass: isMedia(source["data"]) && isMediaType(source["media_type"]), drop: func(text string) {
			delete(t, "source")
			t["type"], t["text"] = "text", text
		}}}
	case tool == bashTool && t["isImage"] == true:
		stdout, _ := t["stdout"].(string)
		_, data, ok := cutDataURI(stdout)
		return []mediaField{{holder: t, key: "stdout", pass: ok && isMedia(data)}}
	}
	return nil
}

// notebookOutputs returns the outputs of the cells of a notebook.
func notebookOutputs(notebook map[string]any) []map[string]any {
	var outputs []map[string]any
	cells, _ := notebook["cells"].([]any)
	for _, c := range cells {
		cell, _ := c.(map[string]any)
		outs, _ := cell["outputs"].([]any)
		for _, o := range outs {
			if out, ok := o.(map[string]any); ok {
				outputs = append(outputs, out)
			}
		}
	}
	return outputs
}

// openedType is the type v opens as when it is a string of nothing but
// base64 data, "" otherwise.
func openedType(v any) string {
	s, _ := v.(string)
	b, ok := decodeBase64(s)
	if !ok {
		return ""
	}
	return http.DetectContentType(b)
}

func isMedia(v any) bool { return mediaTypes[openedType(v)] }

func isImage(v any) bool {
	typ := openedType(v)
	return mediaTypes[typ] && typ != "application/pdf"
}

// isMediaType reports whether v, a media_type, is one of mediaTypes or absent.
func isMediaType(v any) bool {
	s, ok := v.(string)
	return v == nil || ok && mediaTypes[s]
}

// cutDataURI splits "data:<type>;base64,<data>".
func cutDataURI(s string) (typ, data string, ok bool) {
	rest, ok := strings.CutPrefix(s, "data:")
	if !ok {
		return "", "", false
	}
	i := strings.Index(rest[:min(len(rest), 128)], ";base64,")
	if i < 0 {
		return "", "", false
	}
	return rest[:i], rest[i+len(";base64,"):], true
}

// decodeBase64 decodes s when all of it is base64, in either alphabet, with
// or without padding and line ends. The last character of a string cut
// between two groups is dropped.
func decodeBase64(s string) ([]byte, bool) {
	s = strings.Map(func(r rune) rune {
		switch r {
		case '\n', '\r':
			return -1
		case '-':
			return '+'
		case '_':
			return '/'
		}
		return r
	}, strings.TrimSpace(s))
	s = strings.TrimRight(s, "=")
	if len(s)%4 == 1 {
		s = s[:len(s)-1]
	}
	b, err := base64.RawStdEncoding.DecodeString(s)
	return b, err == nil && len(b) > 0
}

// minEncodedText is the shortest string that is tried as encoded text. A
// shorter one holds less than 12 bytes.
const minEncodedText = 16

// textView is another form of a unit's text, scanned beside it.
type textView struct {
	text string
	// at maps each code point of text to the part of the unit's text it comes
	// from. nil when that is all of it.
	at []extent
}

// extent is a part of a text, in code points: from, up to but not to.
type extent struct{ from, to int }

// textViews returns the other forms in which text is scanned:
//
//   - without its NUL characters, so a value they split (text in UTF-16 read
//     as UTF-8 has one beside each character) is seen whole. The text as it
//     is goes too: there a NUL separates words;
//   - decoded, when all of text is base64, or a base64 data URI, of UTF-8
//     text, with its NUL characters and without them. A finding there is a
//     finding in all of the encoded string;
//   - for the output of a failed command, which the agent or the wrapper puts
//     a line of its own beside, decoded where whole lines of it are base64
//     (encodedLines).
//
// Other encoded text that is only a part of a string is not decoded.
func textViews(text string) []textView {
	var views []textView
	if strings.ContainsRune(text, 0) {
		v := textView{at: []extent{}}
		var b strings.Builder
		i := 0
		for _, r := range text {
			if r != 0 {
				b.WriteRune(r)
				v.at = append(v.at, extent{i, i + 1})
			}
			i++
		}
		v.text = b.String()
		if v.text != "" {
			views = append(views, v)
		}
	}
	data := text
	if _, d, ok := cutDataURI(text); ok {
		data = d
	}
	if len(data) >= minEncodedText {
		if b, ok := decodeBase64(data); ok && utf8.Valid(b) {
			t := strings.ReplaceAll(string(b), "\x00", "")
			if t != "" {
				views = append(views, textView{text: t})
			}
			if t != "" && t != string(b) {
				views = append(views, textView{text: string(b)})
			}
		}
	}
	if failedOutput(text) {
		views = append(views, encodedLines(text)...)
	}
	return views
}

// failedOutput reports whether text is the output of a failed command: the
// agent puts a line with the exit code before it, commandWrapper one with the
// exit status after it.
func failedOutput(text string) bool {
	number := func(s string) bool { return s != "" && strings.Trim(s, "0123456789") == "" }
	first, _, _ := strings.Cut(text, "\n")
	code, ok := strings.CutPrefix(strings.TrimSuffix(first, "\r"), "Exit code ")
	if ok && number(code) {
		return true
	}
	text = strings.TrimSuffix(text, "\n")
	status, ok := strings.CutPrefix(text[strings.LastIndexByte(text, '\n')+1:], "[exit status ")
	return ok && strings.HasSuffix(status, "]") && number(strings.TrimSuffix(status, "]"))
}

// encodedLines returns the lines of text that are base64 of UTF-8 text, all
// decoded in one view, and without its NUL characters in a second one when it
// has any. Lines belong together when they have the same length, with a shorter
// one at the end. A finding covers all of them.
func encodedLines(text string) []textView {
	var whole, bare strings.Builder
	var wholeAt, bareAt []extent
	var data strings.Builder // the lines of the current group
	var at extent
	width := 0
	flush := func() {
		if b, ok := decodeCut(data.String()); ok {
			// A line end apart, so that no two groups make up a value.
			for _, r := range string(b) + "\n" {
				whole.WriteRune(r)
				wholeAt = append(wholeAt, at)
				if r != 0 {
					bare.WriteRune(r)
					bareAt = append(bareAt, at)
				}
			}
		}
		data.Reset()
		width = 0
	}
	pos := 0 // in code points
	for _, line := range strings.SplitAfter(text, "\n") {
		chars := utf8.RuneCountInString(line)
		l := strings.TrimRight(line, "\r\n")
		if !base64Line(l) || len(l) > width {
			flush()
		}
		if base64Line(l) {
			if width == 0 {
				at.from, width = pos, len(l)
			}
			data.WriteString(l)
			at.to = pos + len(l)
			if len(l) < width || strings.HasSuffix(l, "=") {
				flush()
			}
		}
		pos += chars
	}
	flush()
	var views []textView
	if whole.Len() > 0 {
		views = append(views, textView{text: whole.String(), at: wholeAt})
	}
	if bare.Len() > 0 && bare.Len() != whole.Len() {
		views = append(views, textView{text: bare.String(), at: bareAt})
	}
	return views
}

func base64Line(s string) bool {
	return s != "" && strings.Trim(strings.TrimRight(s, "="), "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_") == ""
}

// decodeCut decodes base64 of UTF-8 text that may start and end anywhere: the
// agent cuts the middle out of long output.
func decodeCut(s string) ([]byte, bool) {
	for skip := 0; skip < 4 && len(s)-skip >= minEncodedText; skip++ {
		b, ok := decodeBase64(s[skip:])
		if !ok {
			return nil, false
		}
		// A character cut in two.
		for i := 0; i < utf8.UTFMax-1 && len(b) > 0 && !utf8.RuneStart(b[0]); i++ {
			b = b[1:]
		}
		for i := 0; i < utf8.UTFMax-1; i++ {
			if r, size := utf8.DecodeLastRune(b); r != utf8.RuneError || size != 1 {
				break
			}
			b = b[:len(b)-1]
		}
		if len(b) > 0 && utf8.Valid(b) {
			return b, true
		}
	}
	return nil, false
}

// addViews appends to req, which holds one unit per text and nothing else,
// the views of each text under path. foldViews takes the result.
func addViews(req *pb.GuardrailScanRequest, path string) (owner []int, views []textView) {
	for i, n := 0, len(req.Units); i < n; i++ {
		for _, v := range textViews(req.Units[i].GetText()) {
			req.Units = append(req.Units, &pb.GuardrailTextUnit{UnitId: unitid.Build(len(req.Units), path), Text: v.text})
			owner, views = append(owner, i), append(views, v)
		}
	}
	return owner, views
}

// foldViews moves the findings of the views, which follow the first units
// units of the request, to the texts they are views of. hidden reports a
// finding that is not in the text as it is.
func foldViews(byUnit map[int][]span, units int, texts []string, owner []int, views []textView) (hidden bool) {
	for i, v := range views {
		found := byUnit[units+i]
		delete(byUnit, units+i)
		o := owner[i]
		added := false
		for _, s := range found {
			if v.at == nil {
				s.start, s.end, s.repl = 0, utf8.RuneCountInString(texts[o]), ""
			} else {
				s.start, s.end = v.at[s.start].from, v.at[s.end-1].to
			}
			if !hasSpan(byUnit[o], s) {
				byUnit[o] = append(byUnit[o], s)
				added = true
			}
		}
		if added {
			byUnit[o] = mergeSpans(byUnit[o])
			hidden = true
		}
	}
	return hidden
}

// hasSpan reports whether spans holds s: found in both forms of the text.
func hasSpan(spans []span, s span) bool {
	for _, have := range spans {
		if have.start == s.start && have.end == s.end && have.kind == s.kind && have.typ == s.typ {
			return true
		}
	}
	return false
}
