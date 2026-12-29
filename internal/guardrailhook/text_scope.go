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

// encodedLine is one line of base64 and its place in the text.
type encodedLine struct {
	text string
	at   extent
}

// encodedLines returns the lines of text that are base64 of UTF-8 text,
// decoded: all in one view, and without the NUL characters in a second one when
// there are any. A finding covers the lines it was decoded from.
//
// Lines belong together when they have the same length, with a shorter one at
// the end. A word beside the encoded text can look like one of its lines, and
// the first line may be cut, so a group is also tried without its first or last
// line, and joined to the line before it. A line goes into the view once, or a
// few times when it is next to such a neighbour, so what is added to a scan is
// bounded by the text itself.
func encodedLines(text string) []textView {
	var whole, bare strings.Builder
	var wholeAt, bareAt []extent
	// add decodes lines as one piece.
	add := func(lines []encodedLine) bool {
		b, ok := decodeLines(lines)
		if !ok {
			return false
		}
		at := extent{lines[0].at.from, lines[len(lines)-1].at.to}
		// A line end apart, so that no two pieces make up a value.
		for _, r := range string(b) + "\n" {
			whole.WriteRune(r)
			wholeAt = append(wholeAt, at)
			if r != 0 {
				bare.WriteRune(r)
				bareAt = append(bareAt, at)
			}
		}
		return true
	}
	var group []encodedLine
	var before []encodedLine // the line before the group, when it is base64 too
	flush := func() {
		if len(group) == 0 {
			return
		}
		from, to := decodable(group)
		if from == to {
			from, to = 0, 1 // nothing decodes together: line by line
		}
		joined := false
		if len(before) > 0 {
			joined = add(append(before[:1:1], group[:to]...))
		}
		if !joined {
			add(group[:to][from:])
		}
		// A short line that decodes along may be a word, and what it decodes to
		// may touch a value: the two lines next to it go in without it too.
		if joined && len(before[0].text) < minEncodedText {
			add(group[:min(2, to)])
		}
		if to-from > 1 && len(group[to-1].text) < minEncodedText {
			add(group[max(from, to-3) : to-1])
		}
		for k := range group {
			if k < from || k >= to {
				add(group[k : k+1])
			}
		}
		before, group = group[len(group)-1:], nil
	}
	pos := 0 // in code points
	for _, line := range strings.SplitAfter(text, "\n") {
		l := encodedLine{strings.TrimRight(line, "\r\n"), extent{pos, pos}}
		pos += utf8.RuneCountInString(line)
		if !base64Line(l.text) {
			flush()
			before = nil
			continue
		}
		l.at.to += len(l.text)
		if len(group) > 0 && len(l.text) > len(group[0].text) {
			flush()
		}
		group = append(group, l)
		if strings.HasSuffix(l.text, "=") {
			flush()
			before = nil
		} else if len(l.text) < len(group[0].text) {
			flush()
		}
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

// decodable returns the part of a group that decodes: all of it, or without its
// last line, its first, or both. from == to when none does.
func decodable(group []encodedLine) (from, to int) {
	n := len(group)
	for _, part := range [][2]int{{0, n}, {0, n - 1}, {1, n}, {1, n - 1}} {
		if part[0] < part[1] {
			if _, ok := decodeLines(group[part[0]:part[1]]); ok {
				return part[0], part[1]
			}
		}
	}
	return 0, 0
}

func decodeLines(lines []encodedLine) ([]byte, bool) {
	var b strings.Builder
	for _, l := range lines {
		b.WriteString(l.text)
	}
	return decodeCut(b.String())
}

// base64Line reports whether s can be a line of base64. A long hexadecimal
// number, such as a hash, is not taken for one.
func base64Line(s string) bool {
	const hex = "0123456789abcdefABCDEF"
	if len(s) >= 32 && strings.Trim(s, hex) == "" {
		return false
	}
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
