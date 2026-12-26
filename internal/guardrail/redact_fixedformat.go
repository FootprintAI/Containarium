package guardrail

import (
	"errors"
	"os"
	"path"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Fixed-format source gives meaning to columns: 1-6 is the sequence area, 7
// the indicator, 8-72 the code, and whatever follows column 72 is an
// identification area the compiler ignores. A placeholder is longer or
// shorter than the value it replaces, so substituting it blindly can push
// code past column 72 and the written copy no longer compiles. This file
// lays such lines out again. Columns are counted in bytes, as compilers
// count them, with tab stops every 8 columns.
//
// The rule is to refuse, not to guess: what is rewritten is kept narrow, and
// a line that would need anything else fails the file.
//
// Only the copy Redact writes is laid out. Written, which the hook also uses
// for what it shows a model, never adds a line break.

const (
	fixedIndicatorCol = 6  // 0-based: column 7
	fixedCodeCol      = 7  // column 8
	fixedEndCol       = 72 // first column of the identification area
	fixedCodeWidth    = fixedEndCol - fixedCodeCol
	fixedAreaB        = 4 // column 12, as an offset into the code area
	fixedLineMax      = 80
)

// fixedFormatExtensions are the file extensions treated as candidates for
// fixed format. FixedFormatExtensionsEnv adds more (comma-separated, each
// with its leading dot).
var fixedFormatExtensions = map[string]bool{".cbl": true, ".cob": true, ".cpy": true}

// FixedFormatExtensionsEnv names the environment variable listing extra
// extensions, for example ".src,.inc".
const FixedFormatExtensionsEnv = "CONTAINARIUM_GUARDRAIL_FIXED_FORMAT_EXTENSIONS"

// hasFixedFormatExtension reports whether ext (with its dot) is one of the
// defaults or listed in FixedFormatExtensionsEnv.
func hasFixedFormatExtension(ext string) bool {
	ext = strings.ToLower(ext)
	if fixedFormatExtensions[ext] {
		return true
	}
	for _, e := range strings.Split(os.Getenv(FixedFormatExtensionsEnv), ",") {
		if e = strings.ToLower(strings.TrimSpace(e)); strings.HasPrefix(e, ".") && e == ext {
			return true
		}
	}
	return false
}

// Reasons a file cannot be laid out. None quotes the file's text.
var (
	errFixedSequence  = errors.New("a finding is in the sequence or indicator area, which a placeholder does not fit")
	errFixedSpan      = errors.New("a finding crosses lines or columns that cannot be joined")
	errFixedDirective = errors.New("a directive line would pass column 72")
	errFixedToken     = errors.New("a word or literal does not fit within column 72")
	errFixedMarker    = errors.New("a placeholder's type name, or an engine's replacement text, cannot be written into fixed-format source")
	errFixedConcat    = errors.New("a literal would have to be split where \"&\" is not known to be allowed")
	errFixedComment   = errors.New("a line with a comment that follows code without a space, or continues onto another line, cannot be laid out")
	errFixedExec      = errors.New("a line inside an EXEC block would have to be laid out")
	errFixedIdent     = errors.New("a line to be laid out has text past column 72 that is not an identification field")
)

// isFixedFormat reports whether the unit is fixed-format source. It errs
// towards no: a source that is not recognised is written by plain
// substitution, as every other file is. All of these must hold: the name ends
// in one of the fixed-format extensions; no directive selects free format; every line that is
// not blank, a comment or a directive has a valid indicator in column 7, a
// sequence area that is blank or holds a digit, and at most 80 columns; and no
// line's code runs on past column 72 (an unclosed literal that is not
// continued, or a word across columns 72 and 73).
func isFixedFormat(id, text string) bool {
	if !hasFixedFormatExtension(path.Ext(id)) || freeFormatDirective(text) {
		return false
	}
	lines := splitFixed(text)
	for i, l := range lines {
		cells := l.expand()
		s := cellText(cells)
		if t := strings.TrimSpace(s); t == "" || strings.HasPrefix(t, ">>") || strings.HasPrefix(t, "$") {
			continue
		}
		if l.comment() {
			continue
		}
		seq, ind, code, ident := columns(cells)
		if t := strings.TrimSpace(cellText(seq)); t != "" && !strings.ContainsAny(t, "0123456789") {
			return false
		}
		if ind != 0 && !strings.ContainsRune(" -Dd$>", ind) {
			return false
		}
		// "DISPLAY" from column 7 is free format, not a debugging line.
		if (ind == 'D' || ind == 'd') && len(code) > 0 && (unicode.IsLetter(code[0].r) || unicode.IsDigit(code[0].r) || code[0].r == '-' || code[0].r == '_') {
			return false
		}
		if len(s) > fixedLineMax {
			return false
		}
		if len(ident) == 0 || continued(lines, i) {
			continue
		}
		c := cellText(code)
		if openQuote(c, 0) != 0 || strings.HasSuffix(strings.TrimSpace(cellText(ident)), ".") {
			return false
		}
		if len(c) == fixedCodeWidth && fixedWordByte(c[len(c)-1]) && fixedWordByte(cellText(ident)[0]) {
			return false
		}
	}
	return true
}

// freeFormatDirective reports whether a line selects free format:
// ">>SOURCE [FORMAT [IS]] FREE" or "$SET SOURCEFORMAT"FREE"".
func freeFormatDirective(text string) bool {
	squeeze := strings.NewReplacer(" ", "", "\t", "", `"`, "", "'", "", "(", "")
	for line := range strings.SplitSeq(text, "\n") {
		s := squeeze.Replace(strings.ToUpper(line))
		for _, d := range []string{">>SOURCEFREE", ">>SOURCEFORMATFREE", ">>SOURCEFORMATISFREE", "$SETSOURCEFORMATFREE"} {
			if strings.Contains(s, d) {
				return true
			}
		}
	}
	return false
}

func fixedWordByte(c byte) bool {
	return c == '-' || c == '_' || c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}

// fixedCell is one column of a line: a rune (or one column of an expanded
// tab) and its code-point offset in the file, -1 for padding.
type fixedCell struct {
	r   rune
	off int
}

type fixedLine struct {
	text  string // without the line ending
	eol   string
	start int // code-point offset of the line in the file
}

func splitFixed(text string) []fixedLine {
	var out []fixedLine
	at := 0
	for text != "" {
		l := fixedLine{start: at}
		if i := strings.IndexByte(text, '\n'); i >= 0 {
			l.text, l.eol, text = text[:i], "\n", text[i+1:]
		} else {
			l.text, text = text, ""
		}
		if strings.HasSuffix(l.text, "\r") {
			l.text, l.eol = l.text[:len(l.text)-1], "\r"+l.eol
		}
		at += utf8.RuneCountInString(l.text) + utf8.RuneCountInString(l.eol)
		out = append(out, l)
	}
	return out
}

func (l fixedLine) expand() []fixedCell {
	out := make([]fixedCell, 0, len(l.text))
	off, col := l.start, 0
	for _, r := range l.text {
		if r == '\t' {
			out = append(out, fixedCell{' ', off})
			for col++; col%8 != 0; col++ {
				out = append(out, fixedCell{' ', -1})
			}
		} else {
			out = append(out, fixedCell{r, off})
			col += utf8.RuneLen(r)
		}
		off++
	}
	return out
}

func (l fixedLine) indicator() rune {
	_, ind, _, _ := columns(l.expand())
	return ind
}

func (l fixedLine) comment() bool {
	ind := l.indicator()
	return ind == '*' || ind == '/'
}

func (l fixedLine) blank() bool { return strings.TrimSpace(l.text) == "" }

// continued reports whether the next code line after i continues it.
func continued(lines []fixedLine, i int) bool {
	for _, l := range lines[i+1:] {
		if l.blank() || l.comment() {
			continue
		}
		return l.indicator() == '-'
	}
	return false
}

// columns splits a line's cells at columns 7, 8 and 73. ind is 0 for a line
// that does not reach column 7.
func columns(cells []fixedCell) (seq []fixedCell, ind rune, code, ident []fixedCell) {
	col, a, b := 0, len(cells), len(cells)
	at := -1
	for i, c := range cells {
		if col == fixedIndicatorCol {
			at = i
		}
		if col >= fixedIndicatorCol && a == len(cells) {
			a = i
		}
		col += utf8.RuneLen(c.r)
		if col > fixedEndCol {
			b = i
			break
		}
	}
	seq = cells[:a]
	if at >= 0 {
		ind = cells[at].r
		code = cells[at+1 : b]
	}
	return seq, ind, code, cells[b:]
}

func cellText(cells []fixedCell) string {
	var b strings.Builder
	for _, c := range cells {
		b.WriteRune(c.r)
	}
	return b.String()
}

// tabInLiteral reports whether a tab lies between quotes on the line, where
// writing it as spaces would change the value.
func tabInLiteral(s string) bool {
	var q byte
	for i := 0; i < len(s); i++ {
		if s[i] == '\t' && q != 0 {
			return true
		}
		q = openQuote(s[i:i+1], q)
	}
	return false
}

// openQuote returns the quote left open at the end of s, scanning from the
// open quote q (0 for none). A floating comment ends the scan.
func openQuote(s string, q byte) byte {
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case q != 0:
			if c == q {
				q = 0 // a doubled quote opens again at once
			}
		case c == '"' || c == '\'':
			q = c
		case c == '*' && i+1 < len(s) && s[i+1] == '>':
			return 0
		}
	}
	return q
}

// fixedSpan is a span to replace: code-point offsets in the file and the
// function that gives the text for the value found there.
type fixedSpan struct {
	start, end int
	write      func(value string) string
	// restored says the value is vaulted and may be put back.
	restored bool
}

// fixedGroup is one logical line: a line and the '-' lines that continue it.
type fixedGroup struct {
	members []int
	spans   []fixedSpan
	exec    bool // the line is part of an EXEC ... END-EXEC block
}

// redactFixedFormat replaces spans (sorted, not overlapping) in a fixed-format
// source. A logical line that still fits is plain substitution; one that does
// not is broken between words onto new area-B lines, a literal too long for a
// line is split with "&", and a comment is wrapped onto more comment lines.
// Anything that cannot be laid out is an error and no text is returned.
func redactFixedFormat(text string, spans []fixedSpan) (string, error) {
	lines := splitFixed(text)
	var groups []*fixedGroup
	groupOf := make([]*fixedGroup, len(lines))
	var last *fixedGroup // the last code line's group
	for i, l := range lines {
		if !l.blank() && !l.comment() && l.indicator() == '-' && last != nil {
			last.members = append(last.members, i)
			groupOf[i] = last
			continue
		}
		g := &fixedGroup{members: []int{i}}
		groups = append(groups, g)
		groupOf[i] = g
		if !l.blank() && !l.comment() {
			last = g
		}
	}
	runes := []rune(text)
	for _, s := range spans {
		// Space around a value is not sensitive, and replacing a line ending
		// would join two lines.
		for s.start < s.end && unicode.IsSpace(runes[s.start]) {
			s.start++
		}
		for s.end > s.start && unicode.IsSpace(runes[s.end-1]) {
			s.end--
		}
		if s.start == s.end {
			continue
		}
		i, found := slices.BinarySearchFunc(lines, s.start, func(l fixedLine, at int) int { return l.start - at })
		if !found {
			i--
		}
		g := groupOf[i]
		end := g.members[len(g.members)-1]
		if end+1 < len(lines) && s.end > lines[end+1].start {
			return "", errFixedSpan
		}
		g.spans = append(g.spans, s)
	}

	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = l.text + l.eol
	}
	markExec(lines, groups)
	identArea := usesIdentArea(lines)
	for _, g := range groups {
		if len(g.spans) == 0 {
			continue
		}
		s, err := layoutFixed(lines, g, identArea)
		if err != nil {
			return "", err
		}
		// The group is written where it ends, after any comment or blank
		// line that sat between its lines.
		for _, i := range g.members {
			out[i] = ""
		}
		out[g.members[len(g.members)-1]] = s
	}
	return strings.Join(out, ""), nil
}

// codeOnly returns a line's code without its floating comment.
func codeOnly(l fixedLine) string {
	if l.comment() {
		return ""
	}
	_, _, code, _ := columns(l.expand())
	s := cellText(code)
	if i := floatingComment(s); i >= 0 {
		s = s[:i]
	}
	return s
}

// floatingComment is where "*>" first stands outside a literal, or -1.
func floatingComment(s string) int {
	var q byte
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case q != 0:
			if c == q {
				q = 0
			}
		case c == '"' || c == '\'':
			q = c
		case c == '*' && i+1 < len(s) && s[i+1] == '>':
			return i
		}
	}
	return -1
}

// outsideLiterals returns s with what is quoted blanked.
func outsideLiterals(s string) string {
	b := []byte(s)
	var q byte
	for i, c := range b {
		switch {
		case q != 0:
			if c == q {
				q = 0
			}
			b[i] = ' '
		case c == '"' || c == '\'':
			q = c
			b[i] = ' '
		}
	}
	return string(b)
}

// markExec marks the logical lines that are part of an EXEC block, whose
// contents are another language.
func markExec(lines []fixedLine, groups []*fixedGroup) {
	inside := false
	for _, g := range groups {
		g.exec = inside
		for _, i := range g.members {
			for _, w := range strings.Fields(strings.ToUpper(outsideLiterals(codeOnly(lines[i])))) {
				switch strings.TrimRight(w, ".") {
				case "EXEC":
					inside, g.exec = true, true
				case "END-EXEC":
					inside = false
				}
			}
		}
	}
}

// wordsBefore returns the last two words of code above line i.
func wordsBefore(lines []fixedLine, i int) []string {
	var out []string
	for i--; i >= 0 && len(out) < 2; i-- {
		out = append(strings.Fields(codeOnly(lines[i])), out...)
	}
	return out
}

// usesIdentArea reports whether most of the file's lines carry an
// identification field, as a source that uses columns 73-80 does. A lone
// word there is as likely to be free-format code.
func usesIdentArea(lines []fixedLine) bool {
	with, total := 0, 0
	for _, l := range lines {
		if l.blank() {
			continue
		}
		total++
		if _, _, _, ident := columns(l.expand()); strings.TrimSpace(cellText(ident)) != "" && identField(ident) {
			with++
		}
	}
	return 2*with > total
}

// identField reports whether what follows column 72 is an identification
// field: one word of up to 8 letters and digits, at least three of them
// digits, starting at column 73. Anything else may be free-format code.
func identField(cells []fixedCell) bool {
	s := strings.TrimRight(cellText(cells), " ")
	if len(s) > fixedLineMax-fixedEndCol {
		return false
	}
	digits := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			digits++
		} else if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') {
			return false
		}
	}
	return s == "" || digits >= 3
}

// isIdent reports whether cells, the text past column 72 of one line, may be
// kept there while the line is written again: nothing, or an identification
// field in a file that uses them.
func isIdent(cells []fixedCell, identArea bool) bool {
	return strings.TrimSpace(cellText(cells)) == "" || identArea && identField(cells)
}

// markerOK reports whether text is one placeholder that can stand in the
// source: "[[", a type and digest of letters, digits, "_", "-", "." and ":",
// then "]]". A space, a quote or a comment opener in it would change how the
// line reads.
func markerOK(text string) bool {
	inner, ok := strings.CutPrefix(text, "[[")
	if !ok {
		return false
	}
	inner, ok = strings.CutSuffix(inner, "]]")
	if !ok {
		return false
	}
	return !strings.ContainsFunc(inner, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune("_-.:", r)
	})
}

// layoutFixed writes one logical line with its spans replaced.
func layoutFixed(lines []fixedLine, g *fixedGroup, identArea bool) (string, error) {
	var code []fixedCell
	seqs := make([]string, len(g.members))
	idents := make([][]fixedCell, len(g.members))
	// joined are the offsets that are layout between the parts of a
	// continued line, and so may lie inside a value.
	joined := map[int]bool{}
	var ind rune
	var q byte
	for k, i := range g.members {
		seq, li, c, ident := columns(lines[i].expand())
		seqs[k], idents[k] = cellText(seq), ident
		// How much of columns 8-72 the line leaves blank: inside a literal
		// those spaces are part of its value.
		short := fixedCodeWidth - len(cellText(c))
		if k == 0 {
			ind = li
			if len(g.members) > 1 {
				q = openQuote(cellText(c), 0)
			}
		} else {
			// A word continued from the line above, or a comment there, is
			// not handled.
			all := lines[i].expand()
			for len(c) > 0 && c[0].r == ' ' {
				c = c[1:]
			}
			if q == 0 || len(c) == 0 || c[0].r != rune(q) {
				return "", errFixedSpan
			}
			// The sequence area, the '-' and the reopening quote are layout
			// only inside a value that began on an earlier line and goes on
			// past the quote. A value that begins or ends in them is not.
			quoteAt := c[0].off
			for _, x := range append(slices.Clone(all[:len(seq)+1]), c[0]) {
				if slices.ContainsFunc(g.spans, func(s fixedSpan) bool {
					return s.start < lines[i].start && s.end > quoteAt+1 && x.off < s.end
				}) {
					joined[x.off] = true
				}
			}
			c = c[1:]
			q = openQuote(cellText(c), q)
		}
		code = append(code, c...)
		if q != 0 && k+1 < len(g.members) {
			for range short {
				code = append(code, fixedCell{' ', -1})
			}
		}
	}

	// Replace, back to front. A line is laid out so that it also ends by
	// column 72 once the values are restored: room holds, per placeholder,
	// how much longer its value is.
	room := fixedRoom{}
	inCode := 0
	var bad bool
	marker := func(s fixedSpan) func(string) string {
		return func(value string) string {
			repl := s.write(value)
			bad = bad || !markerOK(repl)
			extra := 0
			if s.restored {
				extra = len(value) - len(repl)
			}
			room[repl] = max(room[repl], extra)
			return repl
		}
	}
	for n := len(g.spans) - 1; n >= 0; n-- {
		s := g.spans[n]
		in := func(c fixedCell) bool { return c.off >= s.start && c.off < s.end }
		a := slices.IndexFunc(code, in)
		if a < 0 {
			// Wholly in one line's identification area, which the compiler
			// ignores: substituted there.
			k := slices.IndexFunc(idents, func(id []fixedCell) bool {
				// Padding cells (a tab's) have no offset.
				real := func(c fixedCell) bool { return c.off >= 0 }
				i := slices.IndexFunc(id, real)
				return i >= 0 && s.start >= id[i].off && s.end <= id[lastIndex(id, real)].off+1
			})
			if k < 0 {
				return "", errFixedSequence
			}
			idents[k] = replaceCells(idents[k], slices.IndexFunc(idents[k], in), lastIndex(idents[k], in)+1, marker(s))
			continue
		}
		b := lastIndex(code, in) + 1
		covered := map[int]bool{}
		for _, c := range code[a:b] {
			covered[c.off] = true
		}
		for off := s.start; off < s.end; off++ {
			if !covered[off] && !joined[off] && !isLineSpace(lines, off) {
				return "", errFixedSpan
			}
		}
		code = replaceCells(code, a, b, marker(s))
		inCode++
	}

	if bad {
		return "", errFixedMarker
	}
	first := lines[g.members[0]]
	if len(g.members) == 1 {
		// A line that still fits keeps its own bytes, tabs included; so
		// does one where only the identification area changed.
		plain := substituteLine(first, g.spans)
		// So does a comment whose tail is not an identification field: the
		// compiler reads none of it, and moving it could only do harm.
		if inCode == 0 || (first.comment() && !isIdent(idents[0], identArea)) ||
			(len(idents[0]) == 0 && len(cellText(fixedLine{text: plain}.expand())) <= fixedEndCol) {
			return plain + first.eol, nil
		}
	} else if inCode == 0 {
		return "", errFixedSpan
	}
	// Past this point the line is written again.
	if g.exec {
		return "", errFixedExec
	}
	if slices.ContainsFunc(idents, func(id []fixedCell) bool { return !isIdent(id, identArea) }) {
		return "", errFixedIdent
	}
	body := strings.TrimRight(cellText(code), " ")
	if ind != '*' && ind != '/' {
		for _, i := range g.members {
			if tabInLiteral(lines[i].text) {
				return "", errFixedToken
			}
		}
	}
	codes, err := wrapFixed(ind, body, room, wordsBefore(lines, g.members[0]))
	if err != nil {
		return "", err
	}

	var b strings.Builder
	final := lines[g.members[len(g.members)-1]].eol
	n := max(len(codes), len(g.members))
	for k := range n {
		line := ""
		if k < len(seqs) {
			line = seqs[k]
		}
		o := fixedOut{ind: ' '}
		if k < len(codes) {
			o = codes[k]
		}
		if k < len(idents) && len(idents[k]) > 0 {
			line = padRight(line, fixedIndicatorCol) + string(o.ind) + padRight(o.code, fixedCodeWidth) + cellText(idents[k])
		} else if k < len(codes) {
			line = padRight(line, fixedIndicatorCol) + string(o.ind) + o.code
		}
		b.WriteString(line)
		switch {
		case k == n-1:
			b.WriteString(final)
		case first.eol != "":
			b.WriteString(first.eol)
		default:
			b.WriteString("\n")
		}
	}
	return b.String(), nil
}

// substituteLine replaces spans, all of them on l, in the line as written.
func substituteLine(l fixedLine, spans []fixedSpan) string {
	r := []rune(l.text)
	for n := len(spans) - 1; n >= 0; n-- {
		s := spans[n]
		a, b := s.start-l.start, s.end-l.start
		r = slices.Replace(r, a, b, []rune(s.write(string(r[a:b])))...)
	}
	return string(r)
}

func replaceCells(cells []fixedCell, a, b int, write func(string) string) []fixedCell {
	var repl []fixedCell
	for _, r := range write(cellText(cells[a:b])) {
		repl = append(repl, fixedCell{r, -1})
	}
	return slices.Concat(cells[:a], repl, cells[b:])
}

func lastIndex(cells []fixedCell, f func(fixedCell) bool) int {
	for i := len(cells) - 1; i >= 0; i-- {
		if f(cells[i]) {
			return i
		}
	}
	return -1
}

// isLineSpace reports whether the code point at off is a line ending.
func isLineSpace(lines []fixedLine, off int) bool {
	i, found := slices.BinarySearchFunc(lines, off, func(l fixedLine, at int) int { return l.start - at })
	if !found {
		i--
	}
	at := off - lines[i].start
	r := []rune(lines[i].text)
	return at >= len(r) || unicode.IsSpace(r[at])
}

func padRight(s string, n int) string {
	if len(s) >= n {
		return s
	}
	return s + strings.Repeat(" ", n-len(s))
}

// fixedOut is one output line: its indicator and its code from column 8.
type fixedOut struct {
	ind  rune
	code string
}

// fixedRoom is, per placeholder written, the columns restoring its value adds.
type fixedRoom map[string]int

// width is the columns s takes: as written, or restored if that is longer.
func (r fixedRoom) width(s string) int {
	n := len(s)
	for tok, extra := range r {
		n += strings.Count(s, tok) * extra
	}
	return n
}

// wrapFixed lays body, the code area of one logical line, out over lines that
// end by column 72.
func wrapFixed(ind rune, body string, room fixedRoom, before []string) ([]fixedOut, error) {
	if ind == 0 {
		ind = ' '
	}
	isComment := ind == '*' || ind == '/'
	if len(body) <= fixedCodeWidth && (isComment || room.width(body) <= fixedCodeWidth) {
		return []fixedOut{{ind, body}}, nil
	}
	rest := strings.TrimLeft(body, " ")
	indent := len(body) - len(rest)
	switch {
	case ind == '*' || ind == '/':
		// A "*>" opening in column 7 stays on every line: free format
		// reads it, and does not read a bare "*".
		if after, ok := strings.CutPrefix(body, ">"); ok && ind == '*' {
			return wrapComment(ind, 0, after, "> ")
		}
		return wrapComment(ind, indent, rest, "")
	case ind == '$' || ind == '>' || strings.HasPrefix(rest, ">>"):
		return nil, errFixedDirective
	}

	words, comment, err := fixedWords(body)
	if err != nil {
		return nil, err
	}
	var out []fixedOut
	if comment != "" {
		// A floating comment that no longer fits goes above its statement.
		if len(words) > 0 {
			body = strings.TrimRight(body[:len(body)-len(comment)], " ")
		}
		// It stays a "*>" comment, which free format reads too.
		at := fixedAreaB
		if len(words) == 0 {
			at = indent
		}
		c, err := wrapComment(' ', at, comment, "*> ")
		if err != nil {
			return nil, err
		}
		if len(words) == 0 {
			return c, nil
		}
		out = c
		if room.width(body) <= fixedCodeWidth {
			return append(out, fixedOut{ind, body}), nil
		}
	}

	cur := ""
	next := max(fixedAreaB, indent) // where a new line starts
	for i, w := range words {
		if cur != "" && room.width(cur+w.gap+w.text) <= fixedCodeWidth {
			cur += w.gap + w.text
			continue
		}
		at := indent
		if i > 0 {
			out = append(out, fixedOut{ind, cur})
			at = next
		}
		// A word that does not fit where it would stand moves left to area B
		// before any splitting.
		if at > fixedAreaB && at+room.width(w.text) > fixedCodeWidth {
			at = fixedAreaB
		}
		if at+room.width(w.text) <= fixedCodeWidth {
			cur = strings.Repeat(" ", at) + w.text
			continue
		}
		prior := slices.Clone(before)
		for _, p := range words[:i] {
			prior = append(prior, p.text)
		}
		if !concatAllowed(prior) {
			return nil, errFixedConcat
		}
		parts, err := splitLiteral(w.text, at, room)
		if err != nil {
			return nil, err
		}
		for _, p := range parts[:len(parts)-1] {
			out = append(out, fixedOut{ind, p})
		}
		cur = parts[len(parts)-1]
	}
	return append(out, fixedOut{ind, cur}), nil
}

type fixedWord struct{ gap, text string }

// fixedWords splits code at the spaces outside literals, and returns a
// floating comment apart.
func fixedWords(body string) (words []fixedWord, comment string, err error) {
	for i := 0; i < len(body); {
		from := i
		for i < len(body) && body[i] == ' ' {
			i++
		}
		if i == len(body) {
			break
		}
		if strings.HasPrefix(body[i:], "*>") {
			return words, body[i:], nil
		}
		start := i
		var q byte
		for ; i < len(body) && (q != 0 || body[i] != ' '); i++ {
			if q == 0 && strings.HasPrefix(body[i:], "*>") {
				return nil, "", errFixedComment
			}
			switch c := body[i]; {
			case q == c:
				q = 0
			case q == 0 && (c == '"' || c == '\''):
				q = c
			}
		}
		if q != 0 {
			return nil, "", errFixedToken
		}
		words = append(words, fixedWord{body[from:start], body[start:i]})
	}
	return words, "", nil
}

// fixedAtoms splits s into the pieces that are never divided: a placeholder
// (anything from "[[" to "]]", whatever its type), a doubled quote q, or one
// rune.
func fixedAtoms(s string, q byte) []string {
	var out []string
	for i := 0; i < len(s); {
		n := 0
		switch end := strings.Index(s[i:], "]]"); {
		case end > 0 && strings.HasPrefix(s[i:], "[["):
			n = end + len("]]")
		case q != 0 && i+1 < len(s) && s[i] == q && s[i+1] == q:
			n = 2
		default:
			_, n = utf8.DecodeRuneInString(s[i:])
		}
		out = append(out, s[i:i+n])
		i += n
	}
	return out
}

// wrapComment wraps a comment's text onto comment lines, between words; a
// word longer than a line is divided, never inside a placeholder. lead opens
// every line: "*> " for a floating comment, "" on an indicator comment line.
func wrapComment(ind rune, indent int, text, lead string) ([]fixedOut, error) {
	if indent > fixedCodeWidth/2 {
		indent = 1
	}
	text = strings.TrimPrefix(text, strings.TrimSpace(lead))
	var out []fixedOut
	pad := strings.Repeat(" ", indent) + lead
	cur := ""
	flush := func() {
		if cur != "" {
			out = append(out, fixedOut{ind, pad + cur})
			cur = ""
			if ind == '/' {
				ind = '*' // '/' ejects a page only once
			}
		}
	}
	width := fixedCodeWidth - len(pad)
	for _, w := range strings.Fields(text) {
		if cur != "" && len(cur)+1+len(w) <= width {
			cur += " " + w
			continue
		}
		flush()
		for _, a := range fixedAtoms(w, 0) {
			if len(a) > width {
				return nil, errFixedToken
			}
			if len(cur)+len(a) > width {
				flush()
			}
			cur += a
		}
	}
	flush()
	return out, nil
}

// concatAllowed reports whether a literal preceded by these words may be
// written as literals joined by "&": as the operand of VALUE [IS], MOVE or
// DISPLAY. Elsewhere (ALL, CALL and the rest) it is not attempted.
func concatAllowed(prior []string) bool {
	n := len(prior)
	if n == 0 {
		return false
	}
	switch strings.ToUpper(prior[n-1]) {
	case "VALUE", "MOVE", "DISPLAY":
		return true
	case "IS":
		return n > 1 && strings.EqualFold(prior[n-2], "VALUE")
	}
	return false
}

// splitLiteral divides a plain alphanumeric literal, with nothing but
// punctuation after it, into literals joined by "&", the first starting at
// indent. A prefixed literal (N, Z, X, B) is not divided.
func splitLiteral(word string, indent int, room fixedRoom) ([]string, error) {
	j := strings.LastIndexAny(word, `"'`)
	if j <= 0 || word[0] != word[j] || strings.Trim(word[j+1:], ".,;") != "" {
		return nil, errFixedToken
	}
	q := word[0]
	quote := string(q)
	inner, tail := word[1:j], word[j+1:]
	if strings.Contains(strings.ReplaceAll(inner, quote+quote, ""), quote) {
		return nil, errFixedToken // more than one literal
	}
	atoms := fixedAtoms(inner, q)
	var out []string
	for {
		line := strings.Repeat(" ", indent) + quote
		if left := strings.Join(atoms, ""); room.width(line+left)+1+len(tail) <= fixedCodeWidth {
			return append(out, line+left+quote+tail), nil
		}
		n := 0
		// At least one atom stays for the last literal: none is empty.
		for n < len(atoms)-1 && room.width(line+atoms[n])+len(`" &`) <= fixedCodeWidth {
			line += atoms[n]
			n++
		}
		if n == 0 {
			return nil, errFixedToken
		}
		out = append(out, line+quote+" &")
		atoms, indent = atoms[n:], fixedAreaB
	}
}
