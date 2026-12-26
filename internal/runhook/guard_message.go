package runhook

import (
	"regexp"
	"strings"
)

// The effect guards read every quoted word again as shell text, to catch
// `sh -c "..."`. A commit message is data git stores, so read that way an
// e-mail trailer (`<a@example.com>`) is a redirect. guardView hides the message
// values of `git commit` from the guards.
//
// It does not rely on ParseCommand, which does not model comments, heredocs or
// quotes nested in a substitution: a command it misreads could put a command the
// shell runs inside what looks like a message. readPlainLine accepts only
// constructs it reads exactly as the shell does, and anything else leaves the
// line as it is, guarded in full.

// guardView is the command the effect guards judge: c, or c without the text of
// its commit messages. Only the guards use it; hard denies, deny entries, the
// allowlist and the level all judge the line as written.
func guardView(command string, c Command) Command {
	masked, ok := maskCommitMessages(command)
	if !ok {
		return c
	}
	m, err := ParseCommand(masked)
	if err != nil {
		return c
	}
	return m
}

type plainWord struct {
	start, end int    // the word's bytes in the line
	text       string // its value, quotes removed
}

var (
	heredocOpen = regexp.MustCompile(`^\$\(cat <<'([A-Za-z_]+)'\n`)
	// shortMessageFlag is -m, alone or ending a cluster of flags that take no
	// value, with the message possibly attached.
	shortMessageFlag = regexp.MustCompile(`^-[aesnqvpio]*m`)
	// shortSwitches is a cluster of git commit flags that take no value.
	shortSwitches = regexp.MustCompile(`^-[aesnqvpio]+$`)
)

// longSwitches are the long options of git commit, taking no value, that a
// masked line may use. git also accepts abbreviations of long options, so only
// a name known in full says whether the next word is a value.
var longSwitches = map[string]bool{
	"--all": true, "--allow-empty": true, "--allow-empty-message": true, "--amend": true,
	"--include": true, "--no-edit": true, "--no-verify": true, "--only": true,
	"--quiet": true, "--signoff": true, "--verbose": true,
}

// pipeReaders are the programs a line may pipe into and still be masked: they
// print their input and do not run it.
var pipeReaders = map[string]bool{"head": true, "tail": true, "cat": true, "grep": true, "wc": true}

// maskCommitMessages replaces each commit message value in line with a
// placeholder. false when the line has none or is not read exactly.
func maskCommitMessages(line string) (string, bool) {
	segments, ok := readPlainLine(line)
	if !ok {
		return "", false
	}
	var values []plainWord
	for _, seg := range segments {
		words, known := commitMessageWords(seg)
		if !known {
			return "", false
		}
		values = append(values, words...)
	}
	if len(values) == 0 {
		return "", false
	}
	var b strings.Builder
	last := 0
	for _, v := range values {
		b.WriteString(line[last:v.start])
		b.WriteString("message")
		last = v.end
	}
	b.WriteString(line[last:])
	return b.String(), true
}

// commitMessageWords are the words of one command that git stores as commit
// message, trailer or author text. false for a git commit with an option other
// than a message option or a known switch: which words are values then depends
// on that option.
func commitMessageWords(seg []plainWord) ([]plainWord, bool) {
	if len(seg) == 0 || seg[0].text != "git" {
		return nil, true
	}
	i := 1
	for i < len(seg) {
		if w := seg[i].text; w == "-C" {
			i += 2
		} else if strings.HasPrefix(w, "--git-dir=") || strings.HasPrefix(w, "--work-tree=") {
			i++
		} else {
			break
		}
	}
	if i >= len(seg) || seg[i].text != "commit" {
		return nil, true
	}
	var out []plainWord
	for i++; i < len(seg); i++ {
		w := seg[i].text
		short := shortMessageFlag.FindString(w)
		switch {
		case w == "--":
			return out, true
		case w == "--message" || w == "--trailer" || w == "--author" || (short != "" && short == w):
			if i+1 < len(seg) {
				i++
				out = append(out, seg[i])
			}
		case strings.HasPrefix(w, "--message=") || strings.HasPrefix(w, "--trailer=") ||
			strings.HasPrefix(w, "--author=") || short != "":
			out = append(out, seg[i])
		case longSwitches[w] || shortSwitches.MatchString(w):
		case strings.HasPrefix(w, "-"):
			return nil, false
		}
	}
	return out, true
}

// readPlainLine splits line into commands of words. It accepts unquoted words of
// ordinary characters, single quotes, double quotes holding no expansion or
// escape, `"$(cat <<'DELIM' ... DELIM)"`, the operators && || ; | and newline,
// and `2>&1`. A pipe may only lead to a program in pipeReaders.
func readPlainLine(line string) ([][]plainWord, bool) {
	var (
		segments [][]plainWord
		seg      []plainWord
		text     strings.Builder
		start    = -1
		piped    bool
		ok       = true
	)
	endWord := func(end int) {
		if start < 0 {
			return
		}
		w := plainWord{start: start, end: end, text: text.String()}
		if piped && len(seg) == 0 {
			ok = ok && pipeReaders[w.text]
			piped = false
		}
		seg = append(seg, w)
		text.Reset()
		start = -1
	}
	endSegment := func(end int) {
		endWord(end)
		if len(seg) > 0 {
			segments = append(segments, seg)
		}
		seg = nil
	}
	begin := func(i int) {
		if start < 0 {
			start = i
		}
	}
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case c == ' ' || c == '\t':
			endWord(i)
		case start < 0 && strings.HasPrefix(line[i:], "2>&1") && endsWord(line, i+len("2>&1")):
			i += len("2>&1") - 1
		case c == ';' || c == '\n':
			endSegment(i)
		case strings.HasPrefix(line[i:], "&&") || strings.HasPrefix(line[i:], "||"):
			endSegment(i)
			i++
		case c == '|':
			endSegment(i)
			piped = true
		case c == '\'':
			n := strings.IndexByte(line[i+1:], '\'')
			if n < 0 {
				return nil, false
			}
			begin(i)
			text.WriteString(line[i+1 : i+1+n])
			i += n + 1
		case c == '"':
			body, n, good := readDoubleQuoted(line[i+1:])
			if !good {
				return nil, false
			}
			begin(i)
			text.WriteString(body)
			i += n
		case isPlainByte(c):
			begin(i)
			text.WriteByte(c)
		default:
			return nil, false
		}
	}
	endSegment(len(line))
	return segments, ok && !piped
}

// endsWord reports whether a word cannot continue at line[i].
func endsWord(line string, i int) bool {
	return i >= len(line) || strings.IndexByte(" \t\n;&|", line[i]) >= 0
}

func isPlainByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
		strings.IndexByte("_./:=@,+%-", c) >= 0 || c >= 0x80
}

// readDoubleQuoted reads s, the text after an opening double quote, returning
// the value and how many bytes it took, the closing quote included.
func readDoubleQuoted(s string) (string, int, bool) {
	if m := heredocOpen.FindStringSubmatch(s); m != nil {
		delim, pos := m[1], len(m[0])
		for {
			n := strings.IndexByte(s[pos:], '\n')
			if n < 0 {
				return "", 0, false
			}
			line := s[pos : pos+n]
			pos += n + 1
			if line == delim {
				break
			}
			// A shell may also end a heredoc in a substitution at `DELIM)`.
			if strings.HasPrefix(line, delim) {
				return "", 0, false
			}
		}
		rest := strings.TrimLeft(s[pos:], " \t\n")
		if !strings.HasPrefix(rest, `)"`) {
			return "", 0, false
		}
		end := len(s) - len(rest) + len(`)"`)
		return s[:end-1], end, true
	}
	n := strings.IndexByte(s, '"')
	if n < 0 || strings.ContainsAny(s[:n], "$`\\") {
		return "", 0, false
	}
	return s[:n], n + 1, true
}
