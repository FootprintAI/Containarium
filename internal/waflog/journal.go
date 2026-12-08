package waflog

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// journalScript prints the unit's WAF log lines after a position, oldest first,
// and the journal's end cursor. It stops at a number of lines or bytes, never
// inside a line, and says so. The unit, position and limits are arguments,
// never part of the script. It exits with journalctl's status.
//
// Caddy writes the request URI into every WAF line, so a line can be as long as
// the client likes (#4092). Every line is read as at most its first $5 and its
// last $6 characters, with "-- cut" between them, which is all of a line but
// its URI. journald cuts a line over its limit (48 KiB) into entries marked
// "line-max"; the last characters are taken from the last two. A line of an
// exact multiple of the limit has no unmarked last entry, and the next line
// follows: an entry that starts a JSON object starts a line. A piece cut inside
// a character comes as numbers and is printed as a string again; the broken
// character becomes U+FFFD.
const journalScript = `journalctl --no-pager --quiet --all -o json --output-fields=MESSAGE,_LINE_BREAK --show-cursor -u "$1" "$2" |
  LC_ALL=C awk -v lines="$3" -v bytes="$4" -v head="$5" -v tail="$6" '
    BEGIN {
      for (i = 0; i < 256; i++) chr[i] = sprintf("%c", i)
      for (i = 0; i < 32; i++) chr[i] = sprintf("\\u%04x", i)
      chr[34] = "\\\""; chr[92] = "\\\\"
    }
    # esc marks where each escape of a JSON string starts (\001) and goes on (\002).
    function esc(c, t) {
      t = c
      gsub(/\\\\/, "\001\002", t); gsub(/\\"/, "\001\002", t)
      gsub(/\\u[0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f]/, "\001\002\002\002\002\002", t)
      gsub(/\\./, "\001\002", t)
      return t
    }
    function cursor(s) { s = substr(s, index(s, "\"__CURSOR\":\"") + 12); return substr(s, 1, index(s, "\"") - 1) }
    # message sets C to the MESSAGE of an entry, as JSON string content or, with
    # A set, as numbers.
    function message(s, i) {
      A = 0; C = ""
      i = index(s, "\"MESSAGE\":")
      if (!i) return
      s = substr(s, i + 10)
      if (substr(s, 1, 1) == "[") { A = 1; C = substr(s, 2, index(s, "]") - 2); return }
      if (substr(s, 1, 1) != "\"") return
      s = substr(s, 2)
      C = substr(s, 1, index(esc(s), "\"") - 1)
    }
    function starts(C, A) { return A ? (C == "123,34" || substr(C, 1, 7) == "123,34,") : substr(C, 1, 3) == "{\\\"" }
    function count(C, A, x) { if (!A) return length(C); x = C; return C == "" ? 0 : gsub(/,/, "", x) + 1 }
    function text(C, from, to, arr, n, i, out) {
      n = split(C, arr, ","); out = ""
      for (i = (from > 1 ? from : 1); i <= n && i <= to; i++) out = out chr[arr[i] + 0]
      return out
    }
    function prefix(C, A, k, t, p) {
      if (A) C = text(C, 1, k)
      if (length(C) <= k) return C
      t = esc(C); p = k
      while (p > 0 && substr(t, p + 1, 1) == "\002") p--
      return substr(C, 1, p)
    }
    # suffix sets WHOLE when it is all of C.
    function suffix(C, A, k, n, t, s) {
      n = count(C, A)
      if (A) C = text(C, n - k + 1, n)
      WHOLE = n <= k && length(C) <= k
      if (length(C) <= k) return C
      t = esc(C); s = length(C) - k + 1
      while (substr(t, s, 1) == "\002") s++
      return substr(C, s)
    }
    function out(o) { print o; size += length(o) + 1 }
    function emit(c, content, more) {
      out("{\"__CURSOR\":\"" c "\",\"MESSAGE\":\"" content "\"" (more ? ",\"_LINE_BREAK\":\"line-max\"" : "") "}")
    }
    function single(c, C, A) {
      if (A && count(C, A) <= head + tail) { C = text(C, 1, head + tail); A = 0 }
      if (!A && length(C) <= head + tail) { emit(c, C, 0); return }
      emit(c, prefix(C, A, head), 1); out("-- cut"); emit(c, suffix(C, A, tail), 0)
    }
    # chain prints the line whose pieces are first, ..., before last, last.
    function chain(s, whole) {
      open = 0
      if (!keep) return 0
      if (k == 1) { single(fc, fC, fA); return 1 }
      if (k == 2 && count(fC, fA) + count(lC, lA) <= head + tail) {
        emit(fc, fA ? text(fC, 1, head + tail) : fC, 1); emit(lc, lA ? text(lC, 1, head + tail) : lC, 0); return 1
      }
      emit(fc, prefix(fC, fA, head), 1); out("-- cut")
      s = suffix(lC, lA, tail); whole = WHOLE
      if (whole && length(s) < tail && (k > 2 || count(fC, fA) > head + tail)) emit(pc, suffix(pC, pA, tail - length(s)), 1)
      emit(lc, s, 0)
      return 1
    }
    function stop() { if (n < lines && size < bytes) return 0; print "-- more"; return 1 }
    /^-- cursor: / { if (open && keep) emit(fc, prefix(fC, fA, head), 1); print; next }
    {
      split_here = index($0, "\"_LINE_BREAK\":\"line-max\"") > 0
      message($0); c = cursor($0)
      if (open && starts(C, A)) { n += chain(); if (stop()) exit }
      if (!open) {
        if (!split_here) {
          if (!index($0, "http.handlers.waf")) next
          single(c, C, A); n++
          if (stop()) exit
          next
        }
        open = 1; k = 1; keep = A || index($0, "http.handlers.waf") > 0
        fc = lc = c; fC = lC = C; fA = lA = A
        next
      }
      pc = lc; pC = lC; pA = lA; lc = c; lC = C; lA = A; k++
      if (!split_here) { n += chain(); if (stop()) exit }
    }
  '
exit "${PIPESTATUS[0]}"`

const (
	cursorTrailer = "-- cursor: "
	moreTrailer   = "-- more"
	cutMark       = "-- cut"
	lineMax       = "line-max"
	// defaultMaxBytes keeps a read well under the 16 MiB exec output cap.
	defaultMaxBytes = 4 << 20
	// keepHead and keepTail are how much of a line is read, in characters of
	// its JSON string, around the URI that is left out: a line costs a read at
	// most about 10 KiB, however long it is. The head holds all of a rule line
	// before its URI: about 1 KiB, and by coraza's 280-byte caps on the fields
	// taken from the request about 7 KiB at worst. The tail holds what follows
	// the URI: the unique id, or the client address and the unique id.
	keepHead = 8 << 10
	keepTail = 2 << 10
)

// ErrJournalRefused is journalctl failing, as opposed to not being reached.
var ErrJournalRefused = errors.New("journalctl failed")

// Journal reads a unit's systemd journal.
type Journal struct {
	// Exec runs a command where the journal is and returns its stdout and exit
	// status.
	Exec func(cmd []string) (stdout string, exitCode int, err error)
	Unit string
	// Limit is how many journal entries one read returns.
	Limit int
	// MaxBytes is how much one read returns; 0 for 4 MiB.
	MaxBytes int
}

// Batch is one read.
type Batch struct {
	Messages []string
	// Cursor is where the next read starts.
	Cursor string
	// More reports that the limit cut the read off.
	More bool
	// Unreadable counts lines read without their middle in which the URI
	// could not be found around the cut.
	Unreadable int
}

// journalEntry is what is read of `journalctl -o json`.
type journalEntry struct {
	Cursor    string       `json:"__CURSOR"`
	Message   journalBytes `json:"MESSAGE"`
	LineBreak string       `json:"_LINE_BREAK"`
}

// journalBytes is a field journalctl writes as a string, or as an array of
// numbers when it is not valid UTF-8.
type journalBytes []byte

func (b *journalBytes) UnmarshalJSON(raw []byte) error {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		*b = journalBytes(s)
		return nil
	}
	var numbers []uint16
	if err := json.Unmarshal(raw, &numbers); err != nil {
		return err
	}
	*b = make(journalBytes, len(numbers))
	for i, n := range numbers {
		(*b)[i] = byte(n) // #nosec G115 -- journalctl writes bytes
	}
	return nil
}

// Read returns the entries after cursor, or since the given time when there is
// no cursor yet.
func (j Journal) Read(cursor string, since time.Time) (Batch, error) {
	position := fmt.Sprintf("--since=@%d", since.Unix())
	if cursor != "" {
		position = "--after-cursor=" + cursor
	}
	maxBytes := j.MaxBytes
	if maxBytes == 0 {
		maxBytes = defaultMaxBytes
	}
	out, code, err := j.Exec([]string{"bash", "-c", journalScript, "waf-journal", j.Unit, position,
		fmt.Sprint(j.Limit), fmt.Sprint(maxBytes), fmt.Sprint(keepHead), fmt.Sprint(keepTail)})
	if err != nil {
		return Batch{}, fmt.Errorf("read the %s journal: %w", j.Unit, err)
	}
	batch := Batch{Cursor: cursor}
	var line []byte // the pieces of a cut line so far
	cutAt := -1     // where pieces were left out of it
	end := ""
	for _, l := range strings.Split(out, "\n") {
		switch l {
		case moreTrailer:
			batch.More = true
			continue
		case cutMark:
			cutAt = len(line)
			continue
		}
		if c, ok := strings.CutPrefix(l, cursorTrailer); ok {
			end = c
			continue
		}
		var e journalEntry
		if json.Unmarshal([]byte(l), &e) != nil || e.Cursor == "" {
			continue
		}
		line = append(line, e.Message...)
		if e.LineBreak == lineMax {
			continue
		}
		if cutAt < 0 {
			batch.Messages = append(batch.Messages, string(line))
		} else if short, ok := shorten(line[:cutAt], line[cutAt:]); ok {
			batch.Messages = append(batch.Messages, short)
		} else {
			batch.Unreadable++
		}
		batch.Cursor, line, cutAt = e.Cursor, line[:0], -1
	}
	// A cut-off read kills journalctl through the closed pipe.
	if code != 0 && !batch.More {
		return Batch{}, fmt.Errorf("read the %s journal: %w (exit status %d)", j.Unit, ErrJournalRefused, code)
	}
	// The journal's end, unless a line is still being written there.
	if end != "" && len(line) == 0 {
		batch.Cursor = end
	}
	return batch, nil
}

// The fields around the URI in the lines coraza-caddy writes, as Caddy's JSON
// encoder writes them. A rule line carries it in its message, `[uri %q]`
// followed by the unique id; the interruption line in a field, followed by
// another. Request data inside the URI cannot spell either: every quote in it
// is escaped once more than these are.
const (
	violationPrefix = `"msg":"` + violationMsg + `"`
	ruleURIOpen     = `[uri \"`
	ruleURIClose    = `\"] [unique_id \"`
	fieldURIOpen    = `"uri":"`
	fieldURIClose   = `","`
)

// shorten joins the start and the end of a line whose middle was left out, with
// the URI it was cut inside removed. head ends inside the URI and tail starts
// inside it; false when they do not.
func shorten(head, tail []byte) (string, bool) {
	open, closing := ruleURIOpen, ruleURIClose
	if strings.Contains(string(head), violationPrefix) {
		open, closing = fieldURIOpen, fieldURIClose
	}
	i := strings.LastIndex(string(head), open)
	j := strings.Index(string(tail), closing)
	if i < 0 || j < 0 {
		return "", false
	}
	return string(head[:i+len(open)]) + string(tail[j:]), true
}
