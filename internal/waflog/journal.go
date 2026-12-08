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
// the client likes (#4092). A line over $5 + $6 characters is read as its first
// $5, "-- cut", and $6 from the field that closes the URI on: all of the line
// before the URI, and the unique id after it. The opening field is the last one
// in the line's first piece and the closing one the first after it: the URI
// and what follows it cannot spell either (see shorten). Matches of a rule
// beyond its first follow the unique id and are not read.
//
// journald cuts a line over its limit (48 KiB) into entries marked "line-max";
// the closing field can fall across a cut. A line of an exact multiple of the
// limit has no unmarked last entry, and the next line follows: an entry that
// starts a JSON object starts a line. A piece cut inside a character comes as
// numbers; it is searched as numbers, and its head printed as a string again,
// the broken character as U+FFFD.
const journalScript = `journalctl --no-pager --quiet --all -o json --output-fields=MESSAGE,_LINE_BREAK --show-cursor -u "$1" "$2" |
  LC_ALL=C awk -v lines="$3" -v bytes="$4" -v head="$5" -v tail="$6" '
    BEGIN {
      for (i = 0; i < 256; i++) chr[i] = sprintf("%c", i)
      for (i = 0; i < 32; i++) chr[i] = sprintf("\\u%04x", i)
      chr[34] = "\\\""; chr[92] = "\\\\"
      # The fields around the URI as bytes: [uri \" and \"] [unique_id \" in a
      # rule line; "uri":" and "," in the interruption line, named by its msg.
      ropen = "91,117,114,105,32,92,34"
      rclose = "92,34,93,32,91,117,110,105,113,117,101,95,105,100,32,92,34"
      vopen = "34,117,114,105,34,58,34"
      vclose = "34,44,34"
      vmsg = "34,109,115,103,34,58,34,87,65,70,32,114,117,108,101,32,118,105,111,108,97,116,105,111,110,32,100,101,116,101,99,116,101,100,34"
      ropenS = conv(ropen, 64); rcloseS = conv(rclose, 64)
      vopenS = conv(vopen, 64); vcloseS = conv(vclose, 64); vmsgS = conv(vmsg, 64)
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
    # conv is the first k of numbers N as a JSON string.
    function conv(N, k, arr, n, i, part, out, m) {
      n = split(substr(N, 1, 4 * k + 4), arr, ",")
      if (n > k) n = k
      out = ""; part = ""; m = 0
      for (i = 1; i <= n; i++) {
        if (arr[i] == "") continue
        part = part chr[arr[i] + 0]
        if (++m == 64) { out = out part; part = ""; m = 0 }
      }
      return out part
    }
    # nums is the first k of numbers N.
    function nums(N, k, arr, n, i, out) {
      n = split(substr(N, 1, 4 * k + 4), arr, ",")
      if (n > k) n = k
      out = ""
      for (i = 1; i <= n; i++) if (arr[i] != "") out = out (out == "" ? "" : ",") arr[i]
      return out
    }
    # sprefix is at most k characters of string C, not cut inside an escape.
    function sprefix(C, k, t, p) {
      if (length(C) <= k) return C
      t = esc(substr(C, 1, k + 8)); p = k
      while (p > 0 && substr(t, p + 1, 1) == "\002") p--
      return substr(C, 1, p)
    }
    function prefix(C, A, k) { return A ? conv(C, k) : sprefix(C, k) }
    function lastocc(s, m, i, p) { p = 0; while ((i = index(substr(s, p + 1), m)) > 0) p += i; return p }
    # take keeps up to tail of S, which starts at the closing field; what does
    # not fit in this piece is taken from the next.
    function take(S, A, k, s, n) {
      found = 1
      if (A) { n = count(S, 1) - 1; s = nums(S, k); seg[++nseg] = "[" s "]" }
      else { n = length(S); s = sprefix(S, k); seg[++nseg] = "\"" s "\"" }
      need = n < k ? k - n : 0
    }
    # carry is the end of a piece, as a string, for a closing field across a cut.
    function keepcarry(C, A, t, s, arr, n, i) {
      if (A) {
        n = split(substr(C, length(C) > 72 ? length(C) - 71 : 1), arr, ",")
        carry = ""
        for (i = (n > 16 ? n - 15 : 1); i <= n; i++) carry = carry chr[arr[i] + 0]
        return
      }
      if (length(C) <= 112) { carry = C; return }
      t = esc(C); s = length(C) - 111
      while (substr(t, s, 1) == "\002") s++
      carry = substr(C, s)
    }
    # begin starts a line at its first piece.
    function begin(c, C, A, D, o, p) {
      fc = c; fC = C; fA = A; k = 1; open = 1; found = 0; need = 0; nseg = 0
      H = prefix(C, A, head)
      V = index(H, vmsgS) > 0
      if (A) {
        D = "," C ","
        o = lastocc(D, "," (V ? vopen : ropen) ",")
        if (o) { p = index(substr(D, o + 1), "," (V ? vclose : rclose) ","); if (p) take(substr(D, o + p + 1), 1, tail) }
      } else {
        o = lastocc(C, V ? vopenS : ropenS)
        if (o) { p = index(substr(C, o), V ? vcloseS : rcloseS); if (p) take(substr(C, o + p - 1), 0, tail) }
      }
      if (!o) found = -1
      else if (!found) keepcarry(C, A)
    }
    # next_piece reads a piece after the first.
    function next_piece(c, C, A, D, w, p, m) {
      lc = c; k++
      if (found < 0) return
      if (found) {
        if (need > 0) { seg[++nseg] = A ? "[" nums(C, need) "]" : "\"" sprefix(C, need) "\""; need = 0 }
        return
      }
      m = V ? vcloseS : rcloseS
      w = carry prefix(C, A, 96)
      p = index(w, m)
      if (p && p <= length(carry)) {
        seg[++nseg] = "\"" substr(carry, p) "\""
        found = 1; need = tail - (length(carry) - p + 1)
        seg[++nseg] = A ? "[" nums(C, need) "]" : "\"" sprefix(C, need) "\""; need = 0
        return
      }
      if (A) { D = "," C ","; p = index(D, "," (V ? vclose : rclose) ","); if (p) take(substr(D, p + 1), 1, tail) }
      else { p = index(C, m); if (p) take(substr(C, p), 0, tail) }
      if (!found) keepcarry(C, A)
    }
    function out(o) { print o; size += length(o) + 1 }
    function entry(c, m, more) { out("{\"__CURSOR\":\"" c "\",\"MESSAGE\":" m (more ? ",\"_LINE_BREAK\":\"line-max\"" : "") "}") }
    # finish prints the line begun, which ended at the piece before last, or
    # at the last one.
    function finish(c, i) {
      open = 0
      if (!keep) return 0
      if (k == 1 && count(fC, fA) <= head + tail) { entry(c, fA ? "[" fC "]" : "\"" fC "\"", 0); return 1 }
      if (k == 2 && count(fC, fA) + count(lC, lA) <= head + tail) {
        entry(fc, fA ? "[" fC "]" : "\"" fC "\"", 1); entry(c, lA ? "[" lC "]" : "\"" lC "\"", 0); return 1
      }
      entry(fc, "\"" H "\"", 1); out("-- cut")
      for (i = 1; i <= nseg; i++) entry(c, seg[i], 1)
      entry(c, "\"\"", 0)
      return 1
    }
    function stop() { if (n < lines && size < bytes) return 0; print "-- more"; return 1 }
    /^-- cursor: / { if (open && keep) entry(fc, "\"" H "\"", 1); print; next }
    {
      split_here = index($0, "\"_LINE_BREAK\":\"line-max\"") > 0
      message($0); c = cursor($0)
      if (open && starts(C, A)) { n += finish(lc); if (stop()) exit }
      if (!open) {
        if (!split_here && !index($0, "http.handlers.waf")) next
        keep = A || index($0, "http.handlers.waf") > 0
        begin(c, C, A); lc = c; lC = C; lA = A
        if (!split_here) { n += finish(c); if (stop()) exit }
        next
      }
      next_piece(c, C, A); lC = C; lA = A
      if (!split_here) { n += finish(c); if (stop()) exit }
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
	// its JSON string: a line costs a read at most about 9 KiB, 12 KiB when the
	// piece holding its unique id comes as numbers, however long it is. The head holds all of a line before its URI: about 1 KiB, and by
	// coraza's 280-byte caps on the fields taken from the request about 7 KiB
	// at worst. The tail, from the field closing the URI, holds the unique id,
	// or the client address and the unique id.
	keepHead = 8 << 10
	keepTail = 1 << 10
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
// followed by `[unique_id %q]` and, for a rule that matched more than once,
// the further matches; the message is the last field. The interruption line
// carries it in a field followed by others. Request data inside the URI, or in
// the matches after it, cannot spell any of these: every quote in it is
// escaped once more than theirs. The message before the URI can spell the
// opening field, so the last one is the URI's.
const (
	violationPrefix = `"msg":"` + violationMsg + `"`
	ruleURIOpen     = `[uri \"`
	ruleURIClose    = `\"] [unique_id \"`
	ruleIDClose     = `\"]`
	fieldURIOpen    = `"uri":"`
	fieldURIClose   = `","`
)

// shorten joins the start of a line and its end from the field closing the
// URI on, with the URI removed; a rule line ends at its unique id. false when
// they do not hold those fields.
func shorten(head, tail []byte) (string, bool) {
	h, t := string(head), string(tail)
	if strings.Contains(h, violationPrefix) {
		i, j := strings.LastIndex(h, fieldURIOpen), strings.Index(t, fieldURIClose)
		if i < 0 || j < 0 {
			return "", false
		}
		return h[:i+len(fieldURIOpen)] + t[j:], true
	}
	i, j := strings.LastIndex(h, ruleURIOpen), strings.Index(t, ruleURIClose)
	if i < 0 || j < 0 {
		return "", false
	}
	id := t[j+len(ruleURIClose):]
	e := strings.Index(id, ruleIDClose)
	if e < 0 {
		return "", false
	}
	return h[:i+len(ruleURIOpen)] + t[j:j+len(ruleURIClose)+e+len(ruleIDClose)] + `"}`, true
}
