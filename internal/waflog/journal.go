package waflog

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// journalScript prints the unit's WAF log entries after a position, oldest
// first, and the journal's end cursor. journald cuts a line over its limit
// (48 KiB; a long URI is enough) into entries marked "line-max", so those and
// the one after them are kept too. It stops at a number of entries or bytes,
// never inside a cut line, and says so. The unit, position and limits are
// arguments, never part of the script. It exits with journalctl's status.
const journalScript = `journalctl --no-pager --quiet --all -o json --output-fields=MESSAGE,_LINE_BREAK --show-cursor -u "$1" "$2" |
  LC_ALL=C awk -v lines="$3" -v bytes="$4" '
    /^-- cursor: / { print; next }
    { split_here = index($0, "\"_LINE_BREAK\":\"line-max\"") > 0 }
    !cont && !split_here && !index($0, "http.handlers.waf") { next }
    { print; n++; size += length($0) + 1; cont = split_here }
    !cont && (n >= lines || size >= bytes) { print "-- more"; exit }
  '
exit "${PIPESTATUS[0]}"`

const (
	cursorTrailer = "-- cursor: "
	moreTrailer   = "-- more"
	lineMax       = "line-max"
	// defaultMaxBytes keeps a read well under the 16 MiB exec output cap.
	defaultMaxBytes = 4 << 20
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
		fmt.Sprint(j.Limit), fmt.Sprint(maxBytes)})
	if err != nil {
		return Batch{}, fmt.Errorf("read the %s journal: %w", j.Unit, err)
	}
	batch := Batch{Cursor: cursor}
	var line []byte // the pieces of a cut line so far
	end := ""
	for _, l := range strings.Split(out, "\n") {
		if l == moreTrailer {
			batch.More = true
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
		batch.Messages = append(batch.Messages, string(line))
		batch.Cursor, line = e.Cursor, line[:0]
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
