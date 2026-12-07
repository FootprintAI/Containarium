package waflog

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// journalScript prints the unit's WAF log entries after a position, oldest
// first, and the journal's end cursor. The unit, position and limit are
// arguments, never part of the script. It exits with journalctl's status.
const journalScript = `journalctl --no-pager --quiet --all -o json --output-fields=MESSAGE --show-cursor -u "$1" "$2" |
  grep -F -e 'http.handlers.waf' -e '-- cursor: ' |
  head -n "$3"
exit "${PIPESTATUS[0]}"`

const cursorTrailer = "-- cursor: "

// Journal reads a unit's systemd journal.
type Journal struct {
	// Exec runs a command where the journal is and returns its stdout and exit
	// status.
	Exec func(cmd []string) (stdout string, exitCode int, err error)
	Unit string
	// Limit is how many lines one read returns.
	Limit int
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
	Cursor  string `json:"__CURSOR"`
	Message string `json:"MESSAGE"`
}

// Read returns the entries after cursor, or since the given time when there is
// no cursor yet.
func (j Journal) Read(cursor string, since time.Time) (Batch, error) {
	position := fmt.Sprintf("--since=@%d", since.Unix())
	if cursor != "" {
		position = "--after-cursor=" + cursor
	}
	out, code, err := j.Exec([]string{"bash", "-c", journalScript, "waf-journal", j.Unit, position, fmt.Sprint(j.Limit)})
	if err != nil {
		return Batch{}, fmt.Errorf("read the %s journal: %w", j.Unit, err)
	}
	var lines []string
	if trimmed := strings.TrimRight(out, "\n"); trimmed != "" {
		lines = strings.Split(trimmed, "\n")
	}
	batch := Batch{Cursor: cursor, More: len(lines) >= j.Limit}
	// A cut-off read kills journalctl through the closed pipe.
	if code != 0 && !batch.More {
		return Batch{}, fmt.Errorf("read the %s journal: journalctl exited %d", j.Unit, code)
	}
	for _, l := range lines {
		if end, ok := strings.CutPrefix(l, cursorTrailer); ok {
			batch.Cursor = end
			continue
		}
		var e journalEntry
		if json.Unmarshal([]byte(l), &e) != nil || e.Cursor == "" {
			continue
		}
		batch.Cursor = e.Cursor
		batch.Messages = append(batch.Messages, e.Message)
	}
	return batch, nil
}
