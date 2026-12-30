package guardrailhook

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// The size check on reads: PreToolUse refuses a Read whose requested part is
// larger than the limit, so that the agent reads it in smaller parts.
const (
	// readMaxBytes is the most one Read may ask for. It is kept below
	// 25,000: a byte is at least a character, so no allowed part has more
	// characters than that.
	readMaxBytes = 24_000
)

// readBudgetEnv is the agent setting for how much one Read may return.
const readBudgetEnv = "CLAUDE_CODE_FILE_READ_MAX_OUTPUT_TOKENS"

// denseReadExts are the formats the agent sizes as twice as dense as other
// text; their limit is half.
var denseReadExts = map[string]bool{".json": true, ".jsonl": true, ".jsonc": true, notebookExt: true}

// notTextReadExts are the files Read returns as an image or a document, not
// as text. Their size on disk says nothing about a text part, and offset and
// limit cannot divide them.
var notTextReadExts = map[string]bool{".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".pdf": true}

// readLimit is the byte limit for one Read of a file with extension ext. A
// lower read budget set for the agent lowers it in proportion; a higher one
// does not raise it.
func (c *call) readLimit(ext string) int {
	limit := readMaxBytes
	// The leading digits, as the agent reads the number ("1e5" is 1).
	v := strings.TrimSpace(c.h.cfg.Getenv(readBudgetEnv))
	if i := strings.IndexFunc(v, func(r rune) bool { return r < '0' || r > '9' }); i >= 0 {
		v = v[:i]
	}
	if n, err := strconv.Atoi(v); err == nil && n > 0 && n < readMaxBytes {
		limit = n * 96 / 100
	}
	if denseReadExts[ext] {
		limit /= 2
	}
	return limit
}

// lineRange is the part of a file a Read asks for: count lines from line
// first (1-based); count 0 is to the end.
type lineRange struct{ first, count int }

// notebookExt is the extension of a notebook, which is measured whole: offset
// and limit do not select lines of the file there.
const notebookExt = ".ipynb"

// readRange is the range a Read input asks for. An offset or limit that is
// not a whole number of 0 or more gives the whole file: what the tool would
// make of it is not known.
func readRange(fields map[string]json.RawMessage) lineRange {
	whole := lineRange{first: 1}
	number := func(name string) (int, bool) {
		raw, ok := fields[name]
		if !ok || string(raw) == "null" {
			return 0, true
		}
		s := string(raw)
		if quoted, isString := stringField(fields, name); isString {
			s = quoted
		}
		f, err := strconv.ParseFloat(s, 64)
		if err != nil || f < 0 || f != math.Trunc(f) || f > math.MaxInt32 {
			return 0, false
		}
		return int(f), true
	}
	first, okFirst := number("offset")
	count, okCount := number("limit")
	if !okFirst || !okCount {
		return whole
	}
	return lineRange{first: max(first, 1), count: count}
}

// isUTF16 checks the byte order mark without consuming it.
func isUTF16(br *bufio.Reader) bool {
	bom, _ := br.Peek(2)
	return bytes.Equal(bom, []byte{0xff, 0xfe}) || bytes.Equal(bom, []byte{0xfe, 0xff})
}

// rangeExceeds reports whether the lines of r in f hold more than limit
// bytes. It stops reading as soon as they do.
func rangeExceeds(br *bufio.Reader, r lineRange, limit int) (bool, error) {
	line, size := 1, 0
	for {
		// A part of one line: a long line never has to fit in memory.
		part, err := br.ReadSlice('\n')
		if line >= r.first {
			size += len(part)
			if size > limit {
				return true, nil
			}
		}
		switch {
		case err == nil:
			if r.count > 0 && line-r.first+1 >= r.count {
				return false, nil
			}
			line++
		case errors.Is(err, bufio.ErrBufferFull):
		case errors.Is(err, io.EOF):
			return false, nil
		default:
			return false, err
		}
	}
}

// isNullDevice reports whether fi is the null device.
func isNullDevice(fi os.FileInfo) bool {
	null, err := os.Stat(os.DevNull)
	return err == nil && os.SameFile(fi, null)
}

// oversizedReadDenial returns a denial reason when a Read asks for more than
// the limit, "" when it does not. A missing file or a directory is left to
// the tool to report.
func (c *call) oversizedReadDenial(fields map[string]json.RawMessage) (reason, detail string) {
	p, ok := stringField(fields, "file_path")
	p = strings.TrimSpace(p)
	if !ok || p == "" {
		return "", ""
	}
	if rest, home := strings.CutPrefix(p, "~/"); home {
		if dir, err := os.UserHomeDir(); err == nil {
			p = filepath.Join(dir, rest)
		}
	}
	p = c.absPath(p)
	ext := strings.ToLower(filepath.Ext(p))
	if notTextReadExts[ext] {
		return "", ""
	}
	const unsized = "the size of this file could not be checked, so it was not read."
	fi, err := os.Stat(p)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "", ""
	case err != nil:
		return unsized, "read size not checked"
	case fi.IsDir():
		return "", ""
	case isNullDevice(fi):
		// Empty by definition; the install's smoke test reads it.
		return "", ""
	case !fi.Mode().IsRegular():
		return unsized, "read size not checked"
	}
	f, err := os.Open(p) // #nosec G304 -- the file the agent asked to read
	if err != nil {
		return unsized, "read size not checked"
	}
	defer func() { _ = f.Close() }()
	limit := c.readLimit(ext)
	r := readRange(fields)
	if ext == notebookExt {
		r = lineRange{first: 1}
	}
	br := bufio.NewReader(f)
	// UTF-16 lines cannot be told apart by their bytes: measure it whole.
	utf16 := isUTF16(br)
	if utf16 {
		r = lineRange{first: 1}
	}
	over, err := rangeExceeds(br, r, limit)
	if err != nil {
		return unsized, "read size not checked"
	}
	if !over {
		return "", ""
	}
	advice := fmt.Sprintf("Read it in smaller parts: set offset (first line) and limit (number of lines) so that each part is at most %d bytes. For a single line longer than that, use a shell command instead.", limit)
	if ext == notebookExt {
		advice = "A notebook is measured whole: print the cells you need with a shell command instead."
	} else if utf16 {
		advice = "A UTF-16 file is measured whole: use a shell command to print the lines you need instead."
	}
	return fmt.Sprintf("this read is larger than the limit of %d bytes, so nothing was read. %s", limit, advice), "read over the size limit"
}
