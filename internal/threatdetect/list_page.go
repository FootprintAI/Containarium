package threatdetect

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// Paging through findings (#3937). List orders findings by last_seen, then
// id, both newest first, so every finding has a fixed position even among
// findings seen at the same instant. A page token is the position of the last
// finding a page returned; the next page starts right after it (a keyset
// read, so a page never repeats or skips a finding that did not move).

const (
	// DefaultListLimit is the page size of a List whose Limit is unset or out
	// of range.
	DefaultListLimit = 50
	// MaxListLimit is the largest page size a List accepts.
	MaxListLimit = 200
)

// pageSize is the number of findings one page of filter holds.
func (f ListFilter) pageSize() int {
	if f.Limit <= 0 || f.Limit > MaxListLimit {
		return DefaultListLimit
	}
	return f.Limit
}

// rows is the number of findings a store reads for filter: the page, plus
// one more when ListPage probes for a next page.
func (f ListFilter) rows() int {
	if f.probe {
		return f.pageSize() + 1
	}
	return f.pageSize()
}

// ListCursor is a position in List's order: the last finding a caller has
// read. A List with ListFilter.After set returns only the findings that come
// after it.
type ListCursor struct {
	LastSeen time.Time
	ID       int64
}

// cursor is f's position in List's order.
func (f *Finding) cursor() ListCursor {
	return ListCursor{LastSeen: f.LastSeen, ID: f.ID}
}

// before reports whether position c comes before o in List's order: seen
// later, or seen at the same time with a higher id. Times compare by wall
// clock, as Postgres stores them, so a position decoded from a page token
// orders the same way as the findings it was taken from.
func (c ListCursor) before(o ListCursor) bool {
	if a, b := c.LastSeen.UnixNano(), o.LastSeen.UnixNano(); a != b {
		return a > b
	}
	return c.ID > o.ID
}

// ListPage reads one page of the findings matching filter, starting after
// filter.After (from the newest when nil), with filter.Limit's page size. The
// returned cursor is where the next page starts; it is nil when no matching
// finding follows the page, so a caller that reads until nil has read them all.
func ListPage(ctx context.Context, r FindingReader, filter ListFilter) ([]*Finding, *ListCursor, error) {
	size := filter.pageSize()
	filter.probe = true
	rows, err := r.List(ctx, filter)
	if err != nil {
		return nil, nil, err
	}
	if len(rows) <= size {
		return rows, nil, nil
	}
	rows = rows[:size]
	next := rows[size-1].cursor()
	return rows, &next, nil
}

// pageTokenVersion is the page token format this package reads and writes.
const pageTokenVersion = 1

// maxPageTokenLen bounds the page token a caller passes back. An encoded
// token is well under 100 bytes.
const maxPageTokenLen = 256

// errBadPageToken is DecodePageToken's answer to a string EncodePageToken
// could not have produced.
var errBadPageToken = errors.New("not a token a previous response returned")

// pageToken is a ListCursor as the wire carries it, inside an opaque
// URL-safe string.
type pageToken struct {
	V int `json:"v"`
	// T is ListCursor.LastSeen in Unix nanoseconds.
	T  int64 `json:"t"`
	ID int64 `json:"i"`
}

// EncodePageToken renders c as an opaque, URL-safe page token.
func EncodePageToken(c ListCursor) string {
	data, err := json.Marshal(pageToken{V: pageTokenVersion, T: c.LastSeen.UnixNano(), ID: c.ID})
	if err != nil { // a struct of ints: cannot fail
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(data)
}

// DecodePageToken parses a page token a caller passed back. It is caller
// input, so every field is checked. The token carries a position only, never
// a filter or a tenant: whatever it holds, the read it resumes is still
// narrowed by the request's own filters.
func DecodePageToken(s string) (ListCursor, error) {
	if len(s) > maxPageTokenLen {
		return ListCursor{}, errBadPageToken
	}
	data, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return ListCursor{}, errBadPageToken
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var tok pageToken
	if err := dec.Decode(&tok); err != nil {
		return ListCursor{}, errBadPageToken
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return ListCursor{}, errBadPageToken
	}
	switch {
	case tok.V != pageTokenVersion:
		return ListCursor{}, fmt.Errorf("token version %d is not supported", tok.V)
	case tok.T <= 0 || tok.ID <= 0:
		return ListCursor{}, errBadPageToken
	}
	return ListCursor{LastSeen: time.Unix(0, tok.T).UTC(), ID: tok.ID}, nil
}
