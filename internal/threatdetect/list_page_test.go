package threatdetect

import (
	"context"
	"encoding/base64"
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #3937: ListFindings reads every finding of a tenant in pages, in a stable
// order, and says when the read is complete.

var pageT0 = time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)

// memStoreWith is a MemFindingStore holding findings without going through
// Upsert, which needs the audit chain's Postgres: List reads only the ring.
func memStoreWith(findings []*Finding) *MemFindingStore {
	return &MemFindingStore{byKey: make(map[dedupeKey]*Finding), ring: findings}
}

// tiedFindings returns n findings of tenant with ids firstID.. that share 45
// last_seen instants, about n/45 findings at each, in an insertion order that
// matches neither the id nor the time order. n must not be a multiple of 37,
// so that i*37 mod n visits every id once.
func tiedFindings(tenant string, firstID int64, n int) []*Finding {
	out := make([]*Finding, 0, n)
	for i := 0; i < n; i++ {
		id := firstID + int64((i*37)%n)
		out = append(out, &Finding{
			ID:       id,
			Rule:     pb.ThreatRuleId_THREAT_RULE_ID_DENY_BURST,
			Severity: pb.ThreatSeverity_THREAT_SEVERITY_MEDIUM,
			TenantID: tenant,
			Subject:  fmt.Sprintf("subject-%d", id),
			State:    FindingStateOpen,
			Count:    1,
			LastSeen: pageT0.Add(time.Duration(id%45) * time.Second),
		})
	}
	return out
}

// wantListOrder is findings sorted the way List documents, written out
// independently of ListCursor.before.
func wantListOrder(findings []*Finding) []int64 {
	sorted := slices.Clone(findings)
	sort.Slice(sorted, func(i, j int) bool {
		a, b := sorted[i], sorted[j]
		if !a.LastSeen.Equal(b.LastSeen) {
			return a.LastSeen.After(b.LastSeen)
		}
		return a.ID > b.ID
	})
	ids := make([]int64, len(sorted))
	for i, f := range sorted {
		ids[i] = f.ID
	}
	return ids
}

// readAllPages walks ListPage from the first page to the last, carrying each
// page's cursor through a page token the way a caller does, and returns the
// ids read and the size of each page.
func readAllPages(t *testing.T, r FindingReader, filter ListFilter) (ids []int64, sizes []int) {
	t.Helper()
	for {
		page, next, err := ListPage(context.Background(), r, filter)
		if err != nil {
			t.Fatalf("ListPage: %v", err)
		}
		for _, f := range page {
			if filter.TenantID != "" && f.TenantID != filter.TenantID {
				t.Fatalf("page %d holds finding %d of tenant %q, want only %q", len(sizes), f.ID, f.TenantID, filter.TenantID)
			}
			ids = append(ids, f.ID)
		}
		sizes = append(sizes, len(page))
		if next == nil {
			return ids, sizes
		}
		if len(sizes) > 100 {
			t.Fatal("ListPage never returned a nil cursor")
		}
		after, err := DecodePageToken(EncodePageToken(*next))
		if err != nil {
			t.Fatalf("DecodePageToken(EncodePageToken(%+v)): %v", *next, err)
		}
		filter.After = &after
	}
}

// The issue's acceptance case: a tenant with 450 findings, many seen at the
// same instant, reads in full in pages of at most 200, each finding once, in
// one stable order. Another tenant's findings never appear.
func TestListPage_ReadsEveryFindingOnceInListOrder(t *testing.T) {
	mine := tiedFindings("tenant-a", 1, 450)
	other := tiedFindings("tenant-b", 1001, 30)
	s := memStoreWith(append(slices.Clone(mine), other...))

	ids, sizes := readAllPages(t, s, ListFilter{TenantID: "tenant-a", Limit: MaxListLimit})
	if !slices.Equal(sizes, []int{200, 200, 50}) {
		t.Errorf("page sizes = %v, want [200 200 50]", sizes)
	}
	if want := wantListOrder(mine); !slices.Equal(ids, want) {
		t.Errorf("ids read = %v\nwant (last_seen DESC, id DESC) = %v", ids, want)
	}
}

// A read that ends on a full page says so on that page: no token for an empty
// page after it.
func TestListPage_FullLastPageEndsTheRead(t *testing.T) {
	s := memStoreWith(tiedFindings("tenant-a", 1, 400))
	_, sizes := readAllPages(t, s, ListFilter{TenantID: "tenant-a", Limit: MaxListLimit})
	if !slices.Equal(sizes, []int{200, 200}) {
		t.Errorf("page sizes = %v, want [200 200]", sizes)
	}
}

// The page size keeps today's rules, and a read that fits in one page (or
// finds nothing) has no next page.
func TestListPage_PageSize(t *testing.T) {
	s := memStoreWith(tiedFindings("tenant-a", 1, 450))
	for _, tc := range []struct {
		limit, want int
		more        bool
	}{
		{limit: 0, want: DefaultListLimit, more: true},
		{limit: -3, want: DefaultListLimit, more: true},
		{limit: MaxListLimit + 1, want: DefaultListLimit, more: true},
		{limit: 1, want: 1, more: true},
		{limit: MaxListLimit, want: MaxListLimit, more: true},
	} {
		page, next, err := ListPage(context.Background(), s, ListFilter{Limit: tc.limit})
		if err != nil {
			t.Fatalf("ListPage(limit %d): %v", tc.limit, err)
		}
		if len(page) != tc.want || (next != nil) != tc.more {
			t.Errorf("ListPage(limit %d) = %d findings, next %v; want %d, next set %v", tc.limit, len(page), next, tc.want, tc.more)
		}
	}

	small := memStoreWith(tiedFindings("tenant-a", 1, 3))
	page, next, err := ListPage(context.Background(), small, ListFilter{})
	if err != nil || len(page) != 3 || next != nil {
		t.Errorf("3 findings: ListPage = %d findings, next %v, err %v; want 3, nil, nil", len(page), next, err)
	}
	page, next, err = ListPage(context.Background(), small, ListFilter{TenantID: "nobody"})
	if err != nil || len(page) != 0 || next != nil {
		t.Errorf("no match: ListPage = %d findings, next %v, err %v; want 0, nil, nil", len(page), next, err)
	}
}

// A request without a token reads exactly what List read before paging: the
// newest page, and never more rows than the page size (the extra row
// ListPage reads to look ahead is not part of List's contract for other
// callers).
func TestListPage_FirstPageIsWhatListReturns(t *testing.T) {
	s := memStoreWith(tiedFindings("tenant-a", 1, 450))
	for _, limit := range []int{0, 7, MaxListLimit} {
		filter := ListFilter{TenantID: "tenant-a", Limit: limit}
		listed, err := s.List(context.Background(), filter)
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		page, _, err := ListPage(context.Background(), s, filter)
		if err != nil {
			t.Fatalf("ListPage: %v", err)
		}
		if len(listed) != filter.pageSize() {
			t.Errorf("List(limit %d) = %d findings, want %d", limit, len(listed), filter.pageSize())
		}
		if !slices.EqualFunc(listed, page, func(a, b *Finding) bool { return a.ID == b.ID }) {
			t.Errorf("limit %d: first page differs from List", limit)
		}
	}
}

// The other filters still apply on every page, after the cursor.
func TestListPage_FiltersApplyOnEveryPage(t *testing.T) {
	findings := tiedFindings("tenant-a", 1, 90)
	for i, f := range findings {
		if i%3 == 0 {
			f.State = FindingStateResolved
		}
	}
	s := memStoreWith(findings)
	var open []*Finding
	for _, f := range findings {
		if f.State == FindingStateOpen {
			open = append(open, f)
		}
	}
	ids, sizes := readAllPages(t, s, ListFilter{State: FindingStateOpen, Limit: 25})
	if !slices.Equal(sizes, []int{25, 25, 10}) {
		t.Errorf("page sizes = %v, want [25 25 10]", sizes)
	}
	if want := wantListOrder(open); !slices.Equal(ids, want) {
		t.Errorf("ids read = %v, want %v", ids, want)
	}
}

func TestPageToken_RoundTrip(t *testing.T) {
	for _, c := range []ListCursor{
		{LastSeen: pageT0, ID: 1},
		{LastSeen: pageT0.Add(123456789 * time.Nanosecond), ID: 1 << 40},
		{LastSeen: time.Now(), ID: 7}, // a wall clock with a monotonic reading
	} {
		got, err := DecodePageToken(EncodePageToken(c))
		if err != nil {
			t.Fatalf("DecodePageToken(EncodePageToken(%+v)): %v", c, err)
		}
		if !got.LastSeen.Equal(c.LastSeen) || got.ID != c.ID {
			t.Errorf("round trip = %+v, want %+v", got, c)
		}
	}
	if tok := EncodePageToken(ListCursor{LastSeen: pageT0, ID: 1 << 62}); len(tok) > 100 || strings.ContainsAny(tok, "+/=") {
		t.Errorf("token %q is not short, URL-safe base64", tok)
	}
}

// A page token is caller input: anything EncodePageToken did not produce is
// refused, never read as a position.
func TestDecodePageToken_RejectsMalformed(t *testing.T) {
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	for name, tok := range map[string]string{
		"not base64":     "not a token!",
		"padded base64":  base64.URLEncoding.EncodeToString([]byte(`{"v":1,"t":5,"i":7}`)),
		"not json":       enc("v=1"),
		"unknown field":  enc(`{"v":1,"t":5,"i":7,"tenant":"bob"}`),
		"trailing data":  enc(`{"v":1,"t":5,"i":7}{}`),
		"other version":  enc(`{"v":2,"t":5,"i":7}`),
		"no version":     enc(`{"t":5,"i":7}`),
		"no time":        enc(`{"v":1,"i":7}`),
		"negative time":  enc(`{"v":1,"t":-5,"i":7}`),
		"no id":          enc(`{"v":1,"t":5}`),
		"negative id":    enc(`{"v":1,"t":5,"i":-7}`),
		"string id":      enc(`{"v":1,"t":5,"i":"7"}`),
		"too long":       strings.Repeat("A", maxPageTokenLen+1),
		"json null":      enc(`null`),
		"array":          enc(`[1,5,7]`),
		"overflowing id": enc(`{"v":1,"t":5,"i":9223372036854775808}`),
	} {
		t.Run(name, func(t *testing.T) {
			if c, err := DecodePageToken(tok); err == nil {
				t.Errorf("DecodePageToken(%q) = %+v, want an error", tok, c)
			}
		})
	}
}
