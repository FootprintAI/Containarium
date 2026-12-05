package server

import (
	"context"
	"encoding/base64"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/threatdetect"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #3937: ListFindings pages with page_token / next_page_token.

// pagingFindingReader serves its findings, held in List's order, honouring
// the tenant filter and filter.After. It returns everything after the cursor:
// cutting the page is ListPage's job, not the store's.
type pagingFindingReader struct {
	fakeFindingReader
	filters []threatdetect.ListFilter
}

func (p *pagingFindingReader) List(_ context.Context, filter threatdetect.ListFilter) ([]*threatdetect.Finding, error) {
	p.filters = append(p.filters, filter)
	var out []*threatdetect.Finding
	for _, f := range p.findings {
		if filter.TenantID != "" && f.TenantID != filter.TenantID {
			continue
		}
		if filter.After != nil && !listedAfter(f, filter.After) {
			continue
		}
		out = append(out, f)
	}
	return out, nil
}

// listedAfter reports whether f comes after position c in List's order: seen
// earlier, or seen at the same time with a lower id.
func listedAfter(f *threatdetect.Finding, c *threatdetect.ListCursor) bool {
	return f.LastSeen.Before(c.LastSeen) || (f.LastSeen.Equal(c.LastSeen) && f.ID < c.ID)
}

// pagingStore holds, newest first, findings 6..1 alternating between tenants
// bob (even ids) and alice (odd ids), each seen one second after the last.
func pagingStore() *pagingFindingReader {
	t0 := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	p := &pagingFindingReader{}
	for id := int64(6); id >= 1; id-- {
		tenant := "alice"
		if id%2 == 0 {
			tenant = "bob"
		}
		p.findings = append(p.findings, &threatdetect.Finding{
			ID: id, TenantID: tenant, State: threatdetect.FindingStateOpen,
			Severity: pb.ThreatSeverity_THREAT_SEVERITY_HIGH, LastSeen: t0.Add(time.Duration(id) * time.Second),
		})
	}
	return p
}

func findingIDs(fs []*pb.Finding) []int64 {
	ids := make([]int64, len(fs))
	for i, f := range fs {
		ids[i] = f.GetId()
	}
	return ids
}

// A read follows next_page_token until it comes back empty, and each page
// resumes right after the last finding of the one before.
func TestListFindings_PageTokenReadsTheNextPage(t *testing.T) {
	store := pagingStore()
	s := NewThreatDetectionServer(nil, false, false, "")
	s.SetFindingStore(store)
	ctx := auth.ContextWithTestSubject(context.Background(), "ops", auth.RoleAdmin)

	var pages [][]int64
	token := ""
	for len(pages) < 10 {
		resp, err := s.ListFindings(ctx, &pb.ListFindingsRequest{Limit: 4, PageToken: token})
		if err != nil {
			t.Fatalf("ListFindings page %d: %v", len(pages), err)
		}
		pages = append(pages, findingIDs(resp.GetFindings()))
		token = resp.GetNextPageToken()
		if token == "" {
			break
		}
	}
	if len(pages) != 2 || !slices.Equal(pages[0], []int64{6, 5, 4, 3}) || !slices.Equal(pages[1], []int64{2, 1}) {
		t.Fatalf("pages = %v, want [[6 5 4 3] [2 1]] and then no token", pages)
	}
	if store.filters[0].After != nil {
		t.Errorf("first page: store got After = %+v, want nil (no token reads from the newest)", store.filters[0].After)
	}
	if a := store.filters[1].After; a == nil || a.ID != 3 || !a.LastSeen.Equal(store.findings[3].LastSeen) {
		t.Errorf("second page: store got After = %+v, want finding 3's position", a)
	}
	for i, f := range store.filters {
		if f.Limit != 4 {
			t.Errorf("page %d: store got Limit %d, want the request's 4", i, f.Limit)
		}
	}
}

// A page that holds every remaining finding carries no token, so a caller can
// tell a complete read from a full page.
func TestListFindings_NoNextPageTokenWhenComplete(t *testing.T) {
	s := NewThreatDetectionServer(nil, false, false, "")
	s.SetFindingStore(pagingStore())
	ctx := auth.ContextWithTestSubject(context.Background(), "ops", auth.RoleAdmin)
	for _, limit := range []int32{0, 6, 200} {
		resp, err := s.ListFindings(ctx, &pb.ListFindingsRequest{Limit: limit})
		if err != nil {
			t.Fatalf("ListFindings(limit %d): %v", limit, err)
		}
		if len(resp.GetFindings()) != 6 || resp.GetNextPageToken() != "" {
			t.Errorf("limit %d: %d findings, next_page_token %q; want all 6 and no token", limit, len(resp.GetFindings()), resp.GetNextPageToken())
		}
	}
}

// A token is only a position: a non-admin caller who replays a token from an
// admin's read of another tenant still reads only their own findings, and
// still cannot name the other tenant.
func TestListFindings_PageTokenNeverWidensTheTenant(t *testing.T) {
	store := pagingStore()
	s := NewThreatDetectionServer(nil, false, false, "")
	s.SetFindingStore(store)

	admin := auth.ContextWithTestSubject(context.Background(), "ops", auth.RoleAdmin)
	first, err := s.ListFindings(admin, &pb.ListFindingsRequest{TenantId: "bob", Limit: 1})
	if err != nil {
		t.Fatalf("admin ListFindings: %v", err)
	}
	if !slices.Equal(findingIDs(first.GetFindings()), []int64{6}) || first.GetNextPageToken() == "" {
		t.Fatalf("admin page = %v, token %q; want [6] and a token", findingIDs(first.GetFindings()), first.GetNextPageToken())
	}

	alice := auth.ContextWithTestSubject(context.Background(), "alice", "member")
	resp, err := s.ListFindings(alice, &pb.ListFindingsRequest{PageToken: first.GetNextPageToken()})
	if err != nil {
		t.Fatalf("alice ListFindings with bob's token: %v", err)
	}
	if got := store.filters[len(store.filters)-1].TenantID; got != "alice" {
		t.Errorf("store got TenantID %q, want alice (forced on every page)", got)
	}
	if ids := findingIDs(resp.GetFindings()); !slices.Equal(ids, []int64{5, 3, 1}) {
		t.Errorf("alice read %v, want only her findings after bob's 6: [5 3 1]", ids)
	}

	_, err = s.ListFindings(alice, &pb.ListFindingsRequest{TenantId: "bob", PageToken: first.GetNextPageToken()})
	if status.Code(err) != codes.PermissionDenied {
		t.Errorf("alice naming bob with a token: code %v, want PermissionDenied", status.Code(err))
	}
}

// A token the daemon did not hand out is refused before the store is read.
func TestListFindings_MalformedPageTokenIsInvalidArgument(t *testing.T) {
	store := pagingStore()
	s := NewThreatDetectionServer(nil, false, false, "")
	s.SetFindingStore(store)
	ctx := auth.ContextWithTestSubject(context.Background(), "ops", auth.RoleAdmin)
	for _, token := range []string{
		"not a token!",
		base64.RawURLEncoding.EncodeToString([]byte(`{"v":99,"t":5,"i":7}`)),
		base64.RawURLEncoding.EncodeToString([]byte(`{"v":1,"t":5,"i":7,"tenant":"bob"}`)),
	} {
		_, err := s.ListFindings(ctx, &pb.ListFindingsRequest{PageToken: token})
		if status.Code(err) != codes.InvalidArgument || !strings.HasPrefix(status.Convert(err).Message(), "page_token: ") {
			t.Errorf("token %q: %v, want InvalidArgument naming page_token", token, err)
		}
	}
	if len(store.filters) != 0 {
		t.Errorf("the store was read %d times for malformed tokens, want 0", len(store.filters))
	}
}
