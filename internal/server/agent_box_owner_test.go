package server

import (
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func TestBoxNamesPerOwner(t *testing.T) {
	if got := boxTenantFor("", "coder"); got != "agent-coder" {
		t.Fatalf("no owner must keep the original name, got %q", got)
	}
	if got := boxContainerFor("", "coder"); got != "agent-coder-container" {
		t.Fatalf("no owner must keep the original container, got %q", got)
	}
	a, b := boxTenantFor("org-a", "coder"), boxTenantFor("org-b", "coder")
	if a == b {
		t.Fatalf("two owners share a box: %q", a)
	}
	if a != boxTenantFor("org-a", "coder") {
		t.Fatal("the name for one owner must be stable")
	}
	if a == boxTenantFor("", "coder") {
		t.Fatal("an owner's box must differ from the shared one")
	}
	if len(boxContainerFor(strings.Repeat("x", 200), "coder-agent")) > 63 {
		t.Fatal("container name must stay within 63 characters for a normal skill id")
	}
}

func TestSkillIDOfBox(t *testing.T) {
	known := func(ids ...string) func(string) bool {
		return func(id string) bool {
			for _, k := range ids {
				if k == id {
					return true
				}
			}
			return false
		}
	}
	for _, tc := range []struct {
		name, container string
		known           []string
		want            string
		ok              bool
	}{
		{"shared box", "agent-coder-container", []string{"coder"}, "coder", true},
		{"owner box", boxContainerFor("org-a", "coder"), []string{"coder"}, "coder", true},
		{"hyphenated id", boxContainerFor("org-a", "doc-writer"), []string{"doc-writer"}, "doc-writer", true},
		{"id that ends like an owner suffix", "agent-x-oabcdef0123-container", []string{"x-oabcdef0123", "x"}, "x-oabcdef0123", true},
		{"unknown skill", boxContainerFor("org-a", "gone"), []string{"coder"}, "", false},
		{"bad digest", "agent-coder-oZZZZZZZZZZ-container", []string{"coder"}, "", false},
		{"not a skill box", "web-1-container", []string{"coder"}, "", false},
		{"no suffix", "agent-coder", []string{"coder"}, "", false},
	} {
		got, ok := skillIDOfBox(tc.container, known(tc.known...))
		if got != tc.want || ok != tc.ok {
			t.Errorf("%s: got (%q,%v), want (%q,%v)", tc.name, got, ok, tc.want, tc.ok)
		}
	}
}

func TestIsOwnerBoxOf(t *testing.T) {
	if !isOwnerBoxOf(boxContainerFor("o", "coder"), "coder") {
		t.Fatal("owner box not recognised")
	}
	if isOwnerBoxOf("agent-coder-container", "coder") {
		t.Fatal("the shared box is not an owner box")
	}
	if isOwnerBoxOf(boxContainerFor("o", "coder-x"), "coder") {
		t.Fatal("another skill's owner box matched")
	}
}

// Two owners running one skill get two boxes; one owner gets its own box back;
// a run with no owner keeps the shared box that already exists.
func TestSkillBox_PerOwnerBoxes(t *testing.T) {
	boxes := newPostStartBoxes(0)
	s, skill := newPostStartSkillServer(t, boxes)
	ctx := ctxAs("admin", true)

	provision := func(owner string) (string, bool) {
		t.Helper()
		name, _, fresh, err := s.provisionBoxOnly(ctx, skill, "", "", owner)
		if err != nil {
			t.Fatalf("owner %q: %v", owner, err)
		}
		return name, fresh
	}

	a, freshA := provision("org-a")
	b, freshB := provision("org-b")
	if a == b {
		t.Fatalf("two owners got one box: %q", a)
	}
	if !freshA || !freshB {
		t.Fatalf("each owner's first run must create a box (fresh a=%v b=%v)", freshA, freshB)
	}
	if again, fresh := provision("org-a"); again != a || fresh {
		t.Fatalf("org-a's second run: box %q fresh=%v, want %q reused", again, fresh, a)
	}
	shared, _ := provision("")
	if shared != postStartSkillBox || shared == a || shared == b {
		t.Fatalf("an unowned run must keep the shared box %q, got %q", postStartSkillBox, shared)
	}
	if a != boxContainerFor("org-a", "prep-skill") {
		t.Fatalf("box %q does not follow the naming helper", a)
	}
}

// A run made for an owner journals in that owner's box; TailRunLog finds it
// there, and an in-box token for another run cannot.
func TestTailRunLog_ReadsAnOwnersBox(t *testing.T) {
	f := &fakeBoxes{}
	box := boxContainerFor("org-a", "hello-agent")
	f.put(box, journalFile("run-skill", "hello-agent"), jStarted+jEnded)
	s := newRunLogServer(f)
	s.boxNames = func() ([]string, error) {
		return []string{"agent-hello-agent-container", box, boxContainerFor("org-b", "hello-agent")}, nil
	}

	resp, err := s.TailRunLog(ctxAs("admin", true), &pb.TailRunLogRequest{RunId: "run-skill"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(resp.Chunk), "run started") || !resp.Ended {
		t.Fatalf("journal not read from the owner's box: %q ended=%v", resp.Chunk, resp.Ended)
	}
	if _, err := s.TailRunLog(runClaimCtx("agent-hello-agent", "run-other"), &pb.TailRunLogRequest{RunId: "run-skill"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("another run's token: err = %v, want PermissionDenied", err)
	}
	if _, err := s.TailRunLog(runClaimCtx("agent-hello-agent", "run-skill"), &pb.TailRunLogRequest{RunId: "run-skill"}); err != nil {
		t.Fatalf("own run's token: %v", err)
	}
}
