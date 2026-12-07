package wafpolicy

import (
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func TestParsePatchLifetime(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"":    0, // the server's default
		"14d": 14 * 24 * time.Hour,
		"90d": 90 * 24 * time.Hour,
		"36h": 36 * time.Hour,
		"1d":  24 * time.Hour,
	} {
		got, err := ParsePatchLifetime(in)
		if err != nil || got != want {
			t.Errorf("%q = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"91d", "0d", "-1d", "0", "-5h", "soon", "d", "1.5d"} {
		if _, err := ParsePatchLifetime(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestPrintPatch_ScopeAndState(t *testing.T) {
	created := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	p := &pb.VirtualPatch{
		Id: "p1", Tenant: "alice", Host: "shop.example.com", CveId: "CVE-2021-44228", FindingId: 7,
		ContainerName: "alice-container", State: pb.VirtualPatchState_VIRTUAL_PATCH_STATE_DETECTING,
		StateReason: "enforce switch off", CreatedAt: timestamppb.New(created),
		ExpiresAt: timestamppb.New(created.Add(14 * 24 * time.Hour)), CreatedBy: "root-admin", ReleaseOnFix: true,
	}
	var b strings.Builder
	if err := PrintPatch(&b, p); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"p1", "shop.example.com", "CVE-2021-44228", "DETECTING", "enforce switch off",
		"2026-12-21T12:00:00Z", "finding 7", PatchScopeNotice,
		// What the rule refuses on purpose, from its catalog entry.
		"Also refuses: any lookup nested in another", "${PATH:-${HOME}/bin}",
		// What the scope does not cover, after the review of #4118.
		"gRPC",
		// Not a guarantee: said first, then known gaps as examples (#4120 re-review).
		"matches common forms of the exploit only", "a determined attacker can get past it",
		"not a substitute for upgrading", "Known gaps, for example",
		"compressed request bodies", "base64 or quoted-printable", "entities a document declares",
		"CDATA", "more times than the rule decodes", "Authorization: Basic", "YAML", "trailers"} {
		if !strings.Contains(out, want) {
			t.Errorf("get output lacks %q:\n%s", want, out)
		}
	}

	b.Reset()
	if err := PrintPatches(&b, []*pb.VirtualPatch{p}); err != nil {
		t.Fatal(err)
	}
	if out := b.String(); !strings.Contains(out, "DETECTING") || !strings.Contains(out, PatchScopeNotice) {
		t.Errorf("list output:\n%s", out)
	}
	b.Reset()
	_ = PrintPatches(&b, nil)
	if !strings.Contains(b.String(), "No virtual patches") {
		t.Errorf("empty list output: %q", b.String())
	}
}
