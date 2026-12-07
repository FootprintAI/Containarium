package wafpolicy

import (
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/footprintai/containarium/internal/waf/vpatch"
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

// A value too large to multiply or to sum must not wrap around to a short,
// accepted lifetime (#4126).
func TestParsePatchLifetime_NoWraparound(t *testing.T) {
	// 2^63 ns twice sums to 0 inside time.ParseDuration, which then returns
	// only what follows.
	const wrap = "9223372036854775808ns9223372036854775808ns"
	for _, in := range []string{
		"213504d", // wrapped to 25m26s
		"427008d", // wrapped to 50m52s
		"106752d", // the first day count a Duration cannot hold
		"9223372036854775807d",
		"9223372036854775808d",
		"99999999999999999999d",
		"-213504d",
		"-99999999999999999999d",
		"2161h",
		"2562048h",
		"99999999999999999999h",
		"2160h1ns",
		wrap + "1h",
		"+" + wrap + "36h",
		"-" + wrap + "1h",
		"1h" + wrap,
	} {
		got, err := ParsePatchLifetime(in)
		if err == nil || got != 0 {
			t.Errorf("%q = %v, %v; want it refused", in, got, err)
		} else if !strings.Contains(err.Error(), "at most 90d") {
			t.Errorf("%q: error does not name the limit: %v", in, err)
		}
	}
	// The limit itself, in each form, is still accepted.
	for _, in := range []string{"+90d", "2160h", "2159h60m", "7776000000000000ns", "89.5h30m"} {
		if got, err := ParsePatchLifetime(in); err != nil || got <= 0 || got > MaxPatchLifetime {
			t.Errorf("%q = %v, %v; want accepted", in, got, err)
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

	// Every catalog entry prints what it refuses on purpose and its own known
	// gaps, next to the gaps every patch shares (#4116).
	for _, cve := range vpatch.CVEs() {
		e, _ := vpatch.Lookup(cve)
		b.Reset()
		p.CveId = cve
		if err := PrintPatch(&b, p); err != nil {
			t.Fatal(err)
		}
		if e.AlsoRefuses != "" && !strings.Contains(b.String(), "Also refuses: "+e.AlsoRefuses) {
			t.Errorf("%s: get output lacks what the rule refuses on purpose:\n%s", cve, b.String())
		}
		if e.KnownGaps != "" && !strings.Contains(b.String(), "Known gaps for "+cve+": "+e.KnownGaps) {
			t.Errorf("%s: get output lacks the entry's known gaps:\n%s", cve, b.String())
		}
	}
	for _, cve := range []string{"CVE-2014-6271", "CVE-2022-22965"} {
		if e, err := vpatch.Lookup(cve); err != nil || e.AlsoRefuses == "" || e.KnownGaps == "" {
			t.Errorf("%s: entry %+v (%v), want what it refuses on purpose and its known gaps", cve, e, err)
		}
	}
	p.CveId = "CVE-2021-44228"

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
