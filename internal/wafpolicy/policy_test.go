package wafpolicy

import (
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func TestNormalize_DefaultsAndCanonicalForm(t *testing.T) {
	got, err := Normalize(&pb.TenantWafPolicy{
		Tenant:           "  alice  ",
		Mode:             pb.WafMode_WAF_MODE_DETECT,
		IntraTenantPorts: []uint32{8080, 80, 8080},
		ExcludedRuleIds:  []uint32{942100, 920350, 942100},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := &pb.TenantWafPolicy{
		Tenant:           "alice",
		Mode:             pb.WafMode_WAF_MODE_DETECT,
		FailureMode:      pb.WafFailureMode_WAF_FAILURE_MODE_OPEN,
		IntraTenantPorts: []uint32{80, 8080},
		ParanoiaLevel:    1,
		ExcludedRuleIds:  []uint32{920350, 942100},
	}
	if !proto.Equal(got, want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
}

func TestNormalize_Rejects(t *testing.T) {
	ok := func() *pb.TenantWafPolicy {
		return &pb.TenantWafPolicy{Tenant: "alice", Mode: pb.WafMode_WAF_MODE_BLOCK}
	}
	cases := map[string]func(*pb.TenantWafPolicy){
		"no tenant":            func(p *pb.TenantWafPolicy) { p.Tenant = " " },
		"slash in tenant":      func(p *pb.TenantWafPolicy) { p.Tenant = "a/b" },
		"dot tenant":           func(p *pb.TenantWafPolicy) { p.Tenant = "." },
		"dot-dot tenant":       func(p *pb.TenantWafPolicy) { p.Tenant = ".." },
		"no mode":              func(p *pb.TenantWafPolicy) { p.Mode = pb.WafMode_WAF_MODE_UNSPECIFIED },
		"unknown mode":         func(p *pb.TenantWafPolicy) { p.Mode = 99 },
		"unknown failure mode": func(p *pb.TenantWafPolicy) { p.FailureMode = 99 },
		"port zero":            func(p *pb.TenantWafPolicy) { p.IntraTenantPorts = []uint32{0} },
		"port too high":        func(p *pb.TenantWafPolicy) { p.IntraTenantPorts = []uint32{65536} },
		"paranoia five":        func(p *pb.TenantWafPolicy) { p.ParanoiaLevel = 5 },
		"rule id zero":         func(p *pb.TenantWafPolicy) { p.ExcludedRuleIds = []uint32{0} },
	}
	for name, mutate := range cases {
		p := ok()
		mutate(p)
		if _, err := Normalize(p); err == nil {
			t.Errorf("%s: accepted %v", name, p)
		}
	}
	if _, err := Normalize(nil); err == nil {
		t.Error("nil policy accepted")
	}
	if _, err := Normalize(ok()); err != nil {
		t.Errorf("baseline rejected: %v", err)
	}
}

// BLOCK blocks only on an armed host; nothing else is changed by the switch.
func TestEffectiveMode(t *testing.T) {
	for _, c := range []struct {
		mode  pb.WafMode
		armed bool
		want  pb.WafMode
	}{
		{pb.WafMode_WAF_MODE_BLOCK, true, pb.WafMode_WAF_MODE_BLOCK},
		{pb.WafMode_WAF_MODE_BLOCK, false, pb.WafMode_WAF_MODE_DETECT},
		{pb.WafMode_WAF_MODE_DETECT, true, pb.WafMode_WAF_MODE_DETECT},
		{pb.WafMode_WAF_MODE_OFF, true, pb.WafMode_WAF_MODE_OFF},
		{pb.WafMode_WAF_MODE_UNSPECIFIED, true, pb.WafMode_WAF_MODE_OFF},
	} {
		if got := EffectiveMode(c.mode, c.armed); got != c.want {
			t.Errorf("EffectiveMode(%v, %v) = %v, want %v", c.mode, c.armed, got, c.want)
		}
	}
}

// No data plane exists, so a plane the policy asks for is NOT_APPLIED and
// never APPLIED.
func TestStatus_NeverClaimsApplied(t *testing.T) {
	off := pb.WafPlaneState_WAF_PLANE_STATE_OFF
	not := pb.WafPlaneState_WAF_PLANE_STATE_NOT_APPLIED
	for name, c := range map[string]struct {
		p              *pb.TenantWafPolicy
		ingress, intra pb.WafPlaneState
	}{
		"no policy": {nil, off, off},
		"mode off":  {&pb.TenantWafPolicy{Mode: pb.WafMode_WAF_MODE_OFF, Ingress: true, IntraTenantPorts: []uint32{80}}, off, off},
		"ingress":   {&pb.TenantWafPolicy{Mode: pb.WafMode_WAF_MODE_BLOCK, Ingress: true}, not, off},
		"ports":     {&pb.TenantWafPolicy{Mode: pb.WafMode_WAF_MODE_DETECT, IntraTenantPorts: []uint32{80}}, off, not},
		"both":      {&pb.TenantWafPolicy{Mode: pb.WafMode_WAF_MODE_BLOCK, Ingress: true, IntraTenantPorts: []uint32{80}}, not, not},
	} {
		st := Status("alice", c.p, true)
		if st.GetIngressState() != c.ingress || st.GetIntraTenantState() != c.intra {
			t.Errorf("%s: ingress=%v intra=%v, want %v/%v", name, st.GetIngressState(), st.GetIntraTenantState(), c.ingress, c.intra)
		}
		if st.GetProtectedRouteCount() != 0 || st.GetLastReconcileTime() != nil {
			t.Errorf("%s: claims protection: %v", name, st)
		}
		var b strings.Builder
		if err := WriteStatus(&b, st); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(b.String(), "not applied: no traffic is inspected") {
			t.Errorf("%s: text does not say not applied:\n%s", name, b.String())
		}
	}
}

func TestParseModeAndFailureMode(t *testing.T) {
	for in, want := range map[string]pb.WafMode{
		"off": pb.WafMode_WAF_MODE_OFF, "Detect": pb.WafMode_WAF_MODE_DETECT, " block ": pb.WafMode_WAF_MODE_BLOCK,
	} {
		if got, err := ParseMode(in); err != nil || got != want {
			t.Errorf("ParseMode(%q) = %v, %v", in, got, err)
		}
	}
	if _, err := ParseMode(""); err == nil {
		t.Error("empty mode accepted")
	}
	for in, want := range map[string]pb.WafFailureMode{
		"": pb.WafFailureMode_WAF_FAILURE_MODE_UNSPECIFIED, "open": pb.WafFailureMode_WAF_FAILURE_MODE_OPEN,
		"CLOSED": pb.WafFailureMode_WAF_FAILURE_MODE_CLOSED,
	} {
		if got, err := ParseFailureMode(in); err != nil || got != want {
			t.Errorf("ParseFailureMode(%q) = %v, %v", in, got, err)
		}
	}
	if _, err := ParseFailureMode("ajar"); err == nil {
		t.Error("unknown failure mode accepted")
	}
}

func TestPaths(t *testing.T) {
	if got := PolicyPath("a b"); got != "/v1/waf-policies/a%20b" {
		t.Errorf("PolicyPath = %q", got)
	}
	if got := StatusPath("alice"); got != "/v1/waf-policies/alice/status" {
		t.Errorf("StatusPath = %q", got)
	}
}
