package wafpolicy

import (
	"slices"
	"strings"
	"testing"
	"time"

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

func TestNormalize_ExemptHosts(t *testing.T) {
	p, err := Normalize(&pb.TenantWafPolicy{
		Tenant: "alice", Mode: pb.WafMode_WAF_MODE_BLOCK,
		IngressExemptHosts: []string{" RPC.Example.com. ", "a.example.com", "rpc.example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"a.example.com", "rpc.example.com"}; !slices.Equal(p.GetIngressExemptHosts(), want) {
		t.Errorf("hosts = %q, want %q", p.GetIngressExemptHosts(), want)
	}
	for _, bad := range []string{"", " ", "a b.example.com", "https://a.example.com", "a.example.com:443", "a.example.com/x", strings.Repeat("a", 254)} {
		if _, err := Normalize(&pb.TenantWafPolicy{Tenant: "alice", Mode: pb.WafMode_WAF_MODE_BLOCK, IngressExemptHosts: []string{bad}}); err == nil {
			t.Errorf("exempt host %q accepted", bad)
		}
	}
}

// Without an ingress view nothing is claimed, and the box-to-box plane has no
// data plane at all.
func TestStatus_NothingWired(t *testing.T) {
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
		st := Status("alice", c.p, true, nil)
		if st.GetIngressState() != c.ingress || st.GetIntraTenantState() != c.intra {
			t.Errorf("%s: ingress=%v intra=%v, want %v/%v", name, st.GetIngressState(), st.GetIntraTenantState(), c.ingress, c.intra)
		}
		if st.GetProtectedRouteCount() != 0 || st.GetLastReconcileTime() != nil {
			t.Errorf("%s: claims protection: %v", name, st)
		}
	}
}

func TestStatus_Ingress(t *testing.T) {
	policy := &pb.TenantWafPolicy{Mode: pb.WafMode_WAF_MODE_BLOCK, Ingress: true}
	route := func(host string, state pb.WafRouteState, reason pb.WafRouteReason) *pb.WafRouteStatus {
		return &pb.WafRouteStatus{Host: host, State: state, Reason: reason}
	}
	inspected := route("a.example.com", pb.WafRouteState_WAF_ROUTE_STATE_INSPECTED, pb.WafRouteReason_WAF_ROUTE_REASON_UNSPECIFIED)
	exempt := route("b.example.com", pb.WafRouteState_WAF_ROUTE_STATE_UNINSPECTED, pb.WafRouteReason_WAF_ROUTE_REASON_EXEMPT)
	grpc := route("c.example.com", pb.WafRouteState_WAF_ROUTE_STATE_UNINSPECTED, pb.WafRouteReason_WAF_ROUTE_REASON_GRPC)
	passthrough := route("d.example.com", pb.WafRouteState_WAF_ROUTE_STATE_UNINSPECTED, pb.WafRouteReason_WAF_ROUTE_REASON_TLS_PASSTHROUGH)
	live := func(routes ...*pb.WafRouteStatus) *Ingress {
		return &Ingress{Proxy: true, Offered: true, Current: true, At: time.Unix(1700000000, 0), Routes: routes}
	}
	for name, c := range map[string]struct {
		in        *Ingress
		state     pb.WafPlaneState
		protected uint32
		uncovered []pb.WafUncoveredPath
	}{
		"applied":     {live(inspected), pb.WafPlaneState_WAF_PLANE_STATE_APPLIED, 1, nil},
		"no routes":   {live(), pb.WafPlaneState_WAF_PLANE_STATE_APPLIED, 0, nil},
		"exempt":      {live(inspected, exempt), pb.WafPlaneState_WAF_PLANE_STATE_APPLIED, 1, []pb.WafUncoveredPath{pb.WafUncoveredPath_WAF_UNCOVERED_PATH_EXEMPT_ROUTE}},
		"passthrough": {live(passthrough), pb.WafPlaneState_WAF_PLANE_STATE_APPLIED, 0, []pb.WafUncoveredPath{pb.WafUncoveredPath_WAF_UNCOVERED_PATH_TLS_PASSTHROUGH}},
		"grpc":        {live(inspected, grpc), pb.WafPlaneState_WAF_PLANE_STATE_DEGRADED, 1, []pb.WafUncoveredPath{pb.WafUncoveredPath_WAF_UNCOVERED_PATH_GRPC}},
		"no proxy":    {&Ingress{}, pb.WafPlaneState_WAF_PLANE_STATE_UNAVAILABLE, 0, nil},
		"not enabled": {&Ingress{Proxy: true}, pb.WafPlaneState_WAF_PLANE_STATE_UNAVAILABLE, 0, nil},
		"no module":   {&Ingress{Proxy: true, Offered: true, ModuleAbsent: true}, pb.WafPlaneState_WAF_PLANE_STATE_UNAVAILABLE, 0, nil},
		"pending":     {&Ingress{Proxy: true, Offered: true}, pb.WafPlaneState_WAF_PLANE_STATE_NOT_APPLIED, 0, nil},
		"elsewhere": {&Ingress{Proxy: true, Offered: true, Current: true, Unresolved: true, PortForward: true},
			pb.WafPlaneState_WAF_PLANE_STATE_APPLIED, 0, []pb.WafUncoveredPath{
				pb.WafUncoveredPath_WAF_UNCOVERED_PATH_PORT_FORWARD, pb.WafUncoveredPath_WAF_UNCOVERED_PATH_UNRESOLVED_ROUTE}},
	} {
		st := Status("alice", policy, true, c.in)
		if st.GetIngressState() != c.state || st.GetProtectedRouteCount() != c.protected || !slices.Equal(st.GetUncoveredPaths(), c.uncovered) {
			t.Errorf("%s: state=%v protected=%d uncovered=%v, want %v/%d/%v", name,
				st.GetIngressState(), st.GetProtectedRouteCount(), st.GetUncoveredPaths(), c.state, c.protected, c.uncovered)
		}
	}

	var b strings.Builder
	if err := WriteStatus(&b, Status("alice", policy, true, live(inspected, grpc))); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ingress:            degraded", "protected routes:   1", "c.example.com", "uninspected", "grpc", "uncovered:          grpc"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("status text lacks %q:\n%s", want, b.String())
		}
	}
	// A tenant that opted out is not reported on.
	if st := Status("alice", nil, true, live(inspected)); st.GetProtectedRouteCount() != 0 || len(st.GetRoutes()) != 0 {
		t.Errorf("no policy still reports routes: %v", st)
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

// The in-host plane replaces "not applied" with what the enforcer did, and says
// what it never covers. A policy that does not ask for it stays off whatever the
// host says.
func TestApplyIntraTenant(t *testing.T) {
	asks := &pb.TenantWafPolicy{Mode: pb.WafMode_WAF_MODE_DETECT, IntraTenantPorts: []uint32{80}}
	always := []pb.WafUncoveredPath{
		pb.WafUncoveredPath_WAF_UNCOVERED_PATH_IPV6,
		pb.WafUncoveredPath_WAF_UNCOVERED_PATH_CROSS_TENANT,
	}
	for _, c := range []struct {
		state pb.WafPlaneState
		paths []pb.WafUncoveredPath
	}{
		{pb.WafPlaneState_WAF_PLANE_STATE_APPLIED, always},
		{pb.WafPlaneState_WAF_PLANE_STATE_DEGRADED, always},
		{pb.WafPlaneState_WAF_PLANE_STATE_NOT_APPLIED, nil},
		{pb.WafPlaneState_WAF_PLANE_STATE_UNAVAILABLE, nil},
	} {
		st := Status("alice", asks, true, nil)
		ApplyIntraTenant(st, c.state)
		if st.GetIntraTenantState() != c.state || !slices.Equal(st.GetUncoveredPaths(), c.paths) {
			t.Errorf("%v: state=%v uncovered=%v, want uncovered %v", c.state, st.GetIntraTenantState(), st.GetUncoveredPaths(), c.paths)
		}
	}
	st := Status("alice", &pb.TenantWafPolicy{Mode: pb.WafMode_WAF_MODE_DETECT, Ingress: true}, true, nil)
	ApplyIntraTenant(st, pb.WafPlaneState_WAF_PLANE_STATE_APPLIED)
	if st.GetIntraTenantState() != pb.WafPlaneState_WAF_PLANE_STATE_OFF || len(st.GetUncoveredPaths()) != 0 {
		t.Errorf("a policy with no intra-tenant ports reads %v %v", st.GetIntraTenantState(), st.GetUncoveredPaths())
	}

	// Paths the ingress already reported are kept, in enum order.
	st = Status("alice", asks, true, nil)
	st.UncoveredPaths = []pb.WafUncoveredPath{pb.WafUncoveredPath_WAF_UNCOVERED_PATH_GRPC, pb.WafUncoveredPath_WAF_UNCOVERED_PATH_IPV6}
	ApplyIntraTenant(st, pb.WafPlaneState_WAF_PLANE_STATE_APPLIED)
	want := append(slices.Clone(always), pb.WafUncoveredPath_WAF_UNCOVERED_PATH_GRPC)
	slices.Sort(want)
	if !slices.Equal(st.GetUncoveredPaths(), want) {
		t.Errorf("uncovered = %v, want %v", st.GetUncoveredPaths(), want)
	}
}

func TestWriteStatus_SaysWhyIntraTenantIsNotInEffect(t *testing.T) {
	for state, want := range map[pb.WafPlaneState]string{
		pb.WafPlaneState_WAF_PLANE_STATE_NOT_APPLIED: "intra-tenant: not applied: no box-to-box traffic is inspected yet",
		pb.WafPlaneState_WAF_PLANE_STATE_DEGRADED:    "intra-tenant: degraded:",
		pb.WafPlaneState_WAF_PLANE_STATE_UNAVAILABLE: "intra-tenant: this host cannot inspect",
	} {
		var b strings.Builder
		if err := WriteStatus(&b, &pb.TenantWafStatus{Tenant: "alice", IntraTenantState: state}); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(b.String(), want) {
			t.Errorf("%v: output lacks %q:\n%s", state, want, b.String())
		}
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
