package server

import (
	"testing"

	"github.com/footprintai/containarium/internal/netbpf"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func TestSentryHealthFrom(t *testing.T) {
	h := sentryHealthFrom(&pb.GetSentryStatusResponse{
		State:             pb.SentryState_SENTRY_STATE_DEGRADED,
		ExecTelemetry:     execTelemetryOK,
		FileOpenTelemetry: "unavailable (netbpf: load /secret/path)",
		Reason:            "a reason that must not be exported",
	})
	if h.State != "degraded" || !h.ExecUp || h.FileOpenUp {
		t.Fatalf("got %+v", h)
	}
	if h := sentryHealthFrom(&pb.GetSentryStatusResponse{State: pb.SentryState_SENTRY_STATE_UNAVAILABLE}); h.State != "unavailable" || h.ExecUp || h.FileOpenUp {
		t.Fatalf("unavailable = %+v", h)
	}
	if h := sentryHealthFrom(&pb.GetSentryStatusResponse{State: pb.SentryState_SENTRY_STATE_DISABLED}); h.State != "disabled" {
		t.Fatalf("disabled = %+v", h)
	}
}

// An armed sentry with the setting unset implies the bundled object only when
// this build bundles one; an explicit setting always wins, and an unarmed
// sentry never changes the setting (#3940).
func TestEffectiveNetworkPolicyBPFObject(t *testing.T) {
	want := ""
	if len(netbpf.EmbeddedObject()) > 0 {
		want = "embedded"
	}
	if got := EffectiveNetworkPolicyBPFObject("", true); got != want {
		t.Errorf("armed+unset = %q, want %q", got, want)
	}
	if got := EffectiveNetworkPolicyBPFObject("  ", true); got != want && got != "  " {
		t.Errorf("armed+blank = %q", got)
	}
	if got := EffectiveNetworkPolicyBPFObject("", false); got != "" {
		t.Errorf("unarmed+unset = %q, want unchanged", got)
	}
	if got := EffectiveNetworkPolicyBPFObject("/opt/x.bpf.o", true); got != "/opt/x.bpf.o" {
		t.Errorf("explicit path = %q, want unchanged", got)
	}
}

// The bundled/not-bundled split, independent of how this test binary was built.
func TestEffectiveBPFObject_Table(t *testing.T) {
	for _, c := range []struct {
		name, raw     string
		armed, bundle bool
		want          string
	}{
		{"armed, unset, bundled", "", true, true, "embedded"},
		{"armed, blank, bundled", "  ", true, true, "embedded"},
		{"armed, unset, not bundled", "", true, false, ""},
		{"unarmed, unset, bundled", "", false, true, ""},
		{"armed, explicit path, bundled", "/opt/x.bpf.o", true, true, "/opt/x.bpf.o"},
		{"armed, explicit embedded", "embedded", true, false, "embedded"},
	} {
		if got := effectiveBPFObject(c.raw, c.armed, c.bundle); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
