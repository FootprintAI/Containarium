package server

import (
	"bytes"
	"log"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/netbpf"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func captureSentryLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(log.Writer()) })
	return &buf
}

// TestWarnSentryUnavailableAtStartup_MissingObject: armed sentry, no object
// configured -> one WARN naming the variable, what was looked for, and the fix.
func TestWarnSentryUnavailableAtStartup_MissingObject(t *testing.T) {
	reason := sentryUnavailableReasonFor(false, "", true, true)
	buf := captureSentryLog(t)
	warnSentryUnavailableAtStartup(true, reason)
	out := buf.String()
	for _, want := range []string{"WARN", "CONTAINARIUM_THREAT_SENTRY=1", "UNAVAILABLE",
		"CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT is unset", "no object was looked for", "bundles no embedded object", "netpolicy.bpf.o"} {
		if !strings.Contains(out, want) {
			t.Errorf("warning missing %q:\n%s", want, out)
		}
	}
	if n := strings.Count(out, "WARN"); n != 1 {
		t.Errorf("want exactly one WARN, got %d", n)
	}
}

func TestSentryUnavailableReasonFor(t *testing.T) {
	tests := []struct {
		name         string
		built        bool
		obj          string
		incus, audit bool
		wantSubstr   string // "" means reason must be empty
	}{
		{"object unset", false, "", true, true, "is unset"},
		{"object path set but enforcer not built", false, "/nonexistent/netpolicy.bpf.o", true, true, "=/nonexistent/netpolicy.bpf.o"},
		{"object set, no incus", false, "embedded", false, true, "Incus client"},
		{"audit store down", true, "embedded", true, false, "audit store unavailable"},
		{"all prerequisites met", true, "embedded", true, true, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := sentryUnavailableReasonFor(tt.built, tt.obj, tt.incus, tt.audit)
			if tt.wantSubstr == "" {
				if got != "" {
					t.Fatalf("reason = %q, want empty", got)
				}
				return
			}
			if !strings.Contains(got, tt.wantSubstr) {
				t.Fatalf("reason = %q, want it to contain %q", got, tt.wantSubstr)
			}
		})
	}
}

// TestWarnSentryUnavailableAtStartup_Silent: unarmed is a choice, and a
// satisfied armed sentry has nothing to warn about.
func TestWarnSentryUnavailableAtStartup_Silent(t *testing.T) {
	buf := captureSentryLog(t)
	warnSentryUnavailableAtStartup(false, sentryUnavailableReasonFor(false, "", true, true))
	warnSentryUnavailableAtStartup(true, "")
	if buf.Len() != 0 {
		t.Errorf("expected no log output, got %q", buf.String())
	}
}

// TestSentryMetrics_MissingObject drives the real status path: an armed server
// with no eBPF object reports UNAVAILABLE and every watcher down.
func TestSentryMetrics_MissingObject(t *testing.T) {
	reason := sentryUnavailableReasonFor(false, "", true, true)
	srv := NewThreatDetectionServer(nil, true, false, reason)
	got := srv.SentryMetrics()
	for _, want := range []string{
		"containarium_sentry_enabled 1\n",
		`containarium_sentry_state{state="unavailable"} 1` + "\n",
		`containarium_sentry_state{state="ok"} 0` + "\n",
		`containarium_sentry_state{state="disabled"} 0` + "\n",
		`containarium_sentry_watcher_up{watcher="exec"} 0` + "\n",
		`containarium_sentry_watcher_up{watcher="file_open"} 0` + "\n",
		`containarium_sentry_watcher_up{watcher="cpu_sampler"} 0` + "\n",
		"containarium_sentry_file_open_events_lost_total 0\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("metrics missing %q:\n%s", want, got)
		}
	}
}

func TestRenderSentryMetrics(t *testing.T) {
	got := renderSentryMetrics(&pb.GetSentryStatusResponse{
		State:              pb.SentryState_SENTRY_STATE_OK,
		ExecTelemetry:      "ok",
		FileOpenTelemetry:  "unavailable (netbpf: openwatch: load collection)",
		CpuSampler:         "standalone (30s)",
		FileOpenEventsLost: 7,
		ExecEventsLost:     3,
	})
	for _, want := range []string{
		"containarium_sentry_enabled 1\n",
		`containarium_sentry_state{state="ok"} 1` + "\n",
		`containarium_sentry_watcher_up{watcher="exec"} 1` + "\n",
		`containarium_sentry_watcher_up{watcher="file_open"} 0` + "\n",
		`containarium_sentry_watcher_up{watcher="cpu_sampler"} 1` + "\n",
		"containarium_sentry_file_open_events_lost_total 7\n",
		"containarium_sentry_exec_events_lost_total 3\n",
		"# TYPE containarium_sentry_file_open_events_lost_total counter\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("metrics missing %q:\n%s", want, got)
		}
	}

	off := renderSentryMetrics(&pb.GetSentryStatusResponse{State: pb.SentryState_SENTRY_STATE_DISABLED})
	if !strings.Contains(off, "containarium_sentry_enabled 0\n") || !strings.Contains(off, `containarium_sentry_state{state="disabled"} 1`) {
		t.Errorf("disabled sentry metrics wrong:\n%s", off)
	}
}

// TestEffectiveNetworkPolicyBPFObject: an armed sentry with the setting unset
// implies the bundled object only when this build bundles one; an explicit
// setting always wins, and an unarmed sentry never changes the setting (#3940).
func TestEffectiveNetworkPolicyBPFObject(t *testing.T) {
	bundled := len(netbpf.EmbeddedObject()) > 0
	wantImplied := ""
	if bundled {
		wantImplied = "embedded"
	}
	if got := EffectiveNetworkPolicyBPFObject("", true); got != wantImplied {
		t.Errorf("armed+unset = %q, want %q (bundled=%v)", got, wantImplied, bundled)
	}
	if got := EffectiveNetworkPolicyBPFObject("  ", true); got != wantImplied && got != "  " {
		t.Errorf("armed+blank = %q", got)
	}
	if got := EffectiveNetworkPolicyBPFObject("", false); got != "" {
		t.Errorf("unarmed+unset = %q, want unchanged", got)
	}
	if got := EffectiveNetworkPolicyBPFObject("/opt/x.bpf.o", true); got != "/opt/x.bpf.o" {
		t.Errorf("explicit path = %q, want unchanged", got)
	}
}

func TestSentryHealthFrom(t *testing.T) {
	h := sentryHealthFrom(&pb.GetSentryStatusResponse{State: pb.SentryState_SENTRY_STATE_DEGRADED,
		ExecTelemetry: "ok", FileOpenTelemetry: "unavailable (netbpf: load /secret/path)", CpuSampler: "standalone (30s)",
		Reason: "a reason that must not be exported"})
	if h.State != "degraded" || !h.ExecUp || h.FileOpenUp || !h.CPUSamplerUp {
		t.Fatalf("got %+v", h)
	}
	if h := sentryHealthFrom(&pb.GetSentryStatusResponse{State: pb.SentryState_SENTRY_STATE_UNAVAILABLE}); h.State != "unavailable" || h.ExecUp || h.FileOpenUp {
		t.Fatalf("unavailable = %+v", h)
	}
}
