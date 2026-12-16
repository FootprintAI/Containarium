package cmd

import (
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func TestWorkspaceWatchGet(t *testing.T) {
	ps := &policyServer{reply: `{"watch":{"enabled":true,"prefix":"/workspace"}}`}
	ps.start(t)
	out, err := runCmd(t, newWorkspaceWatchGetCmd(), "box1")
	if err != nil {
		t.Fatalf("get: %v\n%s", err, out)
	}
	if ps.method != "GET" || ps.path != "/v1/security/workspace-watch/box1" {
		t.Errorf("request = %s %s", ps.method, ps.path)
	}
	if !strings.Contains(out, "box1: workspace watch on, recording every open under /workspace") {
		t.Errorf("output = %q", out)
	}
}

func TestWorkspaceWatchSetSendsTheWatchAsBody(t *testing.T) {
	ps := &policyServer{reply: `{"watch":{"enabled":true,"prefix":"/srv/app"}}`}
	ps.start(t)
	out, err := runCmd(t, newWorkspaceWatchSetCmd(), "box1", "--prefix", "/srv/app/")
	if err != nil {
		t.Fatalf("set: %v\n%s", err, out)
	}
	if ps.method != "PUT" || ps.path != "/v1/security/workspace-watch/box1" {
		t.Errorf("request = %s %s", ps.method, ps.path)
	}
	var sent pb.WorkspaceWatch
	if err := protojson.Unmarshal(ps.body, &sent); err != nil || !sent.GetEnabled() || sent.GetPrefix() != "/srv/app/" {
		t.Fatalf("body = %s (%v)", ps.body, err)
	}
	if !strings.Contains(out, "under /srv/app") {
		t.Errorf("output = %q", out)
	}
}

func TestWorkspaceWatchOff(t *testing.T) {
	ps := &policyServer{reply: `{"watch":{}}`}
	ps.start(t)
	out, err := runCmd(t, newWorkspaceWatchOffCmd(), "box1")
	if err != nil {
		t.Fatalf("off: %v\n%s", err, out)
	}
	var sent pb.WorkspaceWatch
	if err := protojson.Unmarshal(ps.body, &sent); err != nil || sent.GetEnabled() {
		t.Fatalf("body = %s (%v), want enabled false", ps.body, err)
	}
	if !strings.Contains(out, "box1: workspace watch off") {
		t.Errorf("output = %q", out)
	}
}

// Both workspace loss counts show in `security sentry status`, only when non-zero.
func TestSentryStatusShowsWorkspaceLoss(t *testing.T) {
	var b strings.Builder
	printSentryStatus(&b, sentryStatusEnvelope{State: "SENTRY_STATE_OK", FileOpenTelemetry: "ok",
		WorkspaceOpenEventsLost: "12", WorkspaceOpenPathsUnresolved: "3"})
	for _, want := range []string{"workspace-open-events-lost: 12", "workspace-open-paths-unresolved: 3"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, b.String())
		}
	}
	b.Reset()
	printSentryStatus(&b, sentryStatusEnvelope{State: "SENTRY_STATE_OK", FileOpenTelemetry: "ok", WorkspaceOpenEventsLost: "0"})
	if strings.Contains(b.String(), "workspace-open") {
		t.Errorf("zero counts printed:\n%s", b.String())
	}
}
