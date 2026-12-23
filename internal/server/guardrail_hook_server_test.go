package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/guardraildropin"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

type fakeGuardrailHookManager struct {
	set []bool
	// traces: every SetTraceMode that reached the manager.
	traces []bool
	rows   []guardraildropin.BoxCoverage
}

func (f *fakeGuardrailHookManager) SetEnabled(username string, enabled bool) (guardraildropin.BoxCoverage, error) {
	if username == "ghost" {
		return guardraildropin.BoxCoverage{}, guardraildropin.ErrBoxNotFound
	}
	if username == "broken" {
		return guardraildropin.BoxCoverage{}, errors.New("open /var/lib/secret/path: permission denied")
	}
	if username == "dynamic-daemon" {
		// What the enable path returns when the daemon's own binary is
		// dynamically linked (#3823), host path included.
		return guardraildropin.BoxCoverage{}, fmt.Errorf("open hook binary: %w",
			fmt.Errorf("hook binary /usr/local/bin/secret-daemon: %w", guardraildropin.ErrHookBinaryNotStatic))
	}
	f.set = append(f.set, enabled)
	return guardraildropin.BoxCoverage{Username: username, Enabled: enabled}, nil
}

func (f *fakeGuardrailHookManager) SetTraceMode(username string, oneSession bool) (guardraildropin.BoxCoverage, error) {
	switch username {
	case "ghost":
		return guardraildropin.BoxCoverage{}, guardraildropin.ErrBoxNotFound
	case "hookless":
		return guardraildropin.BoxCoverage{}, guardraildropin.ErrHookOff
	}
	f.traces = append(f.traces, oneSession)
	mode := pb.BoxTraceMode_BOX_TRACE_MODE_OFF
	if oneSession {
		mode = pb.BoxTraceMode_BOX_TRACE_MODE_ONE_SESSION
	}
	return guardraildropin.BoxCoverage{Username: username, Enabled: true, TraceMode: mode}, nil
}

func TestSetBoxTraceMode(t *testing.T) {
	mgr := &fakeGuardrailHookManager{}
	srv := NewGuardrailHookServer()
	srv.SetManager(mgr)
	const on, off = pb.BoxTraceMode_BOX_TRACE_MODE_ONE_SESSION, pb.BoxTraceMode_BOX_TRACE_MODE_OFF
	tests := []struct {
		name string
		ctx  context.Context
		req  *pb.SetBoxTraceModeRequest
		want codes.Code
	}{
		{"a tenant cannot switch their own box", tenantCtx("alice"), &pb.SetBoxTraceModeRequest{Username: "alice", Mode: on}, codes.PermissionDenied},
		{"no username", adminCtx(), &pb.SetBoxTraceModeRequest{Mode: on}, codes.InvalidArgument},
		{"no mode", adminCtx(), &pb.SetBoxTraceModeRequest{Username: "alice"}, codes.InvalidArgument},
		{"unknown box", adminCtx(), &pb.SetBoxTraceModeRequest{Username: "ghost", Mode: on}, codes.NotFound},
		{"hook off", adminCtx(), &pb.SetBoxTraceModeRequest{Username: "hookless", Mode: on}, codes.FailedPrecondition},
		{"admin on", adminCtx(), &pb.SetBoxTraceModeRequest{Username: "alice", Mode: on}, codes.OK},
		{"admin off", adminCtx(), &pb.SetBoxTraceModeRequest{Username: "alice", Mode: off}, codes.OK},
	}
	for _, tc := range tests {
		resp, err := srv.SetBoxTraceMode(tc.ctx, tc.req)
		if status.Code(err) != tc.want {
			t.Errorf("%s: code %v, want %v (%v)", tc.name, status.Code(err), tc.want, err)
		}
		if tc.want == codes.OK && resp.GetBox().GetTraceMode() != tc.req.GetMode() {
			t.Errorf("%s: answered mode %v", tc.name, resp.GetBox().GetTraceMode())
		}
	}
	if len(mgr.traces) != 2 || !mgr.traces[0] || mgr.traces[1] {
		t.Errorf("manager saw %v, want [true false]", mgr.traces)
	}
}

func (f *fakeGuardrailHookManager) Coverage(username string) (guardraildropin.BoxCoverage, error) {
	return guardraildropin.BoxCoverage{Username: username, Enabled: true, Result: guardraildropin.Result{
		Coverage: pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_TAMPERED, Detail: "why", ClientVersion: "2.1.326", ClientInstalled: true}}, nil
}

func (f *fakeGuardrailHookManager) List() ([]guardraildropin.BoxCoverage, error) { return f.rows, nil }

// Redact is scripted by fakeRedactManager (guardrail_redact_server_test.go).
func (f *fakeGuardrailHookManager) Redact(context.Context, *pb.RedactBoxTextRequest) (*pb.RedactBoxTextResponse, error) {
	return nil, errors.New("not scripted")
}

func TestGuardrailHookServerAuthz(t *testing.T) {
	mgr := &fakeGuardrailHookManager{rows: []guardraildropin.BoxCoverage{{Username: "alice"}}}
	srv := NewGuardrailHookServer()
	srv.SetManager(mgr)

	tests := []struct {
		name string
		call func(context.Context) error
		ctx  context.Context
		want codes.Code
	}{
		{"set: a tenant cannot switch their own box", func(c context.Context) error {
			_, err := srv.SetGuardrailHook(c, &pb.SetGuardrailHookRequest{Username: "alice", Enabled: false})
			return err
		}, tenantCtx("alice"), codes.PermissionDenied},
		{"set: admin", func(c context.Context) error {
			_, err := srv.SetGuardrailHook(c, &pb.SetGuardrailHookRequest{Username: "alice", Enabled: true})
			return err
		}, adminCtx(), codes.OK},
		{"set: no username", func(c context.Context) error {
			_, err := srv.SetGuardrailHook(c, &pb.SetGuardrailHookRequest{})
			return err
		}, adminCtx(), codes.InvalidArgument},
		{"set: unknown box", func(c context.Context) error {
			_, err := srv.SetGuardrailHook(c, &pb.SetGuardrailHookRequest{Username: "ghost"})
			return err
		}, adminCtx(), codes.NotFound},
		{"get: own box", func(c context.Context) error {
			_, err := srv.GetGuardrailHookCoverage(c, &pb.GetGuardrailHookCoverageRequest{Username: "alice"})
			return err
		}, tenantCtx("alice"), codes.OK},
		{"get: another tenant's box", func(c context.Context) error {
			_, err := srv.GetGuardrailHookCoverage(c, &pb.GetGuardrailHookCoverageRequest{Username: "bob"})
			return err
		}, tenantCtx("alice"), codes.PermissionDenied},
		{"list: tenant", func(c context.Context) error {
			_, err := srv.ListGuardrailHookCoverage(c, &pb.ListGuardrailHookCoverageRequest{})
			return err
		}, tenantCtx("alice"), codes.PermissionDenied},
		{"list: unauthenticated", func(c context.Context) error {
			_, err := srv.ListGuardrailHookCoverage(c, &pb.ListGuardrailHookCoverageRequest{})
			return err
		}, context.Background(), codes.Unauthenticated},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := status.Code(tc.call(tc.ctx)); got != tc.want {
				t.Fatalf("code = %v, want %v", got, tc.want)
			}
		})
	}
	if len(mgr.set) != 1 || !mgr.set[0] {
		t.Fatalf("manager saw sets %v, want exactly the admin's enable", mgr.set)
	}
}

func TestGuardrailHookServerMapsTheTypedResult(t *testing.T) {
	srv := NewGuardrailHookServer()
	srv.SetManager(&fakeGuardrailHookManager{})
	resp, err := srv.GetGuardrailHookCoverage(adminCtx(), &pb.GetGuardrailHookCoverageRequest{Username: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	b := resp.GetBox()
	if b.GetUsername() != "alice" || !b.GetEnabled() || !b.GetClientInstalled() || b.GetDetail() != "why" || b.GetClientVersion() != "2.1.326" ||
		b.GetCoverage() != pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_TAMPERED {
		t.Fatalf("box = %v", b)
	}
	if b.GetCheckedAt() != nil {
		t.Errorf("a result that was never checked must leave checked_at unset, got %v", b.GetCheckedAt())
	}
}

// The daemon's "no engine" flag reaches the response, true and false:
// through the mapping function that every RPC uses (the enable warning
// reads it from SetGuardrailHook) and through the list RPC.
func TestGuardrailHookServerMapsEngineNotConfigured(t *testing.T) {
	for _, want := range []bool{true, false} {
		row := guardraildropin.BoxCoverage{Username: "alice", Enabled: true, EngineNotConfigured: want}
		if got := toProtoGuardrailHookBox(row).GetEngineNotConfigured(); got != want {
			t.Errorf("toProtoGuardrailHookBox: engine_not_configured = %v, want %v", got, want)
		}
		srv := NewGuardrailHookServer()
		srv.SetManager(&fakeGuardrailHookManager{rows: []guardraildropin.BoxCoverage{row}})
		resp, err := srv.ListGuardrailHookCoverage(adminCtx(), &pb.ListGuardrailHookCoverageRequest{})
		if err != nil {
			t.Fatal(err)
		}
		if len(resp.GetBoxes()) != 1 || resp.GetBoxes()[0].GetEngineNotConfigured() != want {
			t.Errorf("list: %v, want engine_not_configured %v", resp.GetBoxes(), want)
		}
	}
}

// An internal error's text stays in the daemon's log.
func TestGuardrailHookServerDoesNotReturnInternalErrorText(t *testing.T) {
	srv := NewGuardrailHookServer()
	srv.SetManager(&fakeGuardrailHookManager{})
	_, err := srv.SetGuardrailHook(adminCtx(), &pb.SetGuardrailHookRequest{Username: "broken", Enabled: true})
	if status.Code(err) != codes.Internal || strings.Contains(err.Error(), "/var/lib") {
		t.Fatalf("err = %v", err)
	}
}

// A daemon with no LXC runtime has no root path into a box.
func TestGuardrailHookServerWithoutManager(t *testing.T) {
	srv := NewGuardrailHookServer()
	_, err := srv.ListGuardrailHookCoverage(adminCtx(), &pb.ListGuardrailHookCoverageRequest{})
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("code = %v, want Unavailable", status.Code(err))
	}
}

// #3823: a daemon that can never pin its hook binary answers with a
// precondition, not a 500 a caller would retry, and still names no host path.
func TestGuardrailHookServerReportsANonStaticHookBinaryAsAPrecondition(t *testing.T) {
	srv := NewGuardrailHookServer()
	srv.SetManager(&fakeGuardrailHookManager{})
	_, err := srv.SetGuardrailHook(adminCtx(), &pb.SetGuardrailHookRequest{Username: "dynamic-daemon", Enabled: true})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("code = %v, want FailedPrecondition (err = %v)", status.Code(err), err)
	}
	msg := status.Convert(err).Message()
	if strings.Contains(msg, "/usr/local") || strings.Contains(msg, "secret-daemon") {
		t.Errorf("the message names a host path: %q", msg)
	}
	if !strings.Contains(msg, "CGO_ENABLED=0") || !strings.Contains(msg, "--guardrail-hook-binary") {
		t.Errorf("the message does not say how to fix it: %q", msg)
	}
}

// The cause and surfaces reach the response (#4578).
func TestGuardrailHookServerMapsCauseAndSurfaces(t *testing.T) {
	cause := pb.AgentTrafficCoverageCause_AGENT_TRAFFIC_COVERAGE_CAUSE_HOOK_RUNNER_STALE
	seen := []pb.AgentTrafficSurface{pb.AgentTrafficSurface_AGENT_TRAFFIC_SURFACE_AGENT_RUN}
	got := toProtoGuardrailHookBox(guardraildropin.BoxCoverage{Username: "alice", Result: guardraildropin.Result{Cause: cause, Surfaces: seen}})
	if got.GetCause() != cause || !slices.Equal(got.GetSurfacesSeen(), seen) {
		t.Fatalf("box = %v", got)
	}
}
