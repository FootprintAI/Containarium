//go:build !containarium_client

package server

import (
	"context"
	"net/http"
	"testing"

	"github.com/lxc/incus/v7/shared/api"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/auth"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// logs:read reads a box's logs and does nothing else to the box.

const (
	logsNotMember = "not the box's owner or a collaborator on it"
	logsNoScope   = "scope required: logs:read or ssh:write"
)

func TestTailBoxLogs_Scopes(t *testing.T) {
	admin := auth.ContextWithTestSubjectScopes(context.Background(), "ops", []string{auth.RoleAdmin}, []string{auth.ScopeLogsRead})
	cases := []struct {
		name   string
		ctx    context.Context
		strict bool
		deny   string // "" = allowed
	}{
		{"owner with logs:read", scopedCtx("alice", auth.ScopeLogsRead), false, ""},
		{"collaborator with logs:read", scopedCtx("bob", auth.ScopeLogsRead), false, ""},
		{"admin with logs:read", admin, false, ""},
		{"owner with ssh:write", scopedCtx("alice", auth.ScopeSSHWrite), false, ""},
		{"owner unscoped", tenantCtx("alice"), false, ""},
		{"stranger with logs:read", scopedCtx("mallory", auth.ScopeLogsRead), false, logsNotMember},
		{"stranger with ssh:write", scopedCtx("mallory", auth.ScopeSSHWrite), false, logsNotMember},
		{"owner with another scope", scopedCtx("alice", auth.ScopeContainersRead), false, logsNoScope},
		{"admin with another scope", auth.ContextWithTestSubjectScopes(context.Background(), "ops", []string{auth.RoleAdmin}, []string{auth.ScopeContainersWrite}), false, logsNoScope},
		{"owner unscoped, strict", tenantCtx("alice"), true, "strict scope mode: unscoped token rejected (scope required: logs:read or ssh:write) — mint a token with --scopes"},
		{"owner with logs:read, strict", scopedCtx("alice", auth.ScopeLogsRead), true, ""},
		{"owner with ssh:write, strict", scopedCtx("alice", auth.ScopeSSHWrite), true, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			auth.SetStrictScopes(tc.strict)
			t.Cleanup(func() { auth.SetStrictScopes(false) })
			b := &logsBox{outputs: []string{logsOutput("E J 0", "E D 0 0")}}
			resp, err := logsServer(b).TailBoxLogs(tc.ctx, &pb.TailBoxLogsRequest{Username: "alice"})
			if tc.deny == "" {
				if err != nil {
					t.Fatalf("TailBoxLogs: %v", err)
				}
				if resp.GetStatus() != pb.BoxLogsStatus_BOX_LOGS_STATUS_OK || b.calls() == 0 {
					t.Fatalf("status = %v, execs = %d; want OK from the box", resp.GetStatus(), b.calls())
				}
				return
			}
			if status.Code(err) != codes.PermissionDenied || status.Convert(err).Message() != tc.deny {
				t.Fatalf("TailBoxLogs = %v, want PermissionDenied %q", err, tc.deny)
			}
			if b.calls() != 0 {
				t.Errorf("%d execs for a refused caller", b.calls())
			}
		})
	}
}

// TailBoxLogs is not forwarded to peers: a box on another backend is not
// found here. The authorization decision comes first, so a refused caller
// learns nothing about where the box is.
func TestTailBoxLogs_RefusedBeforeTheBoxIsLookedUp(t *testing.T) {
	for _, tc := range []struct {
		name string
		ctx  context.Context
		want codes.Code
		// looked is how many times the box's state may be asked for.
		looked int
	}{
		{"no log scope", scopedCtx("alice", auth.ScopeContainersRead), codes.PermissionDenied, 0},
		{"stranger", scopedCtx("mallory", auth.ScopeLogsRead), codes.PermissionDenied, 0},
		{"owner", scopedCtx("alice", auth.ScopeLogsRead), codes.NotFound, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &logsBox{outputs: []string{logsOutput()}}
			s := logsServer(b)
			looked := 0
			s.boxLogsState = func(string) (bool, error) {
				looked++
				return false, api.StatusErrorf(http.StatusNotFound, "Instance not found")
			}
			_, err := s.TailBoxLogs(tc.ctx, &pb.TailBoxLogsRequest{Username: "alice"})
			if status.Code(err) != tc.want || looked != tc.looked || b.calls() != 0 {
				t.Fatalf("err = %v, lookups = %d, execs = %d; want %v, %d, 0", err, looked, b.calls(), tc.want, tc.looked)
			}
		})
	}
}

// Every other RPC that ssh:write unlocks refuses a logs:read token, even one
// held by the box's own owner. Requests are well formed, so the refusal comes
// from the scope check and not from validation.
func TestLogsReadTokenIsRefusedEverywhereElse(t *testing.T) {
	rpcs := map[string]func(*ContainerServer, context.Context) error{
		"AddSSHKey": func(s *ContainerServer, ctx context.Context) error {
			_, err := s.AddSSHKey(ctx, &pb.AddSSHKeyRequest{Username: "alice"})
			return err
		},
		"RemoveSSHKey": func(s *ContainerServer, ctx context.Context) error {
			_, err := s.RemoveSSHKey(ctx, &pb.RemoveSSHKeyRequest{Username: "alice"})
			return err
		},
		"SetSSHKeys": func(s *ContainerServer, ctx context.Context) error {
			_, err := s.SetSSHKeys(ctx, &pb.SetSSHKeysRequest{Username: "alice"})
			return err
		},
		"TerminateUserSessions": func(s *ContainerServer, ctx context.Context) error {
			_, err := s.TerminateUserSessions(ctx, &pb.TerminateUserSessionsRequest{Username: "alice"})
			return err
		},
		"StartBoxRun": func(s *ContainerServer, ctx context.Context) error {
			_, err := s.StartBoxRun(ctx, &pb.StartBoxRunRequest{Username: "alice", Prompt: "hi"})
			return err
		},
		"StopBoxRun": func(s *ContainerServer, ctx context.Context) error {
			_, err := s.StopBoxRun(ctx, &pb.StopBoxRunRequest{Username: "alice", RunName: "task"})
			return err
		},
		"WriteBoxFile": func(s *ContainerServer, ctx context.Context) error {
			_, err := s.WriteBoxFile(ctx, &pb.WriteBoxFileRequest{Username: "alice", Path: "notes.txt"})
			return err
		},
		"WriteBoxFileStream": func(s *ContainerServer, ctx context.Context) error {
			return s.WriteBoxFileStream(&fakeBoxFileStream{ctx: ctx, msgs: []*pb.WriteBoxFileStreamRequest{
				{Part: &pb.WriteBoxFileStreamRequest_Header{Header: &pb.WriteBoxFileStreamHeader{Username: "alice", Path: "notes.txt"}}},
			}})
		},
		"ApplyBoxBootstrap": func(s *ContainerServer, ctx context.Context) error {
			_, err := s.ApplyBoxBootstrap(ctx, &pb.ApplyBoxBootstrapRequest{Name: "alice"})
			return err
		},
		"ApplyBoxSkillSets": func(s *ContainerServer, ctx context.Context) error {
			_, err := s.ApplyBoxSkillSets(ctx, &pb.ApplyBoxSkillSetsRequest{Username: "alice"})
			return err
		},
		"SweepBoxRunCheckouts": func(s *ContainerServer, ctx context.Context) error {
			_, err := s.SweepBoxRunCheckouts(ctx, &pb.SweepBoxRunCheckoutsRequest{Username: "alice"})
			return err
		},
		"ListBoxRuns": func(s *ContainerServer, ctx context.Context) error {
			_, err := s.ListBoxRuns(ctx, &pb.ListBoxRunsRequest{Username: "alice"})
			return err
		},
		"TailBoxRunLog": func(s *ContainerServer, ctx context.Context) error {
			_, err := s.TailBoxRunLog(ctx, &pb.TailBoxRunLogRequest{Username: "alice", RunName: "task"})
			return err
		},
		"ListRunInputs": func(s *ContainerServer, ctx context.Context) error {
			_, err := s.ListRunInputs(ctx, &pb.ListRunInputsRequest{Username: "alice", RunName: "task"})
			return err
		},
		"AnswerRunInput": func(s *ContainerServer, ctx context.Context) error {
			_, err := s.AnswerRunInput(ctx, &pb.AnswerRunInputRequest{Username: "alice", RunName: "task",
				RequestId: "req-0123456789abcdef", Answer: pb.RunInputAnswer_RUN_INPUT_ANSWER_ALLOW, RequestSha256: make([]byte, 32)})
			return err
		},
		"ListRunCommandEvents": func(s *ContainerServer, ctx context.Context) error {
			_, err := s.ListRunCommandEvents(ctx, &pb.ListRunCommandEventsRequest{Username: "alice", RunName: "task"})
			return err
		},
		"GetBoxRunUserStatus": func(s *ContainerServer, ctx context.Context) error {
			_, err := s.GetBoxRunUserStatus(ctx, &pb.GetBoxRunUserStatusRequest{Username: "alice"})
			return err
		},
		"GetRunApprovalKey": func(s *ContainerServer, ctx context.Context) error {
			_, err := s.GetRunApprovalKey(ctx, &pb.GetRunApprovalKeyRequest{Username: "alice"})
			return err
		},
	}
	for name, call := range rpcs {
		t.Run(name, func(t *testing.T) {
			scopes := []string{auth.ScopeLogsRead}
			if name == "AnswerRunInput" {
				// Holding the answer scope too leaves ssh:write as the only
				// thing missing.
				scopes = append(scopes, auth.ScopeCodeAnswer)
			}
			b := &shBox{}
			s, _ := boxRunServer(t, b)
			err := call(s, scopedCtx("alice", scopes...))
			if status.Code(err) != codes.PermissionDenied || status.Convert(err).Message() != "scope required: ssh:write" {
				t.Fatalf("%s with %v = %v, want PermissionDenied for the missing ssh:write", name, scopes, err)
			}
		})
	}
}
