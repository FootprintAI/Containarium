//go:build !containarium_client

package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/guardraildropin"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #3969: GuardrailHookService.RedactBoxText. The manager is scripted here;
// internal/guardraildropin tests the exec into a box and internal/cmd runs
// the whole path against a mock engine.

// A synthetic sample: an example-domain address.
const (
	redactSecretValue = "ann@example.com"
	redactInput       = "write to " + redactSecretValue + " today"
)

type fakeRedactManager struct {
	fakeGuardrailHookManager
	resp *pb.RedactBoxTextResponse
	err  error
	reqs []*pb.RedactBoxTextRequest
}

func (f *fakeRedactManager) Redact(_ context.Context, req *pb.RedactBoxTextRequest) (*pb.RedactBoxTextResponse, error) {
	f.reqs = append(f.reqs, req)
	if f.err != nil {
		return nil, f.err
	}
	return f.resp, nil
}

func redactedResponse() *pb.RedactBoxTextResponse {
	return &pb.RedactBoxTextResponse{Result: &pb.RedactBoxTextResponse_Redacted{Redacted: &pb.GuardrailRedactResponse{
		Text:          "write to [EMAIL#1] today",
		Redacted:      []*pb.GuardrailRedactCount{{Kind: pb.GuardrailKind_GUARDRAIL_KIND_PII, Type: "EMAIL", Count: 1}},
		EngineId:      "mock-engine",
		EngineVersion: "v7",
		KindsScanned:  []pb.GuardrailKind{pb.GuardrailKind_GUARDRAIL_KIND_PII, pb.GuardrailKind_GUARDRAIL_KIND_SECRET},
	}}}
}

func refusedResponse() *pb.RedactBoxTextResponse {
	return &pb.RedactBoxTextResponse{Result: &pb.RedactBoxTextResponse_Refused{Refused: &pb.GuardrailRedactBlocked{
		Blocked: []*pb.GuardrailRedactCount{{Kind: pb.GuardrailKind_GUARDRAIL_KIND_SECRET, Type: "AWS_ACCESS_KEY_ID", Count: 2}},
	}}}
}

func newRedactServer(mgr *fakeRedactManager) *GuardrailHookServer {
	srv := NewGuardrailHookServer()
	srv.SetManager(mgr)
	return srv
}

// The same credential class as GetGuardrailHookCoverage: the box's tenant
// or an admin, security:read on a scoped token, nothing anonymous.
func TestRedactBoxTextAuthz(t *testing.T) {
	req := func(user string) *pb.RedactBoxTextRequest {
		return &pb.RedactBoxTextRequest{Username: user, Text: redactInput}
	}
	tests := []struct {
		name string
		ctx  context.Context
		req  *pb.RedactBoxTextRequest
		want codes.Code
	}{
		{"unauthenticated", context.Background(), req("alice"), codes.Unauthenticated},
		{"own box", tenantCtx("alice"), req("alice"), codes.OK},
		{"another tenant's box", tenantCtx("alice"), req("bob"), codes.PermissionDenied},
		{"admin", adminCtx(), req("alice"), codes.OK},
		{"scoped token with security:read", scopedCtx("alice", auth.ScopeSecurityRead), req("alice"), codes.OK},
		{"scoped token without security:read", scopedCtx("alice", auth.ScopeRoutesWrite), req("alice"), codes.PermissionDenied},
		{"no username", adminCtx(), req(""), codes.InvalidArgument},
		{"text that is not UTF-8", adminCtx(), &pb.RedactBoxTextRequest{Username: "alice", Text: "a\xffb"}, codes.InvalidArgument},
		{"a kind both redacted and blocked", adminCtx(), &pb.RedactBoxTextRequest{Username: "alice", Text: redactInput,
			RedactKinds: []pb.GuardrailKind{pb.GuardrailKind_GUARDRAIL_KIND_SECRET}, BlockKinds: []pb.GuardrailKind{pb.GuardrailKind_GUARDRAIL_KIND_SECRET}}, codes.InvalidArgument},
		{"a kind that is not a kind", adminCtx(), &pb.RedactBoxTextRequest{Username: "alice", Text: redactInput,
			BlockKinds: []pb.GuardrailKind{pb.GuardrailKind(99)}}, codes.InvalidArgument},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mgr := &fakeRedactManager{resp: redactedResponse()}
			resp, err := newRedactServer(mgr).RedactBoxText(tc.ctx, tc.req)
			if got := status.Code(err); got != tc.want {
				t.Fatalf("code = %v (%v), want %v", got, err, tc.want)
			}
			if tc.want == codes.OK {
				if !proto.Equal(resp, redactedResponse()) || len(mgr.reqs) != 1 {
					t.Fatalf("resp = %v, manager calls = %d", resp, len(mgr.reqs))
				}
				return
			}
			if resp != nil || len(mgr.reqs) != 0 {
				t.Fatalf("a rejected call reached the box or returned a response: %v, %d call(s)", resp, len(mgr.reqs))
			}
		})
	}
}

// The request reaches the box's engine as sent.
func TestRedactBoxTextPassesTheRequestThrough(t *testing.T) {
	mgr := &fakeRedactManager{resp: redactedResponse()}
	in := &pb.RedactBoxTextRequest{Username: "alice", Text: redactInput,
		RedactKinds: []pb.GuardrailKind{pb.GuardrailKind_GUARDRAIL_KIND_PII}, BlockKinds: []pb.GuardrailKind{pb.GuardrailKind_GUARDRAIL_KIND_SECRET}}
	if _, err := newRedactServer(mgr).RedactBoxText(adminCtx(), in); err != nil {
		t.Fatal(err)
	}
	if len(mgr.reqs) != 1 || !proto.Equal(mgr.reqs[0], in) {
		t.Fatalf("manager saw %v", mgr.reqs)
	}
}

// A refusal is an answer, not an error and not text.
func TestRedactBoxTextReturnsARefusal(t *testing.T) {
	resp, err := newRedactServer(&fakeRedactManager{resp: refusedResponse()}).RedactBoxText(adminCtx(),
		&pb.RedactBoxTextRequest{Username: "alice", Text: redactInput, BlockKinds: []pb.GuardrailKind{pb.GuardrailKind_GUARDRAIL_KIND_SECRET}})
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(resp, refusedResponse()) || resp.GetRedacted() != nil {
		t.Fatalf("resp = %v", resp)
	}
}

// Done-when: no engine and an engine error return an error with no text.
// Every failure has its own code, a fixed message, and no response; the
// cause, which here quotes the text on purpose, reaches neither the caller
// nor the log.
func TestRedactBoxTextFailsClosed(t *testing.T) {
	quoting := func(sentinel error) error { return fmt.Errorf("%w: stderr was %q", sentinel, redactInput) }
	tests := []struct {
		name string
		err  error
		want codes.Code
	}{
		{"no engine configured", quoting(guardraildropin.ErrNoEngine), codes.FailedPrecondition},
		{"the box's hook is off", quoting(guardraildropin.ErrHookOff), codes.FailedPrecondition},
		{"the box is stopped", quoting(guardraildropin.ErrBoxNotRunning), codes.FailedPrecondition},
		{"the hook binary is missing", quoting(guardraildropin.ErrHookBinaryMissing), codes.FailedPrecondition},
		{"engine unreachable or engine error", quoting(guardraildropin.ErrEngineFailed), codes.Unavailable},
		{"engine too slow", quoting(guardraildropin.ErrRedactTimeout), codes.DeadlineExceeded},
		{"unusable answer", quoting(guardraildropin.ErrBadEngineAnswer), codes.Internal},
		{"unsupported kind", quoting(guardraildropin.ErrUnsupportedRedactKind), codes.InvalidArgument},
		{"no such box", guardraildropin.ErrBoxNotFound, codes.NotFound},
		{"anything else", errors.New("list boxes: " + redactInput), codes.Internal},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var resp *pb.RedactBoxTextResponse
			var err error
			logged := captureLog(t, func() {
				resp, err = newRedactServer(&fakeRedactManager{err: tc.err, resp: redactedResponse()}).RedactBoxText(adminCtx(),
					&pb.RedactBoxTextRequest{Username: "alice", Text: redactInput})
			})
			if got := status.Code(err); got != tc.want {
				t.Fatalf("code = %v (%v), want %v", got, err, tc.want)
			}
			if resp != nil {
				t.Fatalf("a failed redaction returned a response: %v", resp)
			}
			if strings.Contains(err.Error(), redactSecretValue) {
				t.Errorf("the error quotes the text: %v", err)
			}
			if strings.Contains(logged, redactSecretValue) {
				t.Errorf("the log quotes the text: %s", logged)
			}
			if tc.want != codes.NotFound && tc.want != codes.InvalidArgument && !strings.Contains(err.Error(), "no text returned") {
				t.Errorf("the message does not say that no text is returned: %v", err)
			}
		})
	}
}

// A manager that answers with neither a redaction nor a refusal is a
// failure, not an empty success.
func TestRedactBoxTextRejectsAnEmptyAnswer(t *testing.T) {
	for name, resp := range map[string]*pb.RedactBoxTextResponse{"nil": nil, "no result": {}} {
		got, err := newRedactServer(&fakeRedactManager{resp: resp}).RedactBoxText(adminCtx(), &pb.RedactBoxTextRequest{Username: "alice", Text: redactInput})
		if status.Code(err) != codes.Internal || got != nil {
			t.Errorf("%s: resp = %v, err = %v", name, got, err)
		}
	}
}

func TestRedactBoxTextWithoutManager(t *testing.T) {
	resp, err := NewGuardrailHookServer().RedactBoxText(adminCtx(), &pb.RedactBoxTextRequest{Username: "alice", Text: redactInput})
	if status.Code(err) != codes.Unavailable || resp != nil {
		t.Fatalf("resp = %v, err = %v", resp, err)
	}
}

// The daemon logs who redacted for which box, the counts and the engine id
// and version. Never the text, in or out, and nothing the box chose freely
// (a type name or engine id is the box's to write) is logged unchecked.
func TestRedactBoxTextLogsCountsNeverText(t *testing.T) {
	ok := redactedResponse()
	logged := captureLog(t, func() {
		if _, err := newRedactServer(&fakeRedactManager{resp: ok}).RedactBoxText(tenantCtx("alice"),
			&pb.RedactBoxTextRequest{Username: "alice", Text: redactInput}); err != nil {
			t.Fatal(err)
		}
	})
	for _, want := range []string{"alice", "PII", "EMAIL", "mock-engine", "v7"} {
		if !strings.Contains(logged, want) {
			t.Errorf("log lacks %q: %s", want, logged)
		}
	}
	if strings.Contains(logged, redactSecretValue) || strings.Contains(logged, "write to") {
		t.Errorf("the log holds text: %s", logged)
	}

	logged = captureLog(t, func() {
		if _, err := newRedactServer(&fakeRedactManager{resp: refusedResponse()}).RedactBoxText(adminCtx(),
			&pb.RedactBoxTextRequest{Username: "alice", Text: redactInput, BlockKinds: []pb.GuardrailKind{pb.GuardrailKind_GUARDRAIL_KIND_SECRET}}); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(logged, "refused") || !strings.Contains(logged, "AWS_ACCESS_KEY_ID") || strings.Contains(logged, redactSecretValue) {
		t.Errorf("refusal log: %s", logged)
	}

	// A box that writes the text into a type name or an engine id does not
	// get it into the daemon's log.
	leaky := redactedResponse()
	leaky.GetRedacted().Redacted[0].Type = redactInput
	leaky.GetRedacted().EngineId = "engine " + redactSecretValue + "\ninjected line"
	logged = captureLog(t, func() {
		if _, err := newRedactServer(&fakeRedactManager{resp: leaky}).RedactBoxText(adminCtx(),
			&pb.RedactBoxTextRequest{Username: "alice", Text: redactInput}); err != nil {
			t.Fatal(err)
		}
	})
	if strings.Contains(logged, redactSecretValue) || strings.Count(logged, "\n") != 1 {
		t.Errorf("a box-chosen name reached the log: %q", logged)
	}
}
