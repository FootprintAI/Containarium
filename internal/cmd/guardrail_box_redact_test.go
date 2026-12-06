//go:build !windows && !containarium_client

package cmd

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/guardrail"
	"github.com/footprintai/containarium/internal/guardraildropin"
	"github.com/footprintai/containarium/internal/server"
	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #3969, end to end with the mock engine: GuardrailHookService.RedactBoxText
// on the daemon's real server and drop-in manager. The only stand-in is the
// box: where the daemon would exec the pinned binary in a container, the
// same command line runs here in-process, against an engine on a unix
// socket. That engine is the mock (`guardrail engine serve --mock` serves
// the same one), or a scripted engine where it has to fail. So what is under
// test is the route, the command the daemon builds, the real `guardrail
// redact` that command runs, and the decoding of its answer.

const boxRedactUser = "alice"

// inProcessBox runs the daemon's in-box command with this binary's own
// command tree.
type inProcessBox struct {
	t     *testing.T
	argvs [][]string
}

func (b *inProcessBox) ExecWithStdin(container string, c []string, stdin []byte) (string, string, int, error) {
	if container != boxRedactUser+"-container" || len(c) < 7 || c[0] != "timeout" ||
		!slices.Equal(c[4:7], []string{guardraildropin.HookBinaryPath, "guardrail", "redact"}) {
		return "", "", 127, nil
	}
	b.argvs = append(b.argvs, c)
	stdout, stderr, code := runRedact(b.t, string(stdin), c[7:]...)
	return stdout, stderr, code, nil
}

func (b *inProcessBox) ExecWithExitCode(string, []string) (string, string, int, error) {
	return "", "", 1, errors.New("a redaction runs nothing but the redact command")
}

func (b *inProcessBox) WriteFile(string, string, []byte, string) error {
	return errors.New("a redaction writes no file into the box")
}

func (b *inProcessBox) PushFile(string, string, io.ReadSeeker, string) error {
	return errors.New("a redaction writes no file into the box")
}

// oneBox is the daemon's instance list: one running box, its hook on.
type oneBox struct{}

func (oneBox) ListContainers() ([]incus.ContainerInfo, error) {
	return []incus.ContainerInfo{{Name: boxRedactUser + "-container", State: "Running", GuardrailHook: incus.GuardrailHookOn}}, nil
}

func (oneBox) GetRawInstance(string) (map[string]string, string, error) {
	return map[string]string{incus.GuardrailHookKey: string(incus.GuardrailHookOn)}, "", nil
}
func (oneBox) SetConfig(string, string, string) error { return nil }
func (oneBox) UnsetConfig(string, string) error       { return nil }

// boxRedactEngineUnit stands for an operator's engine unit: naming one is
// what configures an engine on the daemon.
const boxRedactEngineUnit = "mock-engine.service"

// boxRedact calls the route on a daemon whose boxes use the engine at
// engineAddr, and returns the answer with everything the daemon logged.
func boxRedact(t *testing.T, engineAddr string, req *pb.RedactBoxTextRequest) (*pb.RedactBoxTextResponse, *inProcessBox, string, error) {
	t.Helper()
	return boxRedactWith(t, guardraildropin.Options{EngineUnit: boxRedactEngineUnit, EngineAddr: engineAddr}, req)
}

func boxRedactWith(t *testing.T, opts guardraildropin.Options, req *pb.RedactBoxTextRequest) (*pb.RedactBoxTextResponse, *inProcessBox, string, error) {
	t.Helper()
	box := &inProcessBox{t: t}
	var logged bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&logged)
	defer log.SetOutput(prev)
	mgr, err := guardraildropin.NewManager(oneBox{}, box, opts)
	must(t, err)
	srv := server.NewGuardrailHookServer()
	srv.SetManager(mgr)
	resp, err := srv.RedactBoxText(auth.ContextWithSystemIdentity(context.Background()), req)
	return resp, box, logged.String(), err
}

// The text sent in the mock-engine tests: one marker of each kind the route
// takes. The markers stand for the values that must not come back.
var (
	mockPII    = guardrail.MockMarker(pb.GuardrailKind_GUARDRAIL_KIND_PII)
	mockSecret = guardrail.MockMarker(pb.GuardrailKind_GUARDRAIL_KIND_SECRET)
	mockText   = "name " + mockPII + " and key " + mockSecret + ", name again " + mockPII + "\n"
)

// serveMockEngine serves guardrail.MockEngine on a unix socket.
func serveMockEngine(t *testing.T) string {
	return serveOnSocket(t, func(s *grpc.Server) {
		pb.RegisterGuardrailEngineServiceServer(s, guardrailEngineServer{engine: guardrail.MockEngine{}})
	})
}

// assertNoTextAnywhere: none of values is in any part of the answer, the
// error, the daemon's log, or the command line run in the box.
func assertNoTextAnywhere(t *testing.T, values []string, resp *pb.RedactBoxTextResponse, err error, box *inProcessBox, logged string) {
	t.Helper()
	parts := map[string]string{"daemon log": logged}
	if resp != nil {
		b, merr := protojson.Marshal(resp)
		must(t, merr)
		parts["response"] = string(b)
	}
	if err != nil {
		parts["error"] = err.Error()
	}
	for _, argv := range box.argvs {
		parts["in-box command line"] += strings.Join(argv, " ") + "\n"
	}
	for where, s := range parts {
		for _, v := range values {
			if strings.Contains(s, v) {
				t.Errorf("%s holds %q: %q", where, v, s)
			}
		}
	}
}

type boxRedactCount struct {
	kind pb.GuardrailKind
	typ  string
	n    int64
}

func boxRedactCounts(cs []*pb.GuardrailRedactCount) []boxRedactCount {
	var out []boxRedactCount
	for _, c := range cs {
		out = append(out, boxRedactCount{c.GetKind(), c.GetType(), c.GetCount()})
	}
	return out
}

// Done-when: the route is covered by a test with the mock engine. Redacted
// text plus typed counts and the engine id and version come back; nothing
// the engine flagged is anywhere but the request.
func TestGuardrailBoxRedact_RedactsWithTheBoxEngine(t *testing.T) {
	resp, box, logged, err := boxRedact(t, "unix://"+serveMockEngine(t), &pb.RedactBoxTextRequest{Username: boxRedactUser, Text: mockText})
	if err != nil {
		t.Fatal(err)
	}
	got := resp.GetRedacted()
	// One number per distinct value of a type: the repeated marker keeps its
	// number.
	if want := "name [MOCK_MARKER#1] and key [MOCK_MARKER#2], name again [MOCK_MARKER#1]\n"; got.GetText() != want {
		t.Fatalf("text = %q, want %q", got.GetText(), want)
	}
	if got.GetEngineId() != guardrail.MockEngineID || got.GetEngineVersion() != guardrail.MockEngineVersion {
		t.Fatalf("engine = %q %q", got.GetEngineId(), got.GetEngineVersion())
	}
	want := []boxRedactCount{
		{pb.GuardrailKind_GUARDRAIL_KIND_PII, guardrail.MockFindingType, 2},
		{pb.GuardrailKind_GUARDRAIL_KIND_SECRET, guardrail.MockFindingType, 1},
	}
	if counts := boxRedactCounts(got.GetRedacted()); !slices.Equal(counts, want) {
		t.Errorf("counts = %v, want %v", counts, want)
	}
	if len(box.argvs) != 1 {
		t.Fatalf("the box ran %d command(s), want 1", len(box.argvs))
	}
	if !strings.Contains(logged, guardrail.MockEngineID) || !strings.Contains(logged, "PII MOCK_MARKER: 2") {
		t.Errorf("the daemon's log lacks the counts or the engine: %s", logged)
	}
	assertNoTextAnywhere(t, []string{mockPII, mockSecret}, resp, err, box, logged)
}

// The caller's kinds reach the box's engine: asked for PII only, the secret
// marker is not the engine's to report and stays.
func TestGuardrailBoxRedact_PassesTheKindsToTheEngine(t *testing.T) {
	resp, _, _, err := boxRedact(t, "unix://"+serveMockEngine(t), &pb.RedactBoxTextRequest{
		Username: boxRedactUser, Text: mockText, RedactKinds: []pb.GuardrailKind{pb.GuardrailKind_GUARDRAIL_KIND_PII},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := resp.GetRedacted()
	if strings.Contains(got.GetText(), mockPII) || !strings.Contains(got.GetText(), mockSecret) {
		t.Fatalf("text = %q", got.GetText())
	}
	if !slices.Equal(got.GetKindsScanned(), []pb.GuardrailKind{pb.GuardrailKind_GUARDRAIL_KIND_PII}) {
		t.Fatalf("kinds scanned = %v", got.GetKindsScanned())
	}
}

// A kind the caller has the engine refuse (a secret) is a refusal with the
// typed counts. No text comes back, not even with the other kinds stripped.
func TestGuardrailBoxRedact_ABlockedKindIsARefusal(t *testing.T) {
	resp, box, logged, err := boxRedact(t, "unix://"+serveMockEngine(t), &pb.RedactBoxTextRequest{
		Username: boxRedactUser, Text: mockText, BlockKinds: []pb.GuardrailKind{pb.GuardrailKind_GUARDRAIL_KIND_SECRET},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetRedacted() != nil {
		t.Fatalf("a refusal returned text: %v", resp.GetRedacted())
	}
	want := []boxRedactCount{{pb.GuardrailKind_GUARDRAIL_KIND_SECRET, guardrail.MockFindingType, 1}}
	if counts := boxRedactCounts(resp.GetRefused().GetBlocked()); !slices.Equal(counts, want) {
		t.Fatalf("refused = %v, want %v", counts, want)
	}
	assertNoTextAnywhere(t, []string{mockPII, mockSecret, "name again"}, resp, err, box, logged)
}

// Done-when: no engine and an engine error return an error with no text.
// "No engine" is the daemon's default since it stopped carrying one.
func TestGuardrailBoxRedact_FailsClosed(t *testing.T) {
	failing := serveScriptedEngine(t, scriptedEngine{errMsg: `cannot parse "` + redactSampleEmail + `"`})
	dead := filepath.Join(shortSocketDir(t), "none.sock")
	tests := []struct {
		name     string
		unit     string
		engine   string
		want     codes.Code
		wantRuns int
	}{
		{"no engine configured (the default)", "", "", codes.FailedPrecondition, 0},
		{"no engine configured (none)", boxRedactEngineUnit, guardraildropin.EngineNone, codes.FailedPrecondition, 0},
		{"engine error", boxRedactEngineUnit, "unix://" + failing, codes.Unavailable, 1},
		{"engine unreachable", boxRedactEngineUnit, "unix://" + dead, codes.Unavailable, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp, box, logged, err := boxRedactWith(t, guardraildropin.Options{EngineUnit: tc.unit, EngineAddr: tc.engine},
				&pb.RedactBoxTextRequest{Username: boxRedactUser, Text: redactSample})
			if status.Code(err) != tc.want {
				t.Fatalf("code = %v (%v), want %v", status.Code(err), err, tc.want)
			}
			if resp != nil {
				t.Fatalf("a failed redaction returned a response: %v", resp)
			}
			if len(box.argvs) != tc.wantRuns {
				t.Fatalf("the box ran %d command(s), want %d", len(box.argvs), tc.wantRuns)
			}
			assertNoTextAnywhere(t, []string{redactSampleEmail, redactSamplePhone, hookSynthKey}, resp, err, box, logged)
		})
	}
}
