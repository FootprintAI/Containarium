package mcp

import (
	"net/http"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/footprintai/containarium/internal/tracemode"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// The tool sends exactly what the CLI's shared builder gives, to the route
// the CLI's HTTP client uses, and returns the box the daemon answers with.
func TestGuardrailDropInTraceToolSendsWhatTheCLIBuilds(t *testing.T) {
	for _, tc := range []struct {
		args map[string]interface{}
		in   tracemode.SetInput
	}{
		{map[string]interface{}{"container": "alice", "one_session": true}, tracemode.SetInput{Box: "alice", OneSession: true}},
		{map[string]interface{}{"container": "alice", "off": true}, tracemode.SetInput{Box: "alice", Off: true}},
	} {
		want, err := tracemode.BuildSetRequest(tc.in)
		if err != nil {
			t.Fatal(err)
		}
		resp, _ := protojson.Marshal(&pb.SetBoxTraceModeResponse{Box: &pb.GuardrailHookBoxCoverage{Username: "alice", Enabled: true, TraceMode: want.GetMode()}})
		srv, got := policyServer(t, resp)
		out, err := handleGuardrailDropInTrace(NewClient(srv.URL, "tok"), tc.args)
		if err != nil {
			t.Fatalf("handler: %v", err)
		}
		if got.method != http.MethodPut || got.path != "/v1/containers/alice/trace-mode" {
			t.Fatalf("request = %+v", got)
		}
		var sent pb.SetBoxTraceModeRequest
		if err := protojson.Unmarshal([]byte(got.body), &sent); err != nil || sent.GetMode() != want.GetMode() {
			t.Fatalf("sent %s, the CLI builds mode %v", got.body, want.GetMode())
		}
		var back pb.GuardrailHookBoxCoverage
		if err := protojson.Unmarshal([]byte(out), &back); err != nil || !proto.Equal(&back, &pb.GuardrailHookBoxCoverage{Username: "alice", Enabled: true, TraceMode: want.GetMode()}) {
			t.Fatalf("output = %s (%v)", out, err)
		}
	}
}

func TestGuardrailDropInTraceToolRefusesBadArguments(t *testing.T) {
	srv, got := policyServer(t, []byte(`{}`))
	for _, args := range []map[string]interface{}{
		{"container": "alice"},
		{"container": "alice", "one_session": true, "off": true},
		{"one_session": true},
		{"container": "alice", "one_session": "yes"},
	} {
		if _, err := handleGuardrailDropInTrace(NewClient(srv.URL, "tok"), args); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
	if got.method != "" {
		t.Fatalf("a refused call reached the daemon: %+v", got)
	}
}
