package tracemode

import (
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func TestBuildSetRequest(t *testing.T) {
	for _, tc := range []struct {
		name    string
		in      SetInput
		want    pb.BoxTraceMode
		wantErr bool
	}{
		{"one session", SetInput{Box: "alice", OneSession: true}, pb.BoxTraceMode_BOX_TRACE_MODE_ONE_SESSION, false},
		{"off", SetInput{Box: "alice", Off: true}, pb.BoxTraceMode_BOX_TRACE_MODE_OFF, false},
		{"neither", SetInput{Box: "alice"}, 0, true},
		{"both", SetInput{Box: "alice", OneSession: true, Off: true}, 0, true},
		{"no box", SetInput{OneSession: true}, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := BuildSetRequest(tc.in)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, want error %v", err, tc.wantErr)
			}
			if tc.wantErr {
				return
			}
			if req.GetUsername() != tc.in.Box || req.GetMode() != tc.want {
				t.Fatalf("req = %v, want box %q mode %v", req, tc.in.Box, tc.want)
			}
		})
	}
}

func TestPathEscapesTheBox(t *testing.T) {
	if got := Path("alice"); got != "/v1/containers/alice/trace-mode" {
		t.Fatalf("Path = %q", got)
	}
	if got := Path("a/b"); got != "/v1/containers/a%2Fb/trace-mode" {
		t.Fatalf("Path = %q", got)
	}
}
