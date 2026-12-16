package mcp

import (
	"net/http"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/footprintai/containarium/internal/workspacewatch"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func TestWorkspaceWatchGetTool(t *testing.T) {
	resp, _ := protojson.Marshal(&pb.GetWorkspaceWatchResponse{Watch: &pb.WorkspaceWatch{Enabled: true, Prefix: "/workspace"}})
	srv, got := policyServer(t, resp)
	out, err := handleSecurityWorkspaceWatchGet(NewClient(srv.URL, "tok"), map[string]interface{}{"container": "box1"})
	if err != nil {
		t.Fatal(err)
	}
	if got.method != http.MethodGet || got.path != "/v1/security/workspace-watch/box1" {
		t.Fatalf("request = %+v", got)
	}
	var back pb.GetWorkspaceWatchResponse
	if err := protojson.Unmarshal([]byte(out), &back); err != nil || back.GetWatch().GetPrefix() != "/workspace" {
		t.Fatalf("output = %s (%v)", out, err)
	}
	if _, err := handleSecurityWorkspaceWatchGet(NewClient(srv.URL, "tok"), map[string]interface{}{}); err == nil {
		t.Error("no container accepted")
	}
}

// The tool sends exactly what the CLI's shared builder gives.
func TestWorkspaceWatchSetToolSendsWhatTheCLIBuilds(t *testing.T) {
	for _, args := range []map[string]interface{}{
		{"container": "box1", "prefix": "/srv/app"},
		{"container": "box1", "off": true},
	} {
		in := workspacewatch.SetInput{Container: "box1"}
		if p, ok := args["prefix"].(string); ok {
			in.Prefix = p
		}
		in.Off, _ = args["off"].(bool)
		want, err := workspacewatch.BuildSetRequest(in)
		if err != nil {
			t.Fatal(err)
		}
		resp, _ := protojson.Marshal(&pb.SetWorkspaceWatchResponse{Watch: want.GetWatch()})
		srv, got := policyServer(t, resp)
		if _, err := handleSecurityWorkspaceWatchSet(NewClient(srv.URL, "tok"), args); err != nil {
			t.Fatalf("handler: %v", err)
		}
		if got.method != http.MethodPut || got.path != "/v1/security/workspace-watch/box1" {
			t.Fatalf("request = %+v", got)
		}
		var sent pb.WorkspaceWatch
		if err := protojson.Unmarshal([]byte(got.body), &sent); err != nil || !proto.Equal(&sent, want.GetWatch()) {
			t.Fatalf("sent %s, the CLI builds %v", got.body, want.GetWatch())
		}
	}
}
