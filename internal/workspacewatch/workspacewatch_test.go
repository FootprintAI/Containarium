package workspacewatch

import (
	"bytes"
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func TestBuildSetRequest(t *testing.T) {
	for _, tc := range []struct {
		name    string
		in      SetInput
		want    *pb.WorkspaceWatch
		wantErr bool
	}{
		{"default prefix", SetInput{Container: "box1"}, &pb.WorkspaceWatch{Enabled: true}, false},
		{"own prefix", SetInput{Container: "box1", Prefix: "/srv/app"}, &pb.WorkspaceWatch{Enabled: true, Prefix: "/srv/app"}, false},
		{"off", SetInput{Container: "box1", Off: true}, &pb.WorkspaceWatch{}, false},
		{"no container", SetInput{}, nil, true},
		{"off with a prefix", SetInput{Container: "box1", Off: true, Prefix: "/x"}, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := BuildSetRequest(tc.in)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, want error %v", err, tc.wantErr)
			}
			if err == nil && (req.GetContainer() != "box1" || req.GetWatch().GetEnabled() != tc.want.GetEnabled() || req.GetWatch().GetPrefix() != tc.want.GetPrefix()) {
				t.Fatalf("req = %v, want watch %v on box1", req, tc.want)
			}
		})
	}
}

func TestRenderSaysOpens(t *testing.T) {
	var b bytes.Buffer
	Render(&b, "box1", &pb.WorkspaceWatch{Enabled: true, Prefix: "/workspace"})
	Render(&b, "box2", nil)
	want := "box1: workspace watch on, recording every open under /workspace\nbox2: workspace watch off\n"
	if b.String() != want {
		t.Fatalf("got %q, want %q", b.String(), want)
	}
}

func TestPathEscapesTheName(t *testing.T) {
	if got := Path("a/b"); got != "/v1/security/workspace-watch/a%2Fb" {
		t.Fatalf("Path = %q", got)
	}
}
