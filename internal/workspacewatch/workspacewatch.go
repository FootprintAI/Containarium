// Package workspacewatch builds and renders the per-box workspace watch
// requests (#4377) for `containarium security workspace-watch` and the
// platform MCP tool that wraps it, so the two cannot drift.
package workspacewatch

import (
	"errors"
	"fmt"
	"io"
	"net/url"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Path is the REST route for one box's watch.
func Path(container string) string {
	return "/v1/security/workspace-watch/" + url.PathEscape(container)
}

// SetInput is what an operator gives: the box, and either a prefix (empty
// means the daemon's default, /workspace) or Off.
type SetInput struct {
	Container string
	Prefix    string
	Off       bool
}

// BuildSetRequest turns the input into the typed request. The daemon checks
// the prefix against what the kernel takes.
func BuildSetRequest(in SetInput) (*pb.SetWorkspaceWatchRequest, error) {
	if in.Container == "" {
		return nil, errors.New("a container is required")
	}
	if in.Off && in.Prefix != "" {
		return nil, errors.New("a prefix cannot be given when switching the watch off")
	}
	return &pb.SetWorkspaceWatchRequest{
		Container: in.Container,
		Watch:     &pb.WorkspaceWatch{Enabled: !in.Off, Prefix: in.Prefix},
	}, nil
}

// Render prints one box's watch.
func Render(w io.Writer, container string, watch *pb.WorkspaceWatch) {
	if !watch.GetEnabled() {
		_, _ = fmt.Fprintf(w, "%s: workspace watch off\n", container)
		return
	}
	_, _ = fmt.Fprintf(w, "%s: workspace watch on, recording every open under %s\n", container, watch.GetPrefix())
}
