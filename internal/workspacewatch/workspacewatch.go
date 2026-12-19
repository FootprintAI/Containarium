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

// RenderFileIdentity prints whether the box's records name each file by
// device and inode (#4377 Q6). It prints nothing when the daemon did not say.
func RenderFileIdentity(w io.Writer, st pb.TraceFileIdentityStatus) {
	var msg string
	switch st {
	case pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_COVERED:
		msg = "file identity covered: records name each file by device and inode"
	case pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_NOT_COVERED:
		msg = "file identity not covered: the file system reports a device other than its mount's (for example an overlay across file systems or a btrfs subvolume), so device and inode can name more than one file; records name the file by path"
	case pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_NOT_CHECKED:
		msg = "file identity not checked yet: the check has not been made for every mount the box's records came through since the daemon started; records name the file by path until it is"
	default:
		return
	}
	_, _ = fmt.Fprintln(w, msg)
}
