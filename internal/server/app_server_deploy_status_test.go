package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/app"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// A refused subdomain is the caller's mistake or a conflict, not a server
// fault: it must not reach REST clients as a 500.
func TestDeployAppErrorStatus(t *testing.T) {
	tests := []struct {
		err  error
		want codes.Code
	}{
		{fmt.Errorf("%w: %q is reserved", app.ErrInvalidSubdomain, "admin"), codes.InvalidArgument},
		{fmt.Errorf("%w: app is pinned", app.ErrSubdomainChange), codes.InvalidArgument},
		{fmt.Errorf("%w: %q", app.ErrSubdomainTaken, "shop"), codes.AlreadyExists},
		{fmt.Errorf("failed to save app: %w", fmt.Errorf("%w: %q (%w)", app.ErrSubdomainTaken, "shop", app.ErrAlreadyExists)), codes.AlreadyExists},
		{errors.New("build failed: boom"), codes.Internal},
		// The daemon's own build deadline (#4596), not the caller's.
		{fmt.Errorf("build failed: %w (60m0s)", app.ErrBuildTimeout), codes.DeadlineExceeded},
	}
	for _, tt := range tests {
		err := deployAppErrorStatus(tt.err)
		if got := status.Code(err); got != tt.want {
			t.Errorf("%v: code = %v, want %v", tt.err, got, tt.want)
		}
		if !strings.Contains(status.Convert(err).Message(), tt.err.Error()) {
			t.Errorf("message %q lost the cause %q", status.Convert(err).Message(), tt.err)
		}
	}
}

// A delete refused because another operation on the app (a deploy or a delete)
// is in progress is Aborted (retry), and a caller that gave up gets its own
// context code, not Internal.
func TestDeleteAppErrorStatus(t *testing.T) {
	tests := []struct {
		err  error
		want codes.Code
	}{
		{fmt.Errorf("%w: app %q", app.ErrAppBusy, "web"), codes.Aborted},
		{context.Canceled, codes.Canceled},
		{context.DeadlineExceeded, codes.DeadlineExceeded},
		{errors.New("failed to delete app from store: boom"), codes.Internal},
	}
	for _, tt := range tests {
		if got := status.Code(deleteAppErrorStatus(tt.err)); got != tt.want {
			t.Errorf("%v: code = %v, want %v", tt.err, got, tt.want)
		}
	}
	for _, err := range []error{context.Canceled, context.DeadlineExceeded} {
		if got, want := status.Code(deployAppErrorStatus(err)), status.FromContextError(err).Code(); got != want {
			t.Errorf("DeployApp %v: code = %v, want %v", err, got, want)
		}
	}
}
