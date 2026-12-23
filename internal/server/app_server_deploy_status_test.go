package server

import (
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
