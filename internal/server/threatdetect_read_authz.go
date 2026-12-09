package server

import (
	"context"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/auth"
)

// authorizeContainerRead lets a container's owner or an admin read its
// settings. An empty name is the host-wide default, which is admin-only.
func authorizeContainerRead(ctx context.Context, container string) error {
	if container == "" {
		return auth.RequireRole(ctx, auth.RoleAdmin)
	}
	if owner, ok := auth.OwnerFromContainerName(container); ok {
		return auth.AuthorizeTenant(ctx, owner)
	}
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return status.Error(codes.PermissionDenied, "not authorized for this container")
	}
	return nil
}
