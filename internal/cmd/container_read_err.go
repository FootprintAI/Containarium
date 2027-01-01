package cmd

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/footprintai/containarium/internal/client"
	"github.com/footprintai/containarium/pkg/core/incus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func isContainerNotFoundErr(err error) bool {
	if status.Code(err) == codes.NotFound {
		return true
	}
	var rest *client.StatusError
	if errors.As(err, &rest) {
		return rest.Status == http.StatusNotFound
	}
	return incus.IsNotFound(err)
}

func formatContainerReadErr(username string, err error) error {
	if isContainerNotFoundErr(err) {
		return fmt.Errorf("container %q not found: %w", username, err)
	}
	return fmt.Errorf("cannot read container %q: %w", username, err)
}
