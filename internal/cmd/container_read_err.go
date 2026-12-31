package cmd

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/footprintai/containarium/internal/client"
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
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "not found") || strings.Contains(msg, "does not exist")
}

func formatContainerReadErr(username string, err error) error {
	if isContainerNotFoundErr(err) {
		return fmt.Errorf("container %q not found: %w", username, err)
	}
	return fmt.Errorf("failed to get container %q: %w", username, err)
}
