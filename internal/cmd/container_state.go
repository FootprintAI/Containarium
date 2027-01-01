package cmd

import (
	"strings"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// parseContainerState normalizes either a daemon-emitted proto enum name
// (e.g. "CONTAINER_STATE_RUNNING") or a local Incus status string
// (e.g. "Running") into a typed pb.ContainerState.
func parseContainerState(raw string) pb.ContainerState {
	s := strings.ToUpper(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "CONTAINER_STATE_")
	if s == "" {
		return pb.ContainerState_CONTAINER_STATE_UNSPECIFIED
	}
	if val, ok := pb.ContainerState_value["CONTAINER_STATE_"+s]; ok {
		return pb.ContainerState(val)
	}
	return pb.ContainerState_CONTAINER_STATE_UNSPECIFIED
}

func isContainerRunning(raw string) bool {
	return parseContainerState(raw) == pb.ContainerState_CONTAINER_STATE_RUNNING
}

func isContainerStopped(raw string) bool {
	return parseContainerState(raw) == pb.ContainerState_CONTAINER_STATE_STOPPED
}
