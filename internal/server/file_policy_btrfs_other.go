//go:build !linux

package server

import (
	"errors"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// boxUnavailableReason needs Linux: there are no boxes to look at elsewhere.
func boxUnavailableReason(string, int64) (pb.FilePolicyBoxUnavailableReason, error) {
	return boxAvailable, errors.New("reading a box's file system needs Linux")
}
