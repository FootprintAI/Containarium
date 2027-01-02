package cmd

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/client"
	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// existsForForce reads the daemon's GetContainer answer for `create --force`:
// whether there is a box to delete first, and whether it is a failed create
// (ERROR). A failed create's instance can remain, so it is deleted like any
// other box.
func existsForForce(info *incus.ContainerInfo, err error) (exists, failedCreate bool) {
	if err != nil || info == nil {
		return false, false
	}
	return true, strings.TrimPrefix(info.State, "CONTAINER_STATE_") == "ERROR"
}

// forceDeleteBackend is the backend `create --force` names in its delete: the
// one the create is aimed at, when the box it read is there, since that box is
// the one in the create's way. Otherwise "": the daemon decides, and refuses
// when it cannot tell which box is meant (#4803).
func forceDeleteBackend(info *incus.ContainerInfo, target string) string {
	if info == nil || info.BackendID != target {
		return ""
	}
	return target
}

// forceReadErr stops `create --force` when the daemon answers the read with
// Unavailable (503 over REST): it cannot say whether the box exists, so a
// create could leave the old box beside a new one (#4852). Any other read
// error still means "no box": a daemon not yet upgraded answers a missing box
// with an internal error.
func forceReadErr(username string, err error) error {
	var rest *client.StatusError
	if status.Code(err) == codes.Unavailable ||
		(errors.As(err, &rest) && rest.Status == http.StatusServiceUnavailable) {
		return fmt.Errorf("cannot tell whether '%s' already has a box, so nothing was deleted or created: %w", username, err)
	}
	return nil
}

// boxClient is what deleteBoxLeftOnTarget needs of the HTTP and gRPC clients.
type boxClient interface {
	GetContainer(username string) (*incus.ContainerInfo, error)
	DeleteContainerOn(username, backendID string, force bool) (*pb.DeleteContainerResponse, error)
}

// leavesPeerBox reports whether the delete `create --force` has just sent can
// have left a box on target, the backend the create is aimed at. A create that
// failed on the daemon or still runs there is deleted without touching a box a
// peer has (#4793, #4806). deletedFrom is the backend that delete named.
func leavesPeerBox(failedCreate, inFlight bool, deletedFrom, target string) bool {
	return (failedCreate || inFlight) && target != "" && deletedFrom != target
}

// deleteBoxLeftOnTarget deletes the box username still has on target after an
// unfinished create was deleted: the peer would refuse the new create beside it
// (#4811). Only a box the daemon reports on target is deleted, and the delete
// names target, so a box on another or an unknown backend stays.
func deleteBoxLeftOnTarget(c boxClient, username, target string) error {
	info, err := c.GetContainer(username)
	if readErr := forceReadErr(username, err); readErr == nil {
		if exists, _ := existsForForce(info, err); !exists || info.BackendID != target {
			return nil
		}
		var resp *pb.DeleteContainerResponse
		resp, err = c.DeleteContainerOn(username, target, true)
		err = forceDeleteOutcome(username, false, resp, err)
	}
	if err != nil {
		return fmt.Errorf("the unfinished create of '%s' was deleted, but a box on backend %q could not be ruled out or removed, so nothing was created: %w", username, target, err)
	}
	return nil
}

// forceDeleteErr is the error that stops `create --force` when deleting the
// existing box failed, nil when the delete succeeded. A failed delete always
// stops the replacement create, a failed create's box included. A daemon
// deletes a failed create that left nothing (#4535), but an older one answers
// "not found" for it, which the CLI cannot tell from a remnant that could not
// be removed (#4250). For a failed create the
// error says so, and that a create without --force replaces a box that left
// nothing behind.
func forceDeleteErr(username string, failedCreate bool, err error) error {
	if err == nil {
		return nil
	}
	if failedCreate {
		return fmt.Errorf("failed to delete existing container: %w\n"+
			"The box is a failed create; it may have left nothing to delete. If 'containarium get %s' shows nothing is left, "+
			"run 'containarium create %s' without --force to replace it", err, username, username)
	}
	return fmt.Errorf("failed to delete existing container: %w", err)
}

// forceDeleteOutcome is forceDeleteErr, and also stops `create --force` when
// the delete left a newer create in place (#4794): a replacement would be a
// second create beside it.
func forceDeleteOutcome(username string, failedCreate bool, resp *pb.DeleteContainerResponse, err error) error {
	if err := forceDeleteErr(username, failedCreate, err); err != nil {
		return err
	}
	if resp.GetUnconfirmedCreateBackendId() != "" {
		return fmt.Errorf("nothing was created for '%s': %s", username, resp.GetMessage())
	}
	return nil
}

// printProvisioningError shows, in get, why the box's async create failed
// (#4250). Nothing for a box without a failure. The cause is the daemon's
// error text, which can quote a step's output: control characters are
// escaped before they reach the terminal.
func printProvisioningError(w io.Writer, info *incus.ContainerInfo) {
	if info.ProvisioningError == "" {
		return
	}
	_, _ = fmt.Fprintf(w, "Provisioning failed: %s\n", escapeControl(info.ProvisioningError))
}
