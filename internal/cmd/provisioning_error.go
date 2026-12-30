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

// deletePeerBoxLeftByFailedCreate removes a box a peer still lists after
// `create --force` deleted a failed create. That delete clears the local
// failure and leaves the peer's box, and a create aimed at the peer is then
// refused while the box remains.
func deletePeerBoxLeftByFailedCreate(username string) error {
	var (
		info *incus.ContainerInfo
		err  error
	)
	if httpMode && serverAddr != "" {
		httpClient, clientErr := client.NewHTTPClient(serverAddr, authToken)
		if clientErr != nil {
			return fmt.Errorf("failed to create HTTP client: %w", clientErr)
		}
		defer func() { _ = httpClient.Close() }()
		info, err = httpClient.GetContainer(username)
		exists, failedCreate := existsForForce(info, err)
		if !exists {
			return nil
		}
		if info.BackendID != "" && info.BackendID != createBackendID {
			return nil
		}
		return forceDeleteErr(username, failedCreate, httpClient.DeleteContainer(username, true))
	}
	grpcClient, clientErr := client.NewGRPCClient(serverAddr, certsDir, insecure)
	if clientErr != nil {
		return fmt.Errorf("failed to connect to remote server: %w", clientErr)
	}
	defer func() { _ = grpcClient.Close() }()
	info, err = grpcClient.GetContainer(username)
	exists, failedCreate := existsForForce(info, err)
	if !exists {
		return nil
	}
	if info.BackendID != "" && info.BackendID != createBackendID {
		return nil
	}
	return forceDeleteErr(username, failedCreate, grpcClient.DeleteContainer(username, true))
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
