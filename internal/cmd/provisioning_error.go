package cmd

import (
	"fmt"
	"io"
	"strings"

	"github.com/footprintai/containarium/pkg/core/incus"
)

// existsForForce reads the daemon's GetContainer answer for `create --force`:
// whether there is a box to delete first, and whether it is a failed create
// (ERROR). A failed create's instance can remain, so it is deleted too; but
// it may also be gone, and then the delete fails (see forceDeleteErr).
func existsForForce(info *incus.ContainerInfo, err error) (exists, failedCreate bool) {
	if err != nil || info == nil {
		return false, false
	}
	return true, strings.TrimPrefix(info.State, "CONTAINER_STATE_") == "ERROR"
}

// forceDeleteErr is the delete error that stops `create --force`. A failed
// create may have no instance left to delete, so its failed delete is noted
// on w and the replacement create goes ahead: if an instance does remain,
// that create says so.
func forceDeleteErr(w io.Writer, failedCreate bool, err error) error {
	if err == nil || !failedCreate {
		return err
	}
	_, _ = fmt.Fprintf(w, "The failed create left nothing the delete could remove (%s); creating the replacement.\n", escapeControl(err.Error()))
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
