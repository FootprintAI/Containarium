package cmd

import (
	"fmt"
	"io"
	"strings"

	"github.com/footprintai/containarium/pkg/core/incus"
)

// existsForForce reports whether `create --force` has a box to delete first,
// from the daemon's GetContainer answer. A box whose create failed (ERROR)
// has no instance left, and deleting it fails, which would stop the
// replacement create; the new create takes its place instead.
func existsForForce(info *incus.ContainerInfo, err error) bool {
	if err != nil || info == nil {
		return false
	}
	return strings.TrimPrefix(info.State, "CONTAINER_STATE_") != "ERROR"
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
