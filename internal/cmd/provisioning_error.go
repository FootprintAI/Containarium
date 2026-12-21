package cmd

import (
	"fmt"
	"io"

	"github.com/footprintai/containarium/pkg/core/incus"
)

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
