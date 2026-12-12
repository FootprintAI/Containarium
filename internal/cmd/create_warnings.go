package cmd

import (
	"fmt"
	"io"

	"github.com/footprintai/containarium/pkg/core/incus"
)

// printCreateWarnings tells the person who created a box which provisioning
// steps failed without failing the create (#4171).
func printCreateWarnings(w io.Writer, warnings []string) {
	if len(warnings) == 0 {
		return
	}
	fmt.Fprintf(w, "WARNING: the box was created, but %d provisioning step(s) failed:\n", len(warnings))
	// A warning carries a step's output from inside the box: escape control
	// characters, as get/info do, so it cannot drive the terminal.
	for _, s := range warnings {
		fmt.Fprintf(w, "  - %s\n", escapeControl(s))
	}
}

// printProvisioningWarnings shows, in get/info, the provisioning warnings the
// box kept from its create (#4200). Nothing when there are none. The lines
// carry a step's output from inside the box, so control characters are
// escaped before they reach the terminal.
func printProvisioningWarnings(w io.Writer, info *incus.ContainerInfo) {
	if len(info.ProvisioningWarnings) == 0 {
		return
	}
	_, _ = fmt.Fprintf(w, "Provisioning warnings: %d step(s) failed without failing the create:\n", len(info.ProvisioningWarnings))
	for _, s := range info.ProvisioningWarnings {
		_, _ = fmt.Fprintf(w, "  - %s\n", escapeControl(s))
	}
}
