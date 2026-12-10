package cmd

import (
	"fmt"
	"io"
)

// printCreateWarnings tells the person who created a box which provisioning
// steps failed without failing the create (#4171).
func printCreateWarnings(w io.Writer, warnings []string) {
	if len(warnings) == 0 {
		return
	}
	fmt.Fprintf(w, "WARNING: the box was created, but %d provisioning step(s) failed:\n", len(warnings))
	for _, s := range warnings {
		fmt.Fprintf(w, "  - %s\n", s)
	}
}
