package cmd

import (
	"strings"
	"testing"
)

// #4884: --force does not get past an unclear order (#4825), and the help says
// so, with the one case where the listed box is deleted after all.
func TestDeleteHelp_ForceRemovesNothingWhenOrderIsUnclear(t *testing.T) {
	const want = "When the daemon has no box of the user itself, " +
		"--force removes nothing when the order of two boxes is unclear: " +
		"another backend lists a box, a create of this user was sent to a different one, " +
		"and it cannot be told which is newer. The error names both backends, " +
		"and --force with --backend-id deletes the box on the one you name. " +
		"This no longer holds once the create's backend answers that the create left nothing."

	// The wrapping of the help text is not part of what it says.
	help := strings.Join(strings.Fields(deleteCmd.Long), " ")
	if !strings.Contains(help, want) {
		t.Errorf("delete help = %q, want it to say %q", help, want)
	}
}
