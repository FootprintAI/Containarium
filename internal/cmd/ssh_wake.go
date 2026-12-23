//go:build !windows && !containarium_client

package cmd

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/footprintai/containarium/internal/boxwake"
)

// sshWakeTimeout bounds the start itself; the login wrapper then waits for
// the box to accept a session.
const sshWakeTimeout = 60 * time.Second

var sshWakeSocket string

var sshWakeCmd = &cobra.Command{
	Use:   "ssh-wake",
	Short: "Start your own stopped box (run by the SSH login wrapper on a backend host)",
	Long: `Ask the daemon on this host to start the calling login's stopped box.

The containarium-shell login wrapper runs this when you connect to a stopped
box. It needs no token and takes no box name: the daemon identifies the login
from the local socket and starts only that login's box (for a collaborator, the
box of the owner who added them).

A box on an operator hold is not started. If the daemon does not answer, the
command fails and the box stays stopped. To start any box as an operator, use
'containarium wake <box>'.`,
	Args: cobra.NoArgs,
	RunE: runSSHWake,
}

func init() {
	rootCmd.AddCommand(sshWakeCmd)
	sshWakeCmd.Flags().StringVar(&sshWakeSocket, "socket", boxwake.SocketPath, "the daemon's wake socket")
}

func runSSHWake(cmd *cobra.Command, _ []string) error {
	// main prints the error once; usage text means nothing to an SSH user.
	cmd.SilenceErrors, cmd.SilenceUsage = true, true
	ctx, cancel := context.WithTimeout(cmd.Context(), sshWakeTimeout)
	defer cancel()
	resp, err := boxwake.Wake(ctx, sshWakeSocket)
	if err != nil {
		return errors.New(boxwake.Explain(err))
	}
	if !resp.GetAlreadyRunning() {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Started %s\n", resp.GetContainerName())
	}
	return nil
}
