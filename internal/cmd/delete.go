package cmd

import (
	"fmt"
	"strings"

	"github.com/footprintai/containarium/internal/client"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"github.com/spf13/cobra"
)

var (
	forceDelete     bool
	deleteBackendID string
)

// backendIDUsage describes --backend-id for `delete` and `box delete`.
const backendIDUsage = "Delete the box on this backend only (needs a daemon that supports it; an older one ignores it)"

var deleteCmd = &cobra.Command{
	Use:   "delete <username>",
	Short: "Delete a container",
	Long: `Delete a user's LXC container.

By default, the container must be stopped before deletion.
Use --force to delete a running container.

Examples:
  # Delete a stopped container
  containarium delete alice

  # Force delete a running container
  containarium delete bob --force

Against a daemon with peers: if a create of this user was sent to a backend that
gives no usable answer, and another backend lists an older box, the delete is
refused. --force removes that older box only, and prints what was left alone.

When the daemon has no box of the user itself, --force removes nothing when the
order of two boxes is unclear: another backend lists a box, a create of this user
was sent to a different one, and it cannot be told which is newer. The error names
both backends, and --force with --backend-id deletes the box on the one you name.
This no longer holds once the create's backend answers that the create left
nothing.

If the user has a box on more than one backend and the daemon cannot tell which
is meant, nothing is deleted, with or without --force, and the error names the
backends. The same holds for a box that remains after another one of the user was
deleted in the last 10 minutes, so that repeating a delete does not remove it.
--backend-id deletes the box on that backend and no other:
  containarium delete alice --backend-id backend-b`,
	Args:    cobra.ExactArgs(1),
	Aliases: []string{"rm", "remove"},
	RunE:    runDelete,
}

func init() {
	rootCmd.AddCommand(deleteCmd)

	deleteCmd.Flags().BoolVarP(&forceDelete, "force", "f", false, "Force delete even if container is running")
	deleteCmd.Flags().StringVar(&deleteBackendID, "backend-id", "", backendIDUsage)
}

func runDelete(cmd *cobra.Command, args []string) error {
	return deleteBoxOn(args[0], deleteBackendID, forceDelete)
}

// deleteBoxOn deletes the container for username, remote or local, and (local
// mode only) the jump-server account: the box on backendID only, or with "" the
// one the daemon takes to be meant (#4803). Shared by `delete` and `box delete`.
func deleteBoxOn(username, backendID string, force bool) error {
	if backendID != "" && serverAddr == "" {
		return fmt.Errorf("--backend-id requires --server: local mode has no other backend")
	}
	containerName := username + "-container"

	if verbose {
		fmt.Printf("Deleting container: %s\n", containerName)
		if force {
			fmt.Println("Force delete enabled")
		}
	}

	// Delete container - use remote or local mode
	var err error
	if httpMode && serverAddr != "" {
		// Remote mode via HTTP
		err = deleteRemoteHTTP(username, backendID, force)
	} else if serverAddr != "" {
		// Remote mode via gRPC
		err = deleteRemote(username, backendID, force)
	} else {
		// Local mode via Incus
		err = deleteLocal(username, force)
	}

	if err != nil {
		return fmt.Errorf("failed to delete container: %w", err)
	}

	fmt.Printf("✓ Container %s deleted successfully\n", containerName)

	// Delete jump server account (only in local mode)
	// This removes the proxy-only user account from the jump server
	if serverAddr == "" {
		deleteJumpServerAccountLocal(username, verbose)
	}

	return nil
}

// printDaemonNote shows the daemon's message when it says more than that the box
// was deleted: a forced delete left a newer create in place (#4794), or some
// backends were not checked (#4803). The plain reply is one sentence.
func printDaemonNote(resp *pb.DeleteContainerResponse) {
	if resp.GetUnconfirmedCreateBackendId() != "" || strings.Contains(resp.GetMessage(), ". ") {
		fmt.Println(resp.GetMessage())
	}
}

// deleteRemote deletes a container using remote gRPC server
func deleteRemote(username, backendID string, force bool) error {
	grpcClient, err := client.NewGRPCClient(serverAddr, certsDir, insecure)
	if err != nil {
		return err
	}
	defer func() { _ = grpcClient.Close() }()

	resp, err := grpcClient.DeleteContainerOn(username, backendID, force)
	printDaemonNote(resp)
	return err
}

// deleteRemoteHTTP deletes a container using remote HTTP API
func deleteRemoteHTTP(username, backendID string, force bool) error {
	httpClient, err := client.NewHTTPClient(serverAddr, authToken)
	if err != nil {
		return err
	}
	defer func() { _ = httpClient.Close() }()

	resp, err := httpClient.DeleteContainerOn(username, backendID, force)
	printDaemonNote(resp)
	return err
}
