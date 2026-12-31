package cmd

import (
	"fmt"

	"github.com/footprintai/containarium/internal/client"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"github.com/spf13/cobra"
)

var (
	forceDelete bool
)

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
refused. --force removes that older box only, and prints what was left alone.`,
	Args:    cobra.ExactArgs(1),
	Aliases: []string{"rm", "remove"},
	RunE:    runDelete,
}

func init() {
	rootCmd.AddCommand(deleteCmd)

	deleteCmd.Flags().BoolVarP(&forceDelete, "force", "f", false, "Force delete even if container is running")
}

func runDelete(cmd *cobra.Command, args []string) error {
	return deleteBox(args[0], forceDelete)
}

// deleteBox deletes the container for username, remote or local, and (local
// mode only) the jump-server account. Shared by `delete` and `box delete`.
func deleteBox(username string, force bool) error {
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
		err = deleteRemoteHTTP(username, force)
	} else if serverAddr != "" {
		// Remote mode via gRPC
		err = deleteRemote(username, force)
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

// printLeftCreate shows the daemon's message when a forced delete removed an
// older box and left a newer create in place (#4794).
func printLeftCreate(resp *pb.DeleteContainerResponse) {
	if resp.GetUnconfirmedCreateBackendId() != "" {
		fmt.Println(resp.GetMessage())
	}
}

// deleteRemote deletes a container using remote gRPC server
func deleteRemote(username string, force bool) error {
	grpcClient, err := client.NewGRPCClient(serverAddr, certsDir, insecure)
	if err != nil {
		return err
	}
	defer func() { _ = grpcClient.Close() }()

	resp, err := grpcClient.DeleteContainerWithResponse(username, force)
	printLeftCreate(resp)
	return err
}

// deleteRemoteHTTP deletes a container using remote HTTP API
func deleteRemoteHTTP(username string, force bool) error {
	httpClient, err := client.NewHTTPClient(serverAddr, authToken)
	if err != nil {
		return err
	}
	defer func() { _ = httpClient.Close() }()

	resp, err := httpClient.DeleteContainerWithResponse(username, force)
	printLeftCreate(resp)
	return err
}
