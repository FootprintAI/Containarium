package cmd

import (
	"github.com/footprintai/containarium/internal/client"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"github.com/spf13/cobra"
)

// appAPI is the subset of client methods the `app` subcommands use. Both the
// gRPC and HTTP clients satisfy it, so newAppClient picks a transport once.
type appAPI interface {
	DeployApp(username, appName string, sourceTarball []byte, port int32, envVars map[string]string, subdomain string) (*pb.App, *pb.DetectedLanguage, error)
	ListApps(username string, stateFilter pb.AppState) ([]*pb.App, int32, error)
	GetApp(username, appName string) (*pb.App, error)
	GetAppLogs(username, appName string, tailLines int32) ([]string, error)
	StopApp(username, appName string) (*pb.App, error)
	StartApp(username, appName string) (*pb.App, error)
	RestartApp(username, appName string) (*pb.App, error)
	DeleteApp(username, appName string, removeData bool) error
	Close() error
}

// newAppClient returns the client for the configured server: HTTP with the
// token under --http, else gRPC.
func newAppClient() (appAPI, error) {
	if httpMode {
		return client.NewHTTPClient(serverAddr, authToken)
	}
	return client.NewGRPCClient(serverAddr, certsDir, insecure)
}

// appCmd represents the app command
var appCmd = &cobra.Command{
	Use:   "app",
	Short: "Manage deployed applications",
	Long: `Manage deployed applications in Containarium.

Applications are deployed to user containers and are accessible via HTTPS subdomains.

Use --http with a token (--token, CONTAINARIUM_TOKEN or 'containarium login')
for the user or an admin. Without --http the commands connect over gRPC with a
client certificate, which carries no user or role, so the daemon refuses to act
for a user.

Examples:
  # Deploy an app from current directory
  containarium app deploy myapp --source . --http --server <url> --user alice

  # List all apps
  containarium app list --http --server <url> --user alice

  # Get app details
  containarium app get myapp --http --server <url> --user alice

  # View app logs
  containarium app logs myapp --http --server <url> --user alice

  # Stop/start/restart an app
  containarium app stop myapp --http --server <url> --user alice
  containarium app start myapp --http --server <url> --user alice
  containarium app restart myapp --http --server <url> --user alice

  # Delete an app
  containarium app delete myapp --http --server <url> --user alice`,
}

func init() {
	rootCmd.AddCommand(appCmd)
}
