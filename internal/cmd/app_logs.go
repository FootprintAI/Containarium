package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
)

var (
	logsUsername  string
	logsTailLines int32
	logsFollow    bool
)

var appLogsCmd = &cobra.Command{
	Use:   "logs <app-name>",
	Short: "Get application logs",
	Long: `Display logs from a deployed application.

Examples:
  # View last 100 lines (default)
  containarium app logs myapp --http --server <url> --user alice

  # View last 500 lines
  containarium app logs myapp --tail 500 --http --server <url> --user alice

  # Follow logs in real-time (coming soon)
  containarium app logs myapp --follow --http --server <url> --user alice`,
	Args: cobra.ExactArgs(1),
	RunE: runAppLogs,
}

func init() {
	appCmd.AddCommand(appLogsCmd)

	appLogsCmd.Flags().StringVarP(&logsUsername, "user", "u", "", "Username (required)")
	appLogsCmd.Flags().Int32VarP(&logsTailLines, "tail", "t", 100, "Number of lines to show from the end")
	appLogsCmd.Flags().BoolVarP(&logsFollow, "follow", "f", false, "Follow log output (coming soon)")
}

func runAppLogs(cmd *cobra.Command, args []string) error {
	appName := args[0]

	if serverAddr == "" {
		return fmt.Errorf("--server is required")
	}

	if logsUsername == "" {
		return fmt.Errorf("--user is required")
	}

	apps, err := newAppClient()
	if err != nil {
		return fmt.Errorf("failed to connect to server: %w", err)
	}
	defer func() { _ = apps.Close() }()

	logs, err := apps.GetAppLogs(logsUsername, appName, logsTailLines)
	if err != nil {
		return fmt.Errorf("failed to get logs: %w", err)
	}

	for _, line := range logs {
		fmt.Println(line)
	}

	return nil
}
