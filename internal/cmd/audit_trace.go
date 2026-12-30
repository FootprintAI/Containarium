// `containarium audit trace <box> --session <id> [--prompt <id>]` — read one
// agent session's task trace back from the daemon (#4384). CLI-first: the
// platform MCP tool wraps the same internal/tracereport functions.
package cmd

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/footprintai/containarium/internal/client"
	"github.com/footprintai/containarium/internal/tracereport"
)

var (
	auditTraceSession string
	auditTracePrompt  string
	auditTraceMax     int
	auditTraceJSON    bool
)

// newTraceQuerier builds the typed client from the global flags. A variable
// so tests can substitute a fake.
var newTraceQuerier = func() (tracereport.Querier, func(), error) {
	if serverAddr == "" {
		return nil, nil, errServerRequired()
	}
	if httpMode {
		h, err := client.NewHTTPClient(serverAddr, authToken)
		if err != nil {
			return nil, nil, err
		}
		return h, func() { _ = h.Close() }, nil
	}
	g, err := client.NewGRPCClient(serverAddr, certsDir, insecure)
	if err != nil {
		return nil, nil, err
	}
	return g, func() { _ = g.Close() }, nil
}

var auditTraceCmd = &cobra.Command{
	Use:   "trace <box> --session <id> [--prompt <id>]",
	Short: "Show one agent session's task trace: tool calls, file opens, execs and flows in time order",
	Long: `Read the agent task trace of one coding agent session on a box, oldest
first: the prompts and tool calls the guardrail hook recorded, and the file
opens, process starts and network flows observed for the session.

Each event shows its source, how strongly it is tied to the session and
prompt (ATTRIBUTION), and who vouches for its ids (IDENTITY; box_reported ids
come from inside the box and can be forged by a box user with sudo). A
process the agent started with no Bash tool call before it in its prompt is
flagged no-tool-call. A prompt this session did not receive, because claude
refused the session id as already in use, is flagged session-refused.

The Coverage section is always printed. It says which events are marked
incomplete, shortened (truncated), or not tied to the agent, and what the
trace cannot contain: records with no session (such as workspace file opens
in a box not in one-session mode) are not shown, and network flows are not
recorded as trace events yet.

Command arguments, paths and process names are masked by the daemon when
they are stored, and masked again here. A prompt's text and file contents
are never recorded.

Needs audit:read and access to the box.`,
	Example: `  containarium audit trace alice-container --session 7f3c...
  containarium audit trace alice-container --session 7f3c... --prompt 91ab...
  containarium audit trace alice-container --session 7f3c... --json`,
	Args: cobra.ExactArgs(1),
	RunE: runAuditTrace,
}

func runAuditTrace(cmd *cobra.Command, args []string) error {
	if auditTraceSession == "" {
		return errors.New("--session is required: a trace is read one session at a time")
	}
	cmd.SilenceUsage = true
	q, done, err := newTraceQuerier()
	if err != nil {
		return err
	}
	defer done()
	r, err := tracereport.Fetch(q, tracereport.Query{
		Container: args[0], Session: auditTraceSession, Prompt: auditTracePrompt, Max: auditTraceMax,
	})
	if err != nil {
		return err
	}
	if auditTraceJSON {
		b, err := tracereport.JSON(r)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(cmd.OutOrStdout(), string(b))
		return err
	}
	return tracereport.Render(cmd.OutOrStdout(), r)
}

func init() {
	auditTraceCmd.Flags().StringVar(&auditTraceSession, "session", "", "The agent session id (required)")
	auditTraceCmd.Flags().StringVar(&auditTracePrompt, "prompt", "", "Only this prompt's events")
	auditTraceCmd.Flags().IntVar(&auditTraceMax, "max", 0, fmt.Sprintf("Read at most this many events (default %d)", tracereport.DefaultMax))
	auditTraceCmd.Flags().BoolVar(&auditTraceJSON, "json", false, "Output JSON: each event, its marks and the coverage")
	auditCmd.AddCommand(auditTraceCmd)
}
