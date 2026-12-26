// `containarium security sentry status` — the background threat-detection
// engine's on/off state and per-rule health (#1640). CLI-first per the repo
// convention; the MCP tool (internal/mcp/security.go) wraps the same
// GetSentryStatus REST call.
package cmd

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

var securityCmd = &cobra.Command{
	Use:   "security",
	Short: "Continuous threat-detection sentry (background security engine)",
}

var securitySentryCmd = &cobra.Command{
	Use:   "sentry",
	Short: "Threat-detection sentry engine controls",
}

var sentryStatusJSONOut bool

var securitySentryStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show the threat-detection sentry's on/off state and per-rule health",
	Long: `Show whether the background threat-detection engine (#1640) is running,
and if not, why: DISABLED (CONTAINARIUM_THREAT_SENTRY unset), UNAVAILABLE
(no eBPF object loaded, or no audit store), DEGRADED (running without
Postgres persistence for findings, or the process responder cannot apply
THROTTLE/FREEZE (responses disabled); see Reason), or OK.`,
	Args: cobra.NoArgs,
	RunE: runSecuritySentryStatus,
}

// sentryStatusEnvelope mirrors GetSentryStatusResponse's grpc-gateway JSON
// shape (protojson default: camelCase, enums as their string names).
type sentryStatusEnvelope struct {
	State         string `json:"state"`
	Reason        string `json:"reason"`
	CPUSampler    string `json:"cpuSampler"`
	ExecTelemetry string `json:"execTelemetry"`
	// ExecEventsLost is an int64 on the wire, which protojson renders as a
	// JSON string; json.Number accepts either spelling.
	ExecEventsLost json.Number `json:"execEventsLost"`
	// ExecHashesDropped (#2768) is an int64 too.
	ExecHashesDropped json.Number `json:"execHashesDropped"`
	// FileOpenTelemetry / FileOpenEventsLost (#3916), like the exec pair.
	FileOpenTelemetry  string      `json:"fileOpenTelemetry"`
	FileOpenEventsLost json.Number `json:"fileOpenEventsLost"`
	// The workspace watch's loss counts (#4377).
	WorkspaceOpenEventsLost      json.Number `json:"workspaceOpenEventsLost"`
	WorkspaceOpenPathsUnresolved json.Number `json:"workspaceOpenPathsUnresolved"`
	// FilePolicy (#4014): "ok" or "unavailable (<reason>)".
	FilePolicy         string                    `json:"filePolicy"`
	FilePolicyCounters *sentryFilePolicyCounters `json:"filePolicyCounters"`
	// FilePolicyHookPath (#4008) is the proto enum name.
	FilePolicyHookPath string `json:"filePolicyHookPath"`
	// FilePolicyUnavailableBoxes (#4144): boxes an "ok" file policy does not cover.
	FilePolicyUnavailableBoxes []sentryFilePolicyUnavailableBox `json:"filePolicyUnavailableBoxes"`
	Rules                      []sentryRuleStatus               `json:"rules"`
}

type sentryFilePolicyUnavailableBox struct {
	Container string `json:"container"`
	Reason    string `json:"reason"` // the proto enum name
}

// describe renders the reason and what follows from it; a reason this client
// does not know is shown as sent, with no claim about what is refused.
func (b sentryFilePolicyUnavailableBox) describe() string {
	if b.Reason == pb.FilePolicyBoxUnavailableReason_FILE_POLICY_BOX_UNAVAILABLE_REASON_BTRFS.String() {
		return "(its root file system is btrfs): the deny list refuses nothing there; an armed exec allow list stays armed and is expected to refuse every program (not yet checked on a real btrfs pool)"
	}
	return "(" + b.Reason + ")"
}

// sentryFilePolicyCounters are int64 on the wire, which protojson renders as
// strings.
type sentryFilePolicyCounters struct {
	Decisions  json.Number `json:"decisions"`
	Emitted    json.Number `json:"emitted"`
	Suppressed json.Number `json:"suppressed"`
	RingFull   json.Number `json:"ringFull"`
	Allowed    json.Number `json:"allowed"`
}

type sentryRuleStatus struct {
	Rule        string `json:"rule"`
	Healthy     bool   `json:"healthy"`
	LastError   string `json:"lastError"`
	LastErrorAt string `json:"lastErrorAt"`
}

func runSecuritySentryStatus(cmd *cobra.Command, args []string) error {
	if serverAddr == "" {
		return errServerRequired()
	}
	var out sentryStatusEnvelope
	url := strings.TrimSuffix(serverAddr, "/") + "/v1/security/sentry/status"
	if err := getJSON(url, &out); err != nil {
		return err
	}
	if sentryStatusJSONOut {
		return printJSON(out)
	}
	printSentryStatus(cmd.OutOrStdout(), out)
	return nil
}

func printSentryStatus(w interface{ Write([]byte) (int, error) }, out sentryStatusEnvelope) {
	state := strings.TrimPrefix(out.State, "SENTRY_STATE_")
	if state == "" {
		state = "UNSPECIFIED"
	}
	fmt.Fprintf(w, "Sentry: %s\n", state)
	if out.Reason != "" {
		fmt.Fprintf(w, "Reason: %s\n", out.Reason)
	}
	if out.CPUSampler != "" {
		fmt.Fprintf(w, "cpu-sampler: %s\n", out.CPUSampler)
	}
	if out.ExecTelemetry != "" {
		fmt.Fprintf(w, "exec-telemetry: %s\n", out.ExecTelemetry)
		if lost := out.ExecEventsLost.String(); lost != "" && lost != "0" {
			fmt.Fprintf(w, "exec-events-lost: %s\n", lost)
		}
	}
	if out.FileOpenTelemetry != "" {
		fmt.Fprintf(w, "file-open-telemetry: %s\n", out.FileOpenTelemetry)
		if lost := out.FileOpenEventsLost.String(); lost != "" && lost != "0" {
			fmt.Fprintf(w, "file-open-events-lost: %s\n", lost)
		}
		if lost := out.WorkspaceOpenEventsLost.String(); lost != "" && lost != "0" {
			fmt.Fprintf(w, "workspace-open-events-lost: %s\n", lost)
		}
		if n := out.WorkspaceOpenPathsUnresolved.String(); n != "" && n != "0" {
			fmt.Fprintf(w, "workspace-open-paths-unresolved: %s\n", n)
		}
	}
	if out.FilePolicy != "" {
		fmt.Fprintf(w, "file-policy: %s\n", out.FilePolicy)
		for _, b := range out.FilePolicyUnavailableBoxes {
			fmt.Fprintf(w, "file-policy: unavailable for %s %s\n", b.Container, b.describe())
		}
		switch out.FilePolicyHookPath {
		case "FILE_POLICY_HOOK_PATH_FMOD_RET":
			fmt.Fprintln(w, "file-policy-hook: fmod_ret")
		case "FILE_POLICY_HOOK_PATH_BPF_LSM":
			fmt.Fprintln(w, "file-policy-hook: bpf-lsm")
		}
		if c := out.FilePolicyCounters; c != nil {
			if full := c.RingFull.String(); full != "" && full != "0" {
				fmt.Fprintf(w, "file-policy-ring-full: %s\n", full)
			}
		}
	}
	if dropped := out.ExecHashesDropped.String(); dropped != "" && dropped != "0" {
		fmt.Fprintf(w, "exec-hashes-dropped: %s (sha256 entries can miss these execs)\n", dropped)
	}
	if len(out.Rules) == 0 {
		return
	}
	fmt.Fprintf(w, "\n%-32s %-8s %s\n", "RULE", "HEALTHY", "LAST ERROR")
	for _, r := range out.Rules {
		rule := strings.TrimPrefix(r.Rule, "THREAT_RULE_ID_")
		lastErr := r.LastError
		if lastErr == "" {
			lastErr = "-"
		}
		fmt.Fprintf(w, "%-32s %-8v %s\n", rule, r.Healthy, lastErr)
	}
}

func init() {
	securitySentryStatusCmd.Flags().BoolVar(&sentryStatusJSONOut, "json", false, "Output raw JSON")
	securitySentryCmd.AddCommand(securitySentryStatusCmd)
	securityCmd.AddCommand(securitySentryCmd)
	rootCmd.AddCommand(securityCmd)
}
