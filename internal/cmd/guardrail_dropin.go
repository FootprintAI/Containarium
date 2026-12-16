package cmd

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/footprintai/containarium/internal/guardrail"
	"github.com/footprintai/containarium/internal/tracemode"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// `containarium guardrail dropin` — switch the daemon-installed guardrail
// hook drop-in per box and show coverage (#3762). The hook handler the
// drop-in runs is `containarium guardrail hook <event>`, a separate command.

var guardrailDropInJSON bool

// guardrailDropInAPI is the slice of the typed clients `dropin` uses.
type guardrailDropInAPI interface {
	SetGuardrailHook(username string, enabled bool) (*pb.GuardrailHookBoxCoverage, error)
	SetBoxTraceMode(username string, mode pb.BoxTraceMode) (*pb.GuardrailHookBoxCoverage, error)
	GetGuardrailHookCoverage(username string) (*pb.GuardrailHookBoxCoverage, error)
	ListGuardrailHookCoverage() ([]*pb.GuardrailHookBoxCoverage, error)
	RedactBoxText(req *pb.RedactBoxTextRequest) (*pb.RedactBoxTextResponse, error)
}

// newGuardrailDropInAPI builds the client from the global flags. A variable
// so tests can substitute a fake.
var newGuardrailDropInAPI = func() (guardrailDropInAPI, func(), error) {
	return dialGuardrailPolicyService()
}

var guardrailDropInCmd = &cobra.Command{
	Use:   "dropin",
	Short: "Install the guardrail hook into a box as a managed drop-in, and show coverage",
	Long: `The daemon can install the guardrail hook into a box as a root-owned
Claude Code managed-settings drop-in, which the box user's own settings
cannot switch off, together with a pinned copy of the hook binary. It then
checks every few minutes that both are still in place and that hooks fire.

Coverage is tamper-evident, not tamper-proof: a box user with sudo can
change things between two checks.`,
}

var guardrailDropInEnableCmd = &cobra.Command{
	Use:   "enable <box>",
	Short: "Switch the guardrail hook on for a box (admin)",
	Long: `Install the hook binary and the drop-in into the box, now if it is
running and at every later start. Running sessions pick the hooks up at
their next tool call.

Every hook blocks on failure. If the hook or its engine is broken, tools
in the box stop working until it is fixed or switched off with
'guardrail dropin disable'.

With no detection engine configured on the daemon (the default since
#3952), enable still installs the hooks, and once they run they deny every
tool call and refuse every prompt in the box: guardrails fail closed. A box
whose client is too old or whose hooks are not firing may be running
unguarded instead; 'guardrail dropin coverage' tells which
(NOT_COVERED_CLIENT_TOO_OLD, NOT_COVERED_HOOKS_NOT_FIRING, otherwise
NOT_COVERED_ENGINE_NOT_CONFIGURED). Enable prints a warning. Configure an
engine on the daemon (--guardrail-hook-engine-unit, --guardrail-hook-engine),
or switch the hook off again with 'guardrail dropin disable <box>'.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error { return runGuardrailDropInSet(cmd, args[0], true) },
}

var guardrailDropInDisableCmd = &cobra.Command{
	Use:   "disable <box>",
	Short: "Switch the guardrail hook off for a box and remove the drop-in (admin)",
	Long: `Remove the drop-in and the hook binary from the box. This is the
break-glass for a broken hook. On a stopped box the removal happens when
the box next starts.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error { return runGuardrailDropInSet(cmd, args[0], false) },
}

var (
	guardrailDropInTraceOneSession bool
	guardrailDropInTraceOff        bool
)

var guardrailDropInTraceCmd = &cobra.Command{
	Use:   "trace <box> (--one-session | --off)",
	Short: "Switch the agent task trace for a box (admin)",
	Long: `--one-session declares that the box runs one coding agent session at a
time and switches its trace on: the box's guardrail hooks record each prompt
(never its text) and each tool call, with session and prompt ids and masked
command text, and the daemon collects those rows. --off stops it.

The guardrail hook must be on for the box ('guardrail dropin enable').
Switching the hook off also switches the trace off.

The managed drop-in is not changed. The daemon keeps a root-owned file beside
the pinned hook binary, which the hook checks each time it runs, so running
sessions pick the change up at their next hook. A pinned hook binary too old
to know the file keeps working and records nothing.

Examples:
  containarium guardrail dropin trace alice --one-session
  containarium guardrail dropin trace alice --off`,
	Args: cobra.ExactArgs(1),
	RunE: runGuardrailDropInTrace,
}

func runGuardrailDropInTrace(cmd *cobra.Command, args []string) error {
	req, err := tracemode.BuildSetRequest(tracemode.SetInput{Box: args[0], OneSession: guardrailDropInTraceOneSession, Off: guardrailDropInTraceOff})
	if err != nil {
		return fmt.Errorf("%w (--one-session or --off)", err)
	}
	cmd.SilenceUsage = true
	api, done, err := newGuardrailDropInAPI()
	if err != nil {
		return err
	}
	defer done()
	box, err := api.SetBoxTraceMode(req.GetUsername(), req.GetMode())
	if err != nil {
		return err
	}
	return printGuardrailHookBoxes(cmd.OutOrStdout(), []*pb.GuardrailHookBoxCoverage{box})
}

var guardrailDropInCoverageCmd = &cobra.Command{
	Use:   "coverage [box]",
	Short: "Show guardrail hook coverage per box",
	Long: `With a box name, show that box's switch and last coverage check (the
box's own tenant or an admin). With none, list every box that has the hook
switched on (admin).

  COVERED                          drop-in and binary in place, hooks firing
  NOT_COVERED_FEATURE_OFF          the hook is switched off for the box
  NOT_COVERED_NOT_INSTALLED        the drop-in or hook binary is missing
  NOT_COVERED_CLIENT_TOO_OLD       Claude Code is older than the daemon's minimum
  NOT_COVERED_ENGINE_NOT_RUNNING   the engine service is not active, or the
                                   box user cannot open its socket
  NOT_COVERED_ENGINE_NOT_CONFIGURED  the daemon names no detection engine
                                   (guardrails not configured); hooks that
                                   run deny every tool call. Once the client
                                   is checked, TAMPERED, CLIENT_TOO_OLD and
                                   HOOKS_NOT_FIRING are reported first. Also
                                   shown, without a look inside, for a box
                                   that is stopped or not checked yet
  NOT_COVERED_HOOKS_NOT_FIRING     a long-running client has no hook stamp
  NOT_COVERED_TAMPERED             a file was changed, or another managed
                                   settings file sets disableAllHooks
  UNKNOWN                          the check failed; or, with an engine
                                   configured, not checked yet or box stopped

The CLIENT column shows the client version found ("-" when a client was
found but its version not read); "unlocated" for NOT_COVERED_HOOKS_NOT_FIRING
when the client lookup found no client but a client process is running;
"none" when the check reached the client step and found no client for the
box user; "not checked" when the client was not looked at (never checked,
box stopped, or the check stopped before the client step, as far as the
reported coverage shows).

Examples:
  containarium guardrail dropin coverage --server <host>:50051
  containarium guardrail dropin coverage alice --json`,
	Args: cobra.MaximumNArgs(1),
	RunE: runGuardrailDropInCoverage,
}

// `guardrail dropin redact` (#3969): `guardrail redact` for a caller that is
// not in the box. The daemon runs the redaction in the box, with the engine
// the box's hooks use (docs/architecture/guardrail.md, "Redaction through
// the daemon").
var guardrailDropInRedactCmd = &cobra.Command{
	Use:   "redact <box> [file]",
	Short: "Redact text with a box's guardrail engine, through the daemon",
	Long: `Read text from [file] or stdin, send it to the daemon, and write it to
stdout with every finding replaced by a placeholder such as [PHONE_US#1].
The daemon runs the redaction inside the box, with the engine and rules
version the box's guardrail hook uses, so the hook finds nothing left in the
result. The box's guardrail hook must be switched on ('guardrail dropin
enable'). The box's own tenant or an admin.

--kind chooses the kinds to strip (default pii,secret). --block names kinds
that refuse the whole text instead: on such a finding nothing is written to
stdout and the exit status is 3. stderr names kinds, types and counts,
never a value; with --json it is a GuardrailRedactBlocked.

Fails closed: if the box is stopped, has no engine, or its engine cannot be
reached or fails, nothing is written to stdout and the exit status is 1.
The input is never passed through unchanged. The daemon does not log or
store the text.

--json writes the RedactBoxTextResponse: the text, per-kind and type
counts, and the engine id and version.

Examples:
  containarium guardrail dropin redact alice < prompt.txt
  containarium guardrail dropin redact alice notes.txt --block secret --json`,
	Args: cobra.RangeArgs(1, 2),
	RunE: runGuardrailDropInRedact,
}

var (
	guardrailDropInRedactKinds []string
	guardrailDropInRedactBlock []string
)

func init() {
	guardrailCmd.AddCommand(guardrailDropInCmd)
	guardrailDropInCmd.AddCommand(guardrailDropInEnableCmd, guardrailDropInDisableCmd, guardrailDropInCoverageCmd, guardrailDropInRedactCmd, guardrailDropInTraceCmd)
	guardrailDropInTraceCmd.Flags().BoolVar(&guardrailDropInTraceOneSession, "one-session", false, "The box runs one coding agent session at a time: record its hooks for the agent task trace")
	guardrailDropInTraceCmd.Flags().BoolVar(&guardrailDropInTraceOff, "off", false, "Stop recording")
	guardrailDropInCmd.PersistentFlags().BoolVar(&guardrailDropInJSON, "json", false, "Print the response as JSON")
	f := guardrailDropInRedactCmd.Flags()
	f.StringSliceVar(&guardrailDropInRedactKinds, "kind", nil, "Kinds to strip: pii, secret. Empty = pii,secret minus any --block kind")
	f.StringSliceVar(&guardrailDropInRedactBlock, "block", nil, "Kinds that refuse the whole text (exit 3, nothing on stdout): pii, secret")
}

func runGuardrailDropInRedact(cmd *cobra.Command, args []string) error {
	cmd.SilenceUsage = true
	redactKinds, err := parseGuardrailKinds("kind", guardrailDropInRedactKinds)
	if err != nil {
		return err
	}
	blockKinds, err := parseGuardrailKinds("block", guardrailDropInRedactBlock)
	if err != nil {
		return err
	}
	api, done, err := newGuardrailDropInAPI()
	if err != nil {
		return err
	}
	defer done()
	text, err := readRedactInput(cmd, args[1:])
	if err != nil {
		return err
	}
	resp, err := api.RedactBoxText(&pb.RedactBoxTextRequest{Username: args[0], Text: text, RedactKinds: redactKinds, BlockKinds: blockKinds})
	if err != nil {
		return err
	}
	switch r := resp.GetResult().(type) {
	case *pb.RedactBoxTextResponse_Refused:
		sentence := "guardrail dropin redact: refused, the text has a finding of a blocked kind (" + guardrail.DescribeRedactCounts(r.Refused.GetBlocked()) + "); no text returned"
		writeRedactRefusal(cmd.ErrOrStderr(), escapeControl(sentence), r.Refused, guardrailDropInJSON)
		guardrailRedactExit(guardrailRedactBlockedExit)
		return nil
	case *pb.RedactBoxTextResponse_Redacted:
		out := []byte(r.Redacted.GetText())
		if guardrailDropInJSON {
			b, err := protojson.MarshalOptions{Multiline: true}.Marshal(resp)
			if err != nil {
				return err
			}
			out = append(b, '\n')
		}
		_, err = cmd.OutOrStdout().Write(out)
		return err
	}
	return errors.New("guardrail dropin redact: the daemon's answer holds neither redacted text nor a refusal; no text written")
}

func runGuardrailDropInSet(cmd *cobra.Command, username string, enabled bool) error {
	api, done, err := newGuardrailDropInAPI()
	if err != nil {
		return err
	}
	defer done()
	box, err := api.SetGuardrailHook(username, enabled)
	if err != nil {
		return err
	}
	if enabled && box.GetEngineNotConfigured() {
		effect := "Once the hooks are installed in %s (now if it is running, otherwise when it next starts), each hook that runs denies the tool call or refuses the prompt there, until an engine is configured."
		if box.GetCoverage() == pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_CLIENT_TOO_OLD {
			effect = "The client in %s is older than the minimum, so its hooks may not run at all; once it is upgraded, each hook that runs denies the tool call or refuses the prompt there, until an engine is configured."
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "WARNING: guardrails are not configured on the daemon (no detection engine). "+effect+" To undo: containarium guardrail dropin disable %s\n", username, username)
	}
	return printGuardrailHookBoxes(cmd.OutOrStdout(), []*pb.GuardrailHookBoxCoverage{box})
}

func runGuardrailDropInCoverage(cmd *cobra.Command, args []string) error {
	api, done, err := newGuardrailDropInAPI()
	if err != nil {
		return err
	}
	defer done()
	var boxes []*pb.GuardrailHookBoxCoverage
	if len(args) == 1 {
		box, err := api.GetGuardrailHookCoverage(args[0])
		if err != nil {
			return err
		}
		boxes = []*pb.GuardrailHookBoxCoverage{box}
	} else if boxes, err = api.ListGuardrailHookCoverage(); err != nil {
		return err
	}
	if len(boxes) == 0 && !guardrailDropInJSON {
		_, err := fmt.Fprintln(cmd.OutOrStdout(), "No box has the guardrail hook switched on.")
		return err
	}
	return printGuardrailHookBoxes(cmd.OutOrStdout(), boxes)
}

// clientStepRan: a checked result with this coverage got past the
// daemon's client step, so client_installed false means no client.
func clientStepRan(c pb.GuardrailHookCoverage) bool {
	switch c {
	case pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_COVERED,
		pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_ENGINE_NOT_RUNNING,
		pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_ENGINE_NOT_CONFIGURED,
		pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_HOOKS_NOT_FIRING:
		return true
	}
	return false
}

func printGuardrailHookBoxes(w io.Writer, boxes []*pb.GuardrailHookBoxCoverage) error {
	if guardrailDropInJSON {
		b, err := protojson.MarshalOptions{Multiline: true}.Marshal(&pb.ListGuardrailHookCoverageResponse{Boxes: boxes})
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(w, string(b))
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "BOX\tSWITCH\tTRACE\tCOVERAGE\tCLIENT\tCHECKED\tDETAIL")
	for _, b := range boxes {
		sw, checked, version, traceMode := "off", "-", b.GetClientVersion(), "off"
		if b.GetTraceMode() == pb.BoxTraceMode_BOX_TRACE_MODE_ONE_SESSION {
			traceMode = "one-session"
		}
		if b.GetEnabled() {
			sw = "on"
		}
		if ts := b.GetCheckedAt(); ts != nil {
			checked = ts.AsTime().UTC().Format(time.RFC3339)
		}
		switch {
		case version != "":
		case b.GetClientInstalled():
			version = "-" // found, version not read
		case b.GetCheckedAt() != nil && b.GetCoverage() == pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_HOOKS_NOT_FIRING:
			// The lookup found no client, but the detail names a running
			// client process: a client the lookup does not locate.
			version = "unlocated"
		case b.GetCheckedAt() != nil && clientStepRan(b.GetCoverage()):
			version = "none"
		default:
			version = "not checked"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", escapeControl(b.GetUsername()), sw, traceMode,
			strings.TrimPrefix(b.GetCoverage().String(), "GUARDRAIL_HOOK_COVERAGE_"), escapeControl(version), checked, escapeControl(b.GetDetail()))
	}
	return tw.Flush()
}
