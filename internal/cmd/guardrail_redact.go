package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/footprintai/containarium/internal/guardrail"
	"github.com/footprintai/containarium/internal/guardrailhook"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// `containarium guardrail redact` (#3948): text in, redacted text out, for a
// caller that assembles text itself. The same code serves
// GuardrailRedactService in `guardrail engine serve`; this command runs it
// in-process, against the engine named by --engine. There is no default
// engine (docs/architecture/guardrail.md, "Text redaction").
var guardrailRedactCmd = &cobra.Command{
	Use:   "redact [file]",
	Short: "Write text with every finding replaced by a one-way placeholder",
	Long: `Read text from [file] or stdin and write it to stdout with every finding
replaced by a placeholder such as [PHONE_US#1]: the engine's type name and a
number, one per distinct value of that type in this call: the smallest
numbers no placeholder of that type in the text already uses. Placeholders
are one-way:
nothing is kept that maps them back. Text with no findings is written back
byte for byte, and redacting redacted text changes nothing.

--kind chooses the kinds to strip (default pii,secret). --block names kinds
that refuse the whole text instead: on such a finding nothing is written to
stdout and the exit status is 3. The message on stderr names kinds, types
and counts, never a value.

Fails closed: if the engine cannot be reached, cannot fully scan the text,
or still finds something after redaction, nothing is written to stdout and
the exit status is 1. The input is never passed through unchanged.

--session <id> numbers across calls: within one session the same personal
data value gets the same placeholder in every call, and a new value the
next number of its type. Only personal data is redacted in a session
(--kind pii is the only redact kind it takes), and secrets are always
refused (exit 3), whatever --block says. The session keeps a random key and
a table of keyed digests of the values it numbered, never a value, 0600 in
--state-dir; secrets never reach it. A digest beside its key can be
brute-forced for a short value such as a name, so this keeps more than the
command without --session, which keeps nothing. State not used for 24 hours
is removed. Without --session nothing is kept and nothing changes.

--json writes a GuardrailRedactResponse instead: the text, per-kind and
type counts, the engine id and version, and the kinds scanned. With --json a
refusal writes its counts to stderr as one line of JSON, a
GuardrailRedactBlocked; stdout stays empty and the exit status stays 3.

Detection is done by the GuardrailEngineService named by --engine, which
must be on this machine: a unix socket or a loopback address, as for
'guardrail hook'. --engine is required; there is no default engine.

Examples:
  containarium guardrail redact --engine /run/guardrail/engine.sock < prompt.txt
  containarium guardrail redact notes.txt --engine /run/guardrail/engine.sock
  containarium guardrail redact --engine 127.0.0.1:9090 --block secret --json < prompt.txt
  containarium guardrail redact --engine /run/guardrail/engine.sock --session "$SESSION_ID" --kind pii --block secret < prompt.txt`,
	Args: cobra.MaximumNArgs(1),
	// Replaces the root command's hook, which resolves a server address and
	// reads the platform credentials file. This command talks to no server.
	PersistentPreRunE: func(*cobra.Command, []string) error { return nil },
	RunE:              runGuardrailRedact,
}

var (
	guardrailRedactEngine  string
	guardrailRedactKinds   []string
	guardrailRedactBlock   []string
	guardrailRedactJSON    bool
	guardrailRedactTimeout time.Duration
	guardrailRedactSession string
	// guardrailRedactStateDir is where a session's state lives; "" is the
	// hook's default state directory.
	guardrailRedactStateDir string
)

// guardrailRedactBlockedExit is the exit status of a refusal: distinct from
// 1, which is every failure to redact.
const guardrailRedactBlockedExit = guardrail.RedactBlockedExit

// guardrailRedactExit is os.Exit, replaceable in tests.
var guardrailRedactExit = os.Exit

func init() {
	guardrailCmd.AddCommand(guardrailRedactCmd)
	f := guardrailRedactCmd.Flags()
	f.StringVar(&guardrailRedactEngine, "engine", "", "GuardrailEngineService on this machine (required): a unix socket path, unix://<path>, or a loopback host:port")
	f.StringSliceVar(&guardrailRedactKinds, "kind", nil, "Kinds to strip: pii, secret. Empty = pii,secret minus any --block kind")
	f.StringSliceVar(&guardrailRedactBlock, "block", nil, "Kinds that refuse the whole text (exit 3, nothing on stdout): pii, secret")
	f.BoolVar(&guardrailRedactJSON, "json", false, "Write a GuardrailRedactResponse as JSON instead of the bare text")
	f.DurationVar(&guardrailRedactTimeout, "timeout", 30*time.Second, "Deadline for the whole redaction, engine scans included")
	f.StringVar(&guardrailRedactSession, "session", "", "Keep placeholder numbers across calls with this session id: the same personal-data value gets the same placeholder. Secrets are always refused in a session")
	f.StringVar(&guardrailRedactStateDir, "state-dir", "", "Where --session keeps its state (default $XDG_STATE_HOME/containarium-guardrail, else ~/.local/state/containarium-guardrail, as for 'guardrail hook')")
}

func runGuardrailRedact(cmd *cobra.Command, args []string) error {
	cmd.SilenceUsage = true
	redactKinds, err := parseGuardrailKinds("kind", guardrailRedactKinds)
	if err != nil {
		return err
	}
	blockKinds, err := parseGuardrailKinds("block", guardrailRedactBlock)
	if err != nil {
		return err
	}
	sessionSet := cmd.Flags().Changed("session")
	if !sessionSet && cmd.Flags().Changed("state-dir") {
		return errors.New("guardrail redact: --state-dir is only used with --session")
	}
	stateDir := guardrailRedactStateDir
	if sessionSet && stateDir == "" {
		if stateDir, err = guardrailhook.DefaultStateDir(); err != nil {
			return err
		}
	}
	engine, closeEngine, err := guardrailRedactEngineFor()
	if err != nil {
		return err
	}
	defer closeEngine()
	text, err := readRedactInput(cmd, args)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(cmd.Context(), guardrailRedactTimeout)
	defer cancel()
	req := &pb.GuardrailRedactRequest{
		Text:        text,
		RedactKinds: redactKinds,
		BlockKinds:  blockKinds,
	}
	var resp *pb.GuardrailRedactResponse
	if sessionSet {
		resp, err = guardrail.RedactTextInSession(ctx, engine, req, stateDir, guardrailRedactSession)
	} else {
		resp, err = guardrail.RedactText(ctx, engine, req)
	}
	if detail, blocked := guardrail.BlockedDetail(err); blocked {
		writeRedactRefusal(cmd.ErrOrStderr(), "guardrail redact: "+err.Error(), detail, guardrailRedactJSON)
		guardrailRedactExit(guardrailRedactBlockedExit)
		return nil
	}
	if err != nil {
		return fmt.Errorf("guardrail redact: %w", err)
	}

	out := []byte(resp.GetText())
	if guardrailRedactJSON {
		b, err := protojson.MarshalOptions{Multiline: true}.Marshal(resp)
		if err != nil {
			return err
		}
		out = append(b, '\n')
	}
	_, err = cmd.OutOrStdout().Write(out)
	return err
}

// writeRedactRefusal reports a refusal on stderr: one sentence for a person,
// or with --json the GuardrailRedactBlocked counts as a single JSON line and
// nothing else, for a program. The daemon reads the JSON form when it runs
// this command in a box (#3969). Neither form holds a value.
func writeRedactRefusal(w io.Writer, sentence string, detail *pb.GuardrailRedactBlocked, asJSON bool) {
	if asJSON {
		if b, err := protojson.Marshal(detail); err == nil {
			_, _ = w.Write(append(b, '\n'))
			return
		}
	}
	fmt.Fprintln(w, sentence)
}

func readRedactInput(cmd *cobra.Command, args []string) (string, error) {
	if len(args) == 1 && args[0] != "-" {
		b, err := os.ReadFile(args[0])
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	b, err := io.ReadAll(cmd.InOrStdin())
	if err != nil {
		return "", fmt.Errorf("read stdin: %w", err)
	}
	return string(b), nil
}

// guardrailRedactEngineFor connects to the engine named by --engine, which
// must be on this machine, as for the hook. There is no default engine: with
// none named the command fails before reading its input.
func guardrailRedactEngineFor() (guardrail.Engine, func(), error) {
	if guardrailRedactEngine == "" {
		return nil, nil, errors.New("guardrail redact: no engine: pass --engine with a unix socket or a loopback address (there is no default engine)")
	}
	target, err := localEngineTarget(guardrailRedactEngine)
	if err != nil {
		return nil, nil, err
	}
	conn, err := grpc.NewClient(target, localEngineDialOptions()...)
	if err != nil {
		return nil, nil, fmt.Errorf("engine %s: %w", guardrailRedactEngine, err)
	}
	return guardrail.NewGRPCEngine(conn), func() { _ = conn.Close() }, nil
}
