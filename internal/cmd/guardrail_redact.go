package cmd

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/grpc"
	grpcinsecure "google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/footprintai/containarium/internal/guardrail"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// `containarium guardrail redact` (#3948): text in, redacted text out, for a
// caller that assembles text itself. The same code serves
// GuardrailRedactService in `guardrail engine serve`; this command runs it
// in-process, against the engine named by --engine or the reference rules
// engine (docs/architecture/guardrail.md, "Text redaction").
var guardrailRedactCmd = &cobra.Command{
	Use:   "redact [file]",
	Short: "Write text with every finding replaced by a one-way placeholder",
	Long: `Read text from [file] or stdin and write it to stdout with every finding
replaced by a placeholder such as [PHONE_US#1]: the engine's type name and a
number, one per distinct value of that type in this call, counted on from
the highest such placeholder already in the text. Placeholders are one-way:
nothing is kept that maps them back. Text with no findings is written back
byte for byte, and redacting redacted text changes nothing.

--kind chooses the kinds to strip (default pii,secret). --block names kinds
that refuse the whole text instead: on such a finding nothing is written to
stdout and the exit status is 3. The message on stderr names kinds, types
and counts, never a value.

Fails closed: if the engine cannot be reached, cannot fully scan the text,
or still finds something after redaction, nothing is written to stdout and
the exit status is 1. The input is never passed through unchanged.

--json writes a GuardrailRedactResponse instead: the text, per-kind and
type counts, the engine id and version, and the kinds scanned.

Detection is done by a GuardrailEngineService on this machine (--engine: a
unix socket or a loopback address, as for 'guardrail hook'), or by the
in-tree reference rules engine when --engine is empty: a handful of regular
expressions for proving the flow, not a detector to rely on.

Examples:
  containarium guardrail redact < prompt.txt
  containarium guardrail redact notes.txt --engine /run/containarium-guardrail-reference/engine.sock
  containarium guardrail redact --block secret --json < prompt.txt`,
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
)

// guardrailRedactBlockedExit is the exit status of a refusal: distinct from
// 1, which is every failure to redact.
const guardrailRedactBlockedExit = 3

// guardrailRedactExit is os.Exit, replaceable in tests.
var guardrailRedactExit = os.Exit

func init() {
	guardrailCmd.AddCommand(guardrailRedactCmd)
	f := guardrailRedactCmd.Flags()
	f.StringVar(&guardrailRedactEngine, "engine", "", "GuardrailEngineService on this machine: a unix socket path, unix://<path>, or a loopback host:port. Empty = the in-tree reference rules engine, in-process")
	f.StringSliceVar(&guardrailRedactKinds, "kind", nil, "Kinds to strip: pii, secret. Empty = pii,secret minus any --block kind")
	f.StringSliceVar(&guardrailRedactBlock, "block", nil, "Kinds that refuse the whole text (exit 3, nothing on stdout): pii, secret")
	f.BoolVar(&guardrailRedactJSON, "json", false, "Write a GuardrailRedactResponse as JSON instead of the bare text")
	f.DurationVar(&guardrailRedactTimeout, "timeout", 30*time.Second, "Deadline for the whole redaction, engine scans included")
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
	text, err := readRedactInput(cmd, args)
	if err != nil {
		return err
	}
	engine, closeEngine, err := guardrailRedactEngineFor(cmd)
	if err != nil {
		return err
	}
	defer closeEngine()

	ctx, cancel := context.WithTimeout(cmd.Context(), guardrailRedactTimeout)
	defer cancel()
	resp, err := guardrail.RedactText(ctx, engine, &pb.GuardrailRedactRequest{
		Text:        text,
		RedactKinds: redactKinds,
		BlockKinds:  blockKinds,
	})
	if _, blocked := guardrail.BlockedDetail(err); blocked {
		fmt.Fprintf(cmd.ErrOrStderr(), "guardrail redact: %v\n", err)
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

// guardrailRedactEngineFor picks the engine the way the hook does: a local
// engine only, or the reference rules engine in-process.
func guardrailRedactEngineFor(cmd *cobra.Command) (guardrail.Engine, func(), error) {
	if guardrailRedactEngine == "" {
		fmt.Fprintln(cmd.ErrOrStderr(), "guardrail: using the reference rules engine (regular expressions only — for proving the flow, not for production data)")
		return guardrail.RulesEngine{}, func() {}, nil
	}
	target, err := localEngineTarget(guardrailRedactEngine)
	if err != nil {
		return nil, nil, err
	}
	conn, err := grpc.NewClient(target, grpc.WithTransportCredentials(grpcinsecure.NewCredentials()))
	if err != nil {
		return nil, nil, fmt.Errorf("engine %s: %w", guardrailRedactEngine, err)
	}
	return guardrail.NewGRPCEngine(conn), func() { _ = conn.Close() }, nil
}
