package cmd

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/spf13/cobra"
	"golang.org/x/term"
	"google.golang.org/grpc"

	"github.com/footprintai/containarium/internal/guardrail"
	"github.com/footprintai/containarium/internal/guardrailhook"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// `containarium guardrail chat` (#4182, design #4177): a UserPromptSubmit
// hook can allow or block a prompt but not rewrite it, so a model cannot get
// a stripped prompt from the hook alone. This wrapper redacts each prompt
// before the user's own `claude -p` sees it. One fixed policy: personal data
// is redacted to a stable marker, secrets refuse the prompt and are never
// redacted. The prompt goes to claude on stdin, never as an argument, and is
// never written to disk by this command.

var guardrailChatCmd = &cobra.Command{
	Use:   "chat",
	Short: "Chat with your own claude, with personal data redacted from every prompt first",
	Long: `Read prompts, redact each one, and send it to your own 'claude -p'.

Personal data in a prompt is replaced by a marker such as [EMAIL#1]; the same
value gets the same marker for the whole session. A prompt that holds a secret
is refused whole (exit status 3 when not interactive; the message names kinds,
never a value). If the engine cannot be reached, or cannot fully scan the
prompt, nothing is sent and the exit status is 1: it fails closed.

Each prompt is one unit. On a terminal, a paste is one prompt (bracketed
paste); multi-line input that arrives without paste markers is refused. Piped
stdin is one prompt, read to EOF. There is no history file.

The first turn starts claude with --session-id and later turns use --resume,
under your own claude sign-in, which this command does not touch. --session
<uuid> continues a session: with its state present and not held by the
guardrail hook it resumes; if it is held, or claude reports the id already in
use, a new session id is started (once) and the output says so.

This command is for prompts that need no tools: claude runs with tools
disabled, since a non-interactive claude cannot show permission prompts.

Examples:
  containarium guardrail chat --engine /run/guardrail/engine.sock
  echo "summarise this" | containarium guardrail chat --engine 127.0.0.1:9090`,
	Args:              cobra.NoArgs,
	PersistentPreRunE: func(*cobra.Command, []string) error { return nil },
	RunE:              runGuardrailChat,
}

var (
	guardrailChatEngine   string
	guardrailChatClaude   string
	guardrailChatSession  string
	guardrailChatStateDir string
	guardrailChatTimeout  time.Duration
)

// guardrailChatExit is os.Exit, replaceable in tests.
var guardrailChatExit = os.Exit

func init() {
	guardrailCmd.AddCommand(guardrailChatCmd)
	f := guardrailChatCmd.Flags()
	f.StringVar(&guardrailChatEngine, "engine", "", "GuardrailEngineService on this machine (required): a unix socket path, unix://<path>, or a loopback host:port")
	f.StringVar(&guardrailChatClaude, "claude", "claude", "The claude executable to run")
	f.StringVar(&guardrailChatSession, "session", "", "Continue this session (a UUID); its state is kept on exit. Without it a new session is used and removed on exit")
	f.StringVar(&guardrailChatStateDir, "state-dir", "", "Where session state and findings are kept (default as for 'guardrail hook')")
	f.DurationVar(&guardrailChatTimeout, "timeout", 5*time.Minute, "Deadline for one turn, redaction and claude included")
}

// chatSystemPrompt tells the model what a marker is. It is appended to
// claude's own system prompt on every turn.
const chatSystemPrompt = `Some values in the user's messages were removed before you saw them and replaced by markers such as [EMAIL#1] or [PHONE_US#2]. A marker stands for one removed value. The same marker is always the same value. You cannot see or recreate the value, and you must not guess it. If a task needs the actual value, say that it cannot be done with the marker. Never write a marker into a file or a command.`

var (
	// errChatStop ends the session: a failure to report and stop, not to retry.
	errChatStop = errors.New("guardrail chat: stopping")
	// errChatMultiLine is multi-line input with no paste markers.
	errChatMultiLine = errors.New("guardrail chat: multi-line input without bracketed paste is refused (paste on a terminal that supports it, or pipe the text on stdin)")
)

// chatRefusedError is a policy refusal: the prompt held a secret. kinds
// names kinds and types, never a value.
type chatRefusedError struct{ kinds string }

func (e *chatRefusedError) Error() string {
	return "guardrail chat: prompt refused, it holds a secret (" + e.kinds + "); nothing was sent"
}

// chatExitCode is the exit status for an error: 0, 3 for a policy refusal,
// 1 for an engine, scan or claude failure.
func chatExitCode(err error) int {
	var ref *chatRefusedError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &ref):
		return guardrail.RedactBlockedExit
	default:
		return 1
	}
}

// chatClaudeFunc runs claude with args and stdin and returns its stdout and
// stderr.
type chatClaudeFunc func(ctx context.Context, args []string, stdin string) (stdout, stderr string, err error)

// chatClaudeArgs is the claude command line for a turn: --session-id on the
// first turn of an id, --resume after. The prompt is not here: it is stdin.
func chatClaudeArgs(id string, resume bool) []string {
	args := []string{"-p", "--tools", ""}
	if resume {
		args = append(args, "--resume", id)
	} else {
		args = append(args, "--session-id", id)
	}
	return append(args, "--append-system-prompt", chatSystemPrompt)
}

// chatSession is one wrapper session.
type chatSession struct {
	engine   guardrail.Engine
	stateDir string
	id       string
	// started: claude already has a session with id.
	started bool
	// renewed: a new id was already started because claude said it was in
	// use; it happens once.
	renewed bool
	claude  chatClaudeFunc
	newID   func() string
	out     io.Writer
	errOut  io.Writer
}

// chatInit decides how a session starts. Without a requested id it is new.
// With one: no state means a first turn under that id; state present takes
// the hold check, and a held session starts a new id (notice says so) while
// an unheld one resumes. State that cannot be read fails closed.
func chatInit(stateDir, requested string, newID func() string) (id string, started bool, notice string, err error) {
	if stateDir == "" {
		return "", false, "", errors.New("guardrail chat: no state directory")
	}
	if requested == "" {
		return newID(), false, "", nil
	}
	if _, perr := uuid.Parse(requested); perr != nil {
		return "", false, "", fmt.Errorf("guardrail chat: --session must be a UUID")
	}
	// The hold check does not depend on the redact state: a hold can be
	// staged for an id this wrapper never used.
	if guardrailhook.SessionHeld(stateDir, requested) {
		nid := newID()
		return nid, false, "that session is held by the guardrail hook; starting a new session " + nid, nil
	}
	_, merr := guardrail.RedactSessionMarkers(stateDir, requested)
	switch {
	case errors.Is(merr, os.ErrNotExist):
		return requested, false, "", nil
	case merr != nil:
		return "", false, "", fmt.Errorf("guardrail chat: session state cannot be read: %w", merr)
	}
	return requested, true, "", nil
}

// turn sends one prompt: hold check, redaction, claude. It returns a
// *chatRefusedError for a refusal, errChatStop when the session must end,
// and any other error for a failure.
func (c *chatSession) turn(ctx context.Context, prompt string) error {
	if guardrailhook.SessionHeld(c.stateDir, c.id) {
		c.renew("this session is held by the guardrail hook; starting a new session")
	}
	for attempt := 0; ; attempt++ {
		resp, err := guardrail.RedactTextInSession(ctx, c.engine, &pb.GuardrailRedactRequest{
			Text:        prompt,
			RedactKinds: []pb.GuardrailKind{pb.GuardrailKind_GUARDRAIL_KIND_PII},
			BlockKinds:  []pb.GuardrailKind{pb.GuardrailKind_GUARDRAIL_KIND_SECRET},
		}, c.stateDir, c.id)
		if detail, blocked := guardrail.BlockedDetail(err); blocked {
			for _, n := range detail.GetBlocked() {
				c.record(pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_BLOCKED, n, "", "")
			}
			return &chatRefusedError{kinds: describeChatCounts(detail.GetBlocked())}
		}
		if err != nil {
			return fmt.Errorf("guardrail chat: the prompt could not be scanned, nothing was sent: %w", err)
		}
		for _, n := range resp.GetRedacted() {
			c.record(pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_REDACTED, n, resp.GetEngineId(), resp.GetEngineVersion())
		}
		stdout, stderr, err := c.claude(ctx, chatClaudeArgs(c.id, c.started), resp.GetText())
		if err == nil {
			c.started = true
			_, werr := fmt.Fprintln(c.out, strings.TrimRight(stdout, "\n"))
			return werr
		}
		if !c.started && strings.Contains(strings.ToLower(stderr), "already in use") {
			if c.renewed || attempt > 0 {
				return fmt.Errorf("%w: claude reports the new session id is also in use: %s", errChatStop, firstLine(stderr))
			}
			c.renewed = true
			c.renew("claude reports that session id is already in use; starting a new session")
			continue
		}
		return fmt.Errorf("guardrail chat: claude failed: %w: %s", err, firstLine(stderr))
	}
}

// renew switches to a new session id and says so. The old redact state is
// left for its idle sweep: it may belong to a session the user can resume.
func (c *chatSession) renew(why string) {
	c.id, c.started = c.newID(), false
	fmt.Fprintln(c.errOut, "guardrail chat: "+why+" "+c.id)
}

// record writes one row to the hook's findings spool. A spool that cannot
// be written is a warning, not a reason to drop the turn: the redaction
// already happened.
func (c *chatSession) record(outcome pb.GuardrailHookOutcome, n *pb.GuardrailRedactCount, engineID, engineVersion string) {
	err := guardrailhook.AppendWrapperFinding(c.stateDir, 0, guardrailhook.WrapperFinding{
		SessionID: c.id, Outcome: outcome, Kind: n.GetKind(), Type: n.GetType(),
		EngineID: engineID, EngineVersion: engineVersion,
	})
	if err != nil {
		fmt.Fprintln(c.errOut, "guardrail chat: warning: the finding was not recorded: "+err.Error())
	}
}

func describeChatCounts(cs []*pb.GuardrailRedactCount) string {
	return guardrail.DescribeRedactCounts(cs)
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return s
}

const (
	pasteStart = "\x1b[200~"
	pasteEnd   = "\x1b[201~"
)

// chatPasteGrace is how long input arriving right behind a typed line is
// still counted as part of the same paste. A terminal in line mode hands
// over one line per read, so "is more input waiting" cannot be answered from
// a buffer: a pasted block arrives as a burst of lines, a person's next line
// does not.
const chatPasteGrace = 40 * time.Millisecond

type chatLine struct {
	text string
	err  error
}

// chatInput reads lines from the terminal (or any reader) on one goroutine
// so a line can be waited for with a time limit.
type chatInput struct {
	r     io.Reader
	grace time.Duration
	lines chan chatLine
	once  sync.Once
}

func newChatInput(r io.Reader, grace time.Duration) *chatInput {
	return &chatInput{r: r, grace: grace, lines: make(chan chatLine)}
}

func (in *chatInput) start() {
	in.once.Do(func() {
		go func() {
			br := bufio.NewReaderSize(in.r, 1<<16)
			for {
				l, err := br.ReadString('\n')
				if l != "" {
					in.lines <- chatLine{text: l}
				}
				if err != nil {
					in.lines <- chatLine{err: err}
					close(in.lines)
					return
				}
			}
		}()
	})
}

// next waits for a line; wait 0 waits forever. ok is false on timeout.
func (in *chatInput) next(wait time.Duration) (line string, ok bool, err error) {
	in.start()
	if wait <= 0 {
		l, open := <-in.lines
		if !open {
			return "", true, io.EOF
		}
		return l.text, true, l.err
	}
	select {
	case l, open := <-in.lines:
		if !open {
			return "", true, io.EOF
		}
		return l.text, true, l.err
	case <-time.After(wait):
		return "", false, nil
	}
}

// readChatPrompt reads one prompt. Not interactive: all of in to EOF. On a
// terminal: a bracketed paste (the markers may sit anywhere in the input, any
// number of lines) is one prompt, with what was typed before and after it
// kept; a typed line is one prompt; a further line arriving right behind a
// line with no paste markers is a multi-line paste without them: the burst is
// dropped and refused. io.EOF means no more input.
func readChatPrompt(in *chatInput, interactive bool) (string, error) {
	if !interactive {
		b, err := io.ReadAll(in.r)
		if err != nil {
			return "", err
		}
		s := strings.TrimRight(string(b), "\r\n")
		if strings.TrimSpace(s) == "" {
			return "", io.EOF
		}
		return s, nil
	}
	line, _, err := in.next(0)
	if err != nil && line == "" {
		return "", err
	}
	before, rest, pasted := strings.Cut(line, pasteStart)
	if !pasted {
		if extra, got, _ := in.next(in.grace); got && extra != "" {
			for {
				if extra, got, _ = in.next(in.grace); !got || extra == "" {
					break
				}
			}
			return "", errChatMultiLine
		}
		return strings.TrimRight(line, "\r\n"), nil
	}
	var buf strings.Builder
	buf.WriteString(before)
	for {
		if body, after, done := strings.Cut(rest, pasteEnd); done {
			buf.WriteString(body)
			buf.WriteString(strings.TrimRight(after, "\r\n"))
			break
		}
		buf.WriteString(rest)
		var rerr error
		if rest, _, rerr = in.next(0); rerr != nil && rest == "" {
			return "", fmt.Errorf("guardrail chat: input ended inside a paste: %w", io.ErrUnexpectedEOF)
		}
	}
	return strings.TrimRight(buf.String(), "\r\n"), nil
}

// execClaude runs the user's claude with the prompt on stdin. The
// environment is inherited unchanged, so claude uses its own sign-in.
func execClaude(path string) chatClaudeFunc {
	return func(ctx context.Context, args []string, stdin string) (string, string, error) {
		cmd := exec.CommandContext(ctx, path, args...) // #nosec G204 -- the user's own claude, fixed args
		cmd.Stdin = strings.NewReader(stdin)
		var out, errb bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errb
		err := cmd.Run()
		return out.String(), errb.String(), err
	}
}

func runGuardrailChat(cmd *cobra.Command, _ []string) error {
	cmd.SilenceUsage = true
	if guardrailChatEngine == "" {
		return errors.New("guardrail chat: no engine: pass --engine with a unix socket or a loopback address (there is no default engine)")
	}
	target, err := localEngineTarget(guardrailChatEngine)
	if err != nil {
		return err
	}
	conn, err := grpc.NewClient(target, localEngineDialOptions()...)
	if err != nil {
		return fmt.Errorf("engine %s: %w", guardrailChatEngine, err)
	}
	defer func() { _ = conn.Close() }()

	stateDir := guardrailChatStateDir
	if stateDir == "" {
		if stateDir, err = guardrailhook.DefaultStateDir(); err != nil {
			return err
		}
	}
	s := &chatSession{
		engine: guardrail.NewGRPCEngine(conn), stateDir: stateDir,
		claude: execClaude(guardrailChatClaude), newID: uuid.NewString,
		out: cmd.OutOrStdout(), errOut: cmd.ErrOrStderr(),
	}
	var notice string
	if s.id, s.started, notice, err = chatInit(stateDir, guardrailChatSession, s.newID); err != nil {
		return err
	}
	if notice != "" {
		fmt.Fprintln(s.errOut, "guardrail chat: "+notice)
	}
	if guardrailChatSession == "" {
		defer func() { _ = guardrail.EndRedactSession(stateDir, s.id) }()
	}

	in := newChatInput(cmd.InOrStdin(), chatPasteGrace)
	f, isFile := cmd.InOrStdin().(*os.File)
	interactive := isFile && term.IsTerminal(int(f.Fd())) // #nosec G115 -- a file descriptor
	turn := func(prompt string) error {
		ctx, cancel := context.WithTimeout(cmd.Context(), guardrailChatTimeout)
		defer cancel()
		return s.turn(ctx, prompt)
	}

	if !interactive {
		prompt, err := readChatPrompt(in, false)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		return chatFinish(turn(prompt), cmd, s.errOut)
	}

	fmt.Fprint(s.errOut, "\x1b[?2004h") // bracketed paste on
	defer fmt.Fprint(s.errOut, "\x1b[?2004l")
	for {
		fmt.Fprint(s.errOut, "> ")
		prompt, err := readChatPrompt(in, true)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if errors.Is(err, errChatMultiLine) {
			fmt.Fprintln(s.errOut, err)
			continue
		}
		if err != nil {
			return err
		}
		if strings.TrimSpace(prompt) == "" {
			continue
		}
		err = turn(prompt)
		var ref *chatRefusedError
		switch {
		case errors.As(err, &ref):
			fmt.Fprintln(s.errOut, err)
		case err != nil && errors.Is(err, errChatStop):
			return err
		case err != nil:
			fmt.Fprintln(s.errOut, err)
		}
	}
}

// chatFinish maps a one-shot turn's error to the exit status: 3 for a
// refusal (message on stderr), an error return (status 1) otherwise.
func chatFinish(err error, cmd *cobra.Command, errOut io.Writer) error {
	if code := chatExitCode(err); code == guardrail.RedactBlockedExit {
		fmt.Fprintln(errOut, err)
		guardrailChatExit(code)
		return nil
	}
	return err
}
