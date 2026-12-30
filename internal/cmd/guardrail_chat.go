package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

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

Each prompt is one unit. On a terminal, a paste is part of one prompt
(bracketed paste) and Enter sends it; multi-line input that arrives without
paste markers is refused whole, whether or not it ends in a newline. Without
bracketed paste that refusal is best effort: it relies on a paste arriving
together, and lines that arrive more than half a second apart are separate
prompts. Ctrl-D on an empty line or Ctrl-C ends the session; Ctrl-C does so
even inside a paste. Piped stdin is one prompt, read to EOF. There is no history file.

The first turn starts claude with --session-id and later turns use --resume,
under your own claude sign-in, which this command does not touch. --session
<uuid> continues a session: with its state present and not held by the
guardrail hook it resumes; if it is held, or claude reports the id already in
use, a new session id is started (once) and the output says so.

This command is for prompts that need no tools: claude runs with tools
disabled, since a non-interactive claude cannot show permission prompts.
File mentions are disabled too: @path in a prompt is sent as those
characters, and the file is not read.

With --trace, or while the box's trace switch is on, each prompt is recorded
for the agent task trace: its session id, a prompt id and the time, never its
text, a refused prompt included. A guardrail hook under that claude does not
record the same prompt again.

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
	guardrailChatTrace    bool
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
	f.BoolVar(&guardrailChatTrace, "trace", false, "Off by default, and on without the flag while the daemon's per-box trace switch file "+guardrailhook.TraceSwitchPath+" is in place. Record each prompt (not its text), a refused one included, with its session and prompt ids, in the state directory for the agent task trace. Nothing is sent anywhere by this")
}

// chatSystemPrompt tells the model what a marker is. It is appended to
// claude's own system prompt on every turn.
const chatSystemPrompt = `Some values in the user's messages were removed before you saw them and replaced by markers such as [EMAIL#1] or [PHONE_US#2]. A marker stands for one removed value. The same marker is always the same value. You cannot see or recreate the value, and you must not guess it. If a task needs the actual value, say that it cannot be done with the marker. Never write a marker into a file or a command.`

var (
	// errChatStop ends the session: a failure to report and stop, not to retry.
	errChatStop = errors.New("guardrail chat: stopping")
	// errChatMultiLine is multi-line input with no paste markers.
	errChatMultiLine = errors.New("guardrail chat: multi-line input without bracketed paste is refused (paste on a terminal that supports it, or pipe the text on stdin)")
	// errChatInterrupt is Ctrl-C at the prompt: the session ends.
	errChatInterrupt = errors.New("guardrail chat: interrupted")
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

// chatClaudeFunc runs claude with args, env added to its environment, and
// stdin, and returns its stdout and stderr.
type chatClaudeFunc func(ctx context.Context, args, env []string, stdin string) (stdout, stderr string, err error)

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
	// trace: record each prompt, never its text, in the trace spool (#4392).
	trace bool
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
	promptID := uuid.NewString()
	for attempt := 0; ; attempt++ {
		// Before the scan, so a refused prompt is recorded too. A new session
		// id below is a new session that is given the prompt, so it gets its
		// own row; the row of a session claude refused is marked below. Never
		// later than claude's start: the daemon ties the processes claude starts
		// to the rows it has collected by then (#4420).
		row := c.recordPrompt(ctx, promptID)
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
		var env []string
		if c.trace {
			// An installed hook then records no second row for the prompt.
			env = []string{guardrailhook.WrapperTraceSessionEnv + "=" + c.id}
		}
		stdout, stderr, err := c.claude(ctx, chatClaudeArgs(c.id, c.started), env, resp.GetText())
		if err == nil {
			c.started = true
			_, werr := fmt.Fprintln(c.out, strings.TrimRight(stdout, "\n"))
			return werr
		}
		if !c.started && strings.Contains(strings.ToLower(stderr), "already in use") {
			c.recordRefused(ctx, row)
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

// recordPrompt writes the prompt's trace row when tracing is on: session,
// prompt id and time, no text. A row that cannot be written is a warning and
// leaves the spool's dropped mark, so the trace reads as incomplete. It
// returns the row, for recordRefused; nil when tracing is off.
func (c *chatSession) recordPrompt(ctx context.Context, promptID string) *pb.TraceEvent {
	if !c.trace {
		return nil
	}
	row, err := guardrailhook.AppendWrapperPrompt(ctx, c.stateDir, 0, c.id, promptID, time.Now())
	if err != nil {
		fmt.Fprintln(c.errOut, "guardrail chat: warning: the prompt was not recorded in the trace: "+err.Error())
	}
	return row
}

// chatRefusedRecordTimeout bounds the wait for the spool lock in
// recordRefused.
const chatRefusedRecordTimeout = 5 * time.Second

// recordRefused marks row, the prompt's trace row, as refused: claude said
// its session id is already in use, so that session never got the prompt
// (#4420). It has its own deadline: the turn's may have passed, or the turn
// been cancelled, while claude was answering.
func (c *chatSession) recordRefused(ctx context.Context, row *pb.TraceEvent) {
	if row == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), chatRefusedRecordTimeout)
	defer cancel()
	if err := guardrailhook.AppendWrapperPromptRefused(ctx, c.stateDir, 0, row); err != nil {
		fmt.Fprintln(c.errOut, "guardrail chat: warning: the trace does not say that claude refused the prompt's session: "+err.Error())
	}
}

// maxChatRowsPerType bounds the rows one (kind, type) entry can write in a
// turn, so a huge paste cannot turn into millions of appends. The spool's own
// size cap still applies to every row.
const maxChatRowsPerType = 1000

// record writes one row per finding (n.Count rows, as the hook does: one row
// per hit) to the hook's findings spool. A spool that cannot be written is a
// warning, not a reason to drop the turn: the redaction already happened.
// The exported append reports nothing when the spool is full (it drops the
// row and returns nil), so rows past the spool's cap cannot be detected here.
func (c *chatSession) record(outcome pb.GuardrailHookOutcome, n *pb.GuardrailRedactCount, engineID, engineVersion string) {
	rows := int(n.GetCount())
	if rows < 1 {
		rows = 1
	}
	if rows > maxChatRowsPerType {
		fmt.Fprintf(c.errOut, "guardrail chat: warning: %s %s was found %d times; only %d rows were recorded\n",
			n.GetKind(), n.GetType(), rows, maxChatRowsPerType)
		rows = maxChatRowsPerType
	}
	for i := 0; i < rows; i++ {
		err := guardrailhook.AppendWrapperFinding(c.stateDir, 0, guardrailhook.WrapperFinding{
			SessionID: c.id, Outcome: outcome, Kind: n.GetKind(), Type: n.GetType(),
			EngineID: engineID, EngineVersion: engineVersion,
		})
		if err != nil {
			fmt.Fprintln(c.errOut, "guardrail chat: warning: the finding was not recorded: "+err.Error())
			return
		}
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

// The terminal is read in raw mode while a prompt is typed, so every byte is
// seen as it arrives, including the last line of a paste that has no
// trailing newline (in line mode the terminal keeps that line in its own
// edit buffer until Enter, where no reader can see it). Without paste
// markers, a pasted block is told from typing by how it arrives: a person's
// Enter is the last byte the terminal has sent, a pasted newline has more of
// the paste right behind it.
//
// chatPasteGrace is how long after a typed Enter more input still counts as
// part of the same paste: a person types one key per read, a paste arrives
// at once. chatPastedLineGrace is the same wait after a line that itself
// arrived several characters in one read (pasted, not typed): a paste can
// come a line at a time through a slow link or a multiplexer, so its next
// line is waited for longer. Input slower than that is not recognised as one
// paste: without bracketed paste the refusal is best effort.
const (
	chatPasteGrace      = 40 * time.Millisecond
	chatPastedLineGrace = 500 * time.Millisecond
)

type chatChunk struct {
	b   []byte
	err error
}

// chatInput reads the terminal (or any reader) on one goroutine, one read at
// a time, so input can be waited for with a time limit.
type chatInput struct {
	r io.Reader
	// grace is the wait after a typed Enter, pasteGrace after a pasted line.
	grace, pasteGrace time.Duration
	// echo shows what is typed: a terminal in raw mode does not.
	echo   io.Writer
	chunks chan chatChunk
	once   sync.Once
	// cr: the last byte the previous prompt read was a carriage return, so
	// an LF that opens the next prompt is that CR LF's late continuation.
	cr bool
}

func newChatInput(r io.Reader, grace time.Duration) *chatInput {
	return &chatInput{r: r, grace: grace, pasteGrace: max(grace, chatPastedLineGrace), chunks: make(chan chatChunk)}
}

func (in *chatInput) start() {
	in.once.Do(func() {
		go func() {
			buf := make([]byte, 1<<16)
			for {
				n, err := in.r.Read(buf)
				if n > 0 {
					in.chunks <- chatChunk{b: append([]byte(nil), buf[:n]...)}
				}
				if err != nil {
					in.chunks <- chatChunk{err: err}
					close(in.chunks)
					return
				}
			}
		}()
	})
}

// next waits for one read's worth of input; wait 0 waits forever. ok is
// false on timeout.
func (in *chatInput) next(wait time.Duration) (b []byte, ok bool, err error) {
	in.start()
	var timeout <-chan time.Time
	if wait > 0 {
		timeout = time.After(wait)
	}
	select {
	case c, open := <-in.chunks:
		if !open {
			return nil, true, io.EOF
		}
		return c.b, true, c.err
	case <-timeout:
		return nil, false, nil
	}
}

// drain discards input until none arrives for wait, or input ends. It stops
// at a Ctrl-C and reports it: Ctrl-C ends the session even in discarded input.
func (in *chatInput) drain(wait time.Duration) (interrupted bool) {
	for {
		b, ok, err := in.next(wait)
		if bytes.IndexByte(b, 0x03) >= 0 {
			return true
		}
		if len(b) > 0 {
			in.cr = b[len(b)-1] == '\r'
		}
		if !ok || err != nil {
			return false
		}
	}
}

func (in *chatInput) show(s string) {
	if in.echo != nil {
		_, _ = io.WriteString(in.echo, s)
	}
}

// chatEditor is one prompt being read from a terminal in raw mode.
type chatEditor struct {
	in  *chatInput
	buf []rune
	esc []byte // an escape sequence in progress
	utf []byte // a UTF-8 character in progress
	cr  bool   // the last byte was a carriage return
	// paste: between bracketed paste markers.
	paste bool
	// pasted: part of this line arrived several characters in one read
	// outside paste markers, so it was pasted without them.
	pasted bool
	// enter: Enter outside a paste; extra: more input came after it.
	enter, extra   bool
	interrupt, eof bool
}

func (e *chatEditor) add(r rune) {
	e.buf = append(e.buf, r)
	if r == '\n' {
		e.in.show("\r\n")
	} else {
		e.in.show(string(r))
	}
}

// char adds one byte, decoding UTF-8; it reports whether a character was
// completed.
func (e *chatEditor) char(c byte) bool {
	e.utf = append(e.utf, c)
	if !utf8.FullRune(e.utf) {
		return false
	}
	r, _ := utf8.DecodeRune(e.utf)
	e.utf = e.utf[:0]
	e.add(r)
	return true
}

// escByte continues an escape sequence. The paste markers switch paste mode;
// any other sequence (arrow keys and the like) is dropped.
func (e *chatEditor) escByte(c byte) {
	e.esc = append(e.esc, c)
	intro := e.esc[1]
	complete := (intro == '[' && len(e.esc) >= 3 && c >= 0x40 && c <= 0x7e) ||
		(intro == 'O' && len(e.esc) == 3) ||
		(intro != '[' && intro != 'O') ||
		len(e.esc) > 32
	if !complete {
		return
	}
	switch string(e.esc) {
	case pasteStart:
		e.paste = true
	case pasteEnd:
		e.paste = false
	}
	e.esc = e.esc[:0]
}

// feed takes one read's worth of input.
func (e *chatEditor) feed(b []byte) {
	typed := 0
	defer func() {
		if typed > 1 {
			e.pasted = true
		}
	}()
	for i, c := range b {
		if c == 0x03 { // Ctrl-C: always ends the session, inside a paste too
			e.interrupt = true
			return
		}
		if e.enter {
			if c == '\n' && e.cr { // the LF of a CR LF Enter
				e.cr = false
				continue
			}
			// The rest is discarded, but a Ctrl-C in it still ends the session.
			e.extra = true
			e.interrupt = bytes.IndexByte(b[i:], 0x03) >= 0
			return
		}
		if len(e.esc) > 0 {
			if c >= 0x20 {
				e.escByte(c)
				continue
			}
			e.esc = e.esc[:0] // a control byte: not a sequence after all
		}
		afterCR := e.cr
		e.cr = c == '\r'
		switch {
		case c == 0x1b:
			e.esc = append(e.esc, c)
		case c == '\n' && afterCR: // \r\n is one newline
		case e.paste && (c == '\r' || c == '\n'):
			e.add('\n')
		case e.paste:
			e.char(c)
		case c == '\r' || c == '\n':
			e.enter = true
			e.in.show("\r\n")
		case c == 0x7f || c == 0x08: // backspace
			if n := len(e.buf); n > 0 {
				e.buf = e.buf[:n-1]
				e.in.show("\b \b")
			}
		case c == 0x15: // Ctrl-U
			for range e.buf {
				e.in.show("\b \b")
			}
			e.buf = e.buf[:0]
		case c == 0x04: // Ctrl-D, on an empty line
			if len(e.buf) == 0 {
				e.eof = true
				return
			}
		case c >= 0x20 || c == '\t':
			if e.char(c) {
				typed++
			}
		}
	}
}

// readChatPrompt reads one prompt. Not interactive: all of in to EOF. On a
// terminal, in raw mode: a bracketed paste (markers anywhere, any number of
// lines, more than one per line) is part of the prompt, with what was typed
// around it kept, and Enter (CR, LF or CR LF) outside a paste ends the
// prompt; Ctrl-C ends the session anywhere, inside a paste too. Input that
// follows an Enter without paste markers, in the same read or right behind
// it, is a multi-line paste without them: all of it is discarded and the
// prompt refused; a Ctrl-C in that discarded input still ends the session. A
// prompt that ended on a CR leaves it pending on in, so the LF of a CR LF that
// arrives after the grace is absorbed at the start of the next prompt instead
// of being an Enter there. io.EOF means no more input; errChatInterrupt is
// Ctrl-C.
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
	e := &chatEditor{in: in, cr: in.cr}
	in.cr = false
	for {
		var wait time.Duration
		if e.enter {
			wait = in.grace
			if e.pasted {
				wait = in.pasteGrace
			}
		}
		b, ok, err := in.next(wait)
		if !ok { // nothing came after the Enter
			in.cr = e.cr
			return strings.TrimRight(string(e.buf), "\r\n"), nil
		}
		e.feed(b)
		switch {
		case e.interrupt:
			return "", errChatInterrupt
		case e.extra:
			if in.drain(in.pasteGrace) {
				return "", errChatInterrupt
			}
			return "", errChatMultiLine
		case e.eof:
			return "", io.EOF
		}
		if err != nil {
			switch {
			case e.paste:
				return "", fmt.Errorf("guardrail chat: input ended inside a paste: %w", io.ErrUnexpectedEOF)
			case e.enter || len(e.buf) > 0:
				return strings.TrimRight(string(e.buf), "\r\n"), nil
			}
			return "", err
		}
	}
}

// chatTTY keeps a terminal in raw mode while a prompt is read and puts it
// back: after each prompt, when the loop ends, and on a signal.
type chatTTY struct {
	fd    int
	mu    sync.Mutex
	saved *term.State
	// shut: a signal restored the terminal for the process to exit; raw mode
	// is not entered again.
	shut bool
}

// errChatShutdown is raw mode refused after a signal's restore.
var errChatShutdown = errors.New("guardrail chat: the terminal was restored for a signal")

func (t *chatTTY) raw() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.shut {
		return errChatShutdown
	}
	st, err := term.MakeRaw(t.fd)
	if err != nil {
		return fmt.Errorf("guardrail chat: terminal: %w", err)
	}
	t.saved = st
	return nil
}

func (t *chatTTY) restore() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.saved != nil {
		_ = term.Restore(t.fd, t.saved)
		t.saved = nil
	}
}

// shutdown restores the terminal and keeps raw mode from being entered again,
// in one step: the loop cannot take the terminal back between the two.
func (t *chatTTY) shutdown() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.shut = true
	if t.saved != nil {
		_ = term.Restore(t.fd, t.saved)
		t.saved = nil
	}
}

// chatNoFileMentions stops claude from inlining an @-mentioned file. It does
// that with no tool call, so neither this command, which redacts the prompt's
// text, nor a tool hook would see the file (#4394).
const chatNoFileMentions = "CLAUDE_CODE_DISABLE_FILE_MENTIONS=1"

// execClaude runs the user's claude with the prompt on stdin. The
// environment is inherited, so claude uses its own sign-in, with file
// mentions turned off whatever the caller had set.
func execClaude(path string) chatClaudeFunc {
	return func(ctx context.Context, args, env []string, stdin string) (string, string, error) {
		cmd := exec.CommandContext(ctx, path, args...) // #nosec G204 -- the user's own claude, fixed args
		// Last value wins, so these override an inherited one.
		cmd.Env = append(append(os.Environ(), env...), chatNoFileMentions)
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
		trace: guardrailChatTrace || guardrailhook.TraceSwitchedOn(guardrailHookTraceSwitch),
	}
	// Send what this session recorded, best effort: a box with no token or
	// server reports nothing and the spool stays for a later flush. A one-shot
	// refusal exits the process, which skips a deferred call, so chatFinish
	// runs it first; a signal exits at once and leaves the rows for a later flush.
	flush := func() {
		if res, err := flushFindings(context.Background(), stateDir, "", "", 0); err != nil {
			fmt.Fprintln(s.errOut, "guardrail chat: warning: findings were not sent: "+err.Error())
		} else if res.Sent > 0 {
			fmt.Fprintf(s.errOut, "guardrail chat: %d finding(s) sent to the server\n", res.Sent)
		}
	}
	defer flush()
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
		return chatFinish(turn(prompt), cmd, s.errOut, flush)
	}

	return runChatInteractive(s, in, f, turn)
}

// chatEchoTerminal is where typed input is drawn: the terminal file itself
// when it can be written, else (stdin handed over read-only, as in
// `chat < /dev/tty`) the controlling terminal opened for writing. With no
// writable terminal the echo is skipped; it never falls back to stderr, which
// may be redirected to a file.
func chatEchoTerminal(tty *os.File) (io.Writer, func()) {
	// A zero-byte write fails with EBADF on a descriptor not open for writing.
	if _, err := tty.Write(nil); err == nil {
		return tty, func() {}
	}
	ct, err := os.OpenFile("/dev/tty", os.O_WRONLY, 0)
	if err != nil {
		return nil, func() {}
	}
	return ct, func() { _ = ct.Close() }
}

// runChatInteractive is the prompt loop on a terminal. The terminal is in
// raw mode only while a prompt is read; a signal, Ctrl-C or Ctrl-D at the
// prompt, and every return put it back.
func runChatInteractive(s *chatSession, in *chatInput, tty *os.File, turn func(string) error) error {
	t := &chatTTY{fd: int(tty.Fd())} // #nosec G115 -- a file descriptor
	// Echo to the terminal device itself, never to stderr: a redirect of
	// stderr must not capture what is typed, a refused secret included.
	echo, closeEcho := chatEchoTerminal(tty)
	defer closeEcho()
	in.echo = echo
	// The prompt and the paste-mode toggles are terminal control, so they go
	// to the same device; with no writable terminal they are skipped.
	ui := echo
	if ui == nil {
		ui = io.Discard
	}
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	stop := make(chan struct{})
	// exited is closed once the signal path's exit call returns, which it
	// does only when the exit is replaced (tests): the loop, refused raw mode
	// after a signal, waits here for the process to end.
	exited := make(chan struct{})
	defer func() {
		signal.Stop(sigs)
		close(stop)
	}()
	go func() {
		select {
		case sig := <-sigs:
			t.shutdown()
			fmt.Fprint(ui, "\x1b[?2004l")
			code := 1
			if n, ok := sig.(syscall.Signal); ok {
				code = 128 + int(n)
			}
			guardrailChatExit(code)
			close(exited)
		case <-stop:
		}
	}()
	defer t.restore()

	fmt.Fprint(ui, "\x1b[?2004h") // bracketed paste on
	defer fmt.Fprint(ui, "\x1b[?2004l")
	for {
		if err := t.raw(); err != nil {
			if errors.Is(err, errChatShutdown) {
				// A signal is ending the process: leave the exit status to it.
				<-exited
				return nil
			}
			return err
		}
		fmt.Fprint(ui, "> ")
		prompt, err := readChatPrompt(in, true)
		t.restore()
		if errors.Is(err, io.EOF) || errors.Is(err, errChatInterrupt) {
			fmt.Fprintln(ui)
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
func chatFinish(err error, cmd *cobra.Command, errOut io.Writer, beforeExit func()) error {
	if code := chatExitCode(err); code == guardrail.RedactBlockedExit {
		fmt.Fprintln(errOut, err)
		beforeExit()
		guardrailChatExit(code)
		return nil
	}
	return err
}
