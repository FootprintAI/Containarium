//go:build linux

package cmd

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// `guardrail chat` on a real pseudo-terminal (#4182): the prompt loop reads
// the terminal the way a person's terminal delivers it, including the last
// line of a paste copied without a trailing newline, which a terminal in line
// mode would keep in its edit buffer until Enter.

// openPTY opens a pseudo-terminal pair: write to master as the terminal
// emulator does, read from slave as the program does.
func openPTY(t *testing.T) (master, slave *os.File) {
	t.Helper()
	master, slave, _ = openPTYCapture(t)
	return master, slave
}

// openPTYCapture is openPTY that also returns what the terminal has drawn so
// far, that is, what was written to the slave and echoed by the line discipline.
func openPTYCapture(t *testing.T) (master, slave *os.File, drawn func() string) {
	t.Helper()
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pty: %v", err)
	}
	fd := int(m.Fd()) // #nosec G115 -- a file descriptor
	must(t, unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0))
	n, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	must(t, err)
	s, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	must(t, err)
	t.Cleanup(func() {
		_ = s.Close()
		_ = m.Close()
	})
	// Keep the terminal's buffer from filling, and keep what it drew.
	var mu sync.Mutex
	var out bytes.Buffer
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := m.Read(buf)
			mu.Lock()
			out.Write(buf[:n])
			mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	return m, s, func() string {
		mu.Lock()
		defer mu.Unlock()
		return out.String()
	}
}

func ptyTermios(t *testing.T, f *os.File) *unix.Termios {
	t.Helper()
	tio, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS) // #nosec G115 -- a file descriptor
	must(t, err)
	return tio
}

// waitPTYRaw waits until the program has the terminal out of line mode,
// that is, it is waiting at the prompt.
func waitPTYRaw(t *testing.T, f *os.File) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for ptyTermios(t, f).Lflag&unix.ICANON != 0 {
		if time.Now().After(deadline) {
			t.Fatal("the terminal never left line mode")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

type ptyStep struct {
	data  string
	pause time.Duration
}

const (
	ptyPS, ptyPE = "\x1b[200~", "\x1b[201~"
	ptyEnter     = "\r" // what a terminal sends for Enter
)

// typed sends s one byte at a time, as a person types.
func typed(s string) []ptyStep {
	var out []ptyStep
	for i := 0; i < len(s); i++ {
		out = append(out, ptyStep{s[i : i+1], 5 * time.Millisecond})
	}
	return out
}

func steps(parts ...[]ptyStep) []ptyStep {
	var out []ptyStep
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// runPTYChat runs the prompt loop on a pty, feeds it steps, ends it with
// Ctrl-D, and returns what claude was sent and what the loop wrote.
func runPTYChat(t *testing.T, input []ptyStep) (sent []string, out string) {
	t.Helper()
	master, slave := openPTY(t)
	before := ptyTermios(t, slave)
	fc := &fakeClaude{}
	s, buf, _ := chatTestSession(t, fc)
	in := newChatInput(slave, chatPasteGrace)
	done := make(chan error, 1)
	go func() {
		done <- runChatInteractive(s, in, slave, func(p string) error { return s.turn(context.Background(), p) })
	}()
	waitPTYRaw(t, slave)
	for _, st := range input {
		_, err := master.WriteString(st.data)
		must(t, err)
		time.Sleep(st.pause)
	}
	time.Sleep(chatPastedLineGrace + 300*time.Millisecond)
	waitPTYRaw(t, slave)
	_, err := master.WriteString("\x04")
	must(t, err)
	select {
	case err := <-done:
		must(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("the prompt loop did not end on Ctrl-D")
	}
	after := ptyTermios(t, slave)
	if after.Lflag != before.Lflag || after.Iflag != before.Iflag || after.Oflag != before.Oflag {
		t.Errorf("terminal not restored: before %+v after %+v", before, after)
	}
	for _, c := range fc.calls {
		sent = append(sent, c.stdin)
	}
	return sent, buf.String()
}

// Criterion: on a terminal without bracketed paste, multi-line input is
// refused whole, whether or not it ends in a newline; bracketed pastes and
// typed lines still work. The cases are the ones a reviewer ran by hand
// against the built binary.
func TestChat_PTY(t *testing.T) {
	cases := []struct {
		name    string
		input   []ptyStep
		refused int // multi-line refusals, at least
		sent    []string
	}{
		{"3 lines, trailing newline, one write",
			[]ptyStep{{"l1\nsecond\nthird\n", 0}}, 1, nil},
		{"2 lines, no trailing newline, Enter later",
			[]ptyStep{{"first\nsecond line of the same paste", 300 * time.Millisecond}, {ptyEnter, 0}}, 1, nil},
		{"value on the second line, no trailing newline, Enter later",
			[]ptyStep{{"my token is\nabc", 300 * time.Millisecond}, {ptyEnter, 0}}, 1, nil},
		{"3 lines, no trailing newline, Enter later",
			[]ptyStep{{"-----BEGIN FAKE-----\nmiddle\ntail-of-key-material", 300 * time.Millisecond}, {ptyEnter, 0}}, 1, nil},
		{"3 lines, 80ms apart",
			[]ptyStep{{"-----BEGIN FAKE-----\n", 80 * time.Millisecond}, {"middle\n", 80 * time.Millisecond}, {"tail-of-key-material\n", 0}}, 1, nil},
		{"4 lines, one 80ms gap before the last",
			[]ptyStep{{"l1\nl2\nl3\n", 80 * time.Millisecond}, {"tail-of-key-material\n", 0}}, 1, nil},
		{"terminal newlines are carriage returns",
			[]ptyStep{{"l1\rl2\rl3", 300 * time.Millisecond}, {ptyEnter, 0}}, 1, nil},
		{"bracketed paste, 3 lines",
			[]ptyStep{{ptyPS + "a\nb\nc" + ptyPE, 100 * time.Millisecond}, {ptyEnter, 0}}, 0, []string{"a\nb\nc"}},
		{"bracketed paste with carriage returns",
			[]ptyStep{{ptyPS + "a\rb" + ptyPE + ptyEnter, 0}}, 0, []string{"a\nb"}},
		{"typed, pasted, typed",
			steps(typed("please check "), []ptyStep{{ptyPS + "a\nb" + ptyPE, 50 * time.Millisecond}}, typed(" what is this?"), typed(ptyEnter)), 0,
			[]string{"please check a\nb what is this?"}},
		{"two pastes on one line",
			[]ptyStep{{ptyPS + "a" + ptyPE + " and " + ptyPS + "b" + ptyPE + ptyEnter, 0}}, 0, []string{"a and b"}},
		{"one typed line",
			steps(typed("hello there"), typed(ptyEnter)), 0, []string{"hello there"}},
		{"two typed lines 500ms apart",
			steps(typed("first"), []ptyStep{{ptyEnter, 500 * time.Millisecond}}, typed("second"), typed(ptyEnter)), 0, []string{"first", "second"}},
		{"backspace edits the line",
			steps(typed("helpx\x7f"), typed(ptyEnter)), 0, []string{"help"}},
		{"a single pasted line, then Enter",
			[]ptyStep{{"one pasted line", 200 * time.Millisecond}, {ptyEnter, 0}}, 0, []string{"one pasted line"}},
		// #4203: a CR LF line ending is one Enter, not two lines.
		{"line ending CR LF, one write",
			[]ptyStep{{"hello\r\n", 0}}, 0, []string{"hello"}},
		{"typed line ending CR LF",
			steps(typed("hello"), typed("\r\n")), 0, []string{"hello"}},
		{"two lines ending CR LF are still multi-line",
			[]ptyStep{{"l1\r\nl2\r\n", 0}}, 1, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sent, out := runPTYChat(t, c.input)
			got := strings.Count(out, errChatMultiLine.Error())
			if got < c.refused || (c.refused == 0 && got != 0) {
				t.Errorf("multi-line refusals = %d, want %d", got, c.refused)
			}
			if strings.Join(sent, "\x00") != strings.Join(c.sent, "\x00") {
				t.Errorf("sent to claude %q, want %q", sent, c.sent)
			}
			if strings.Contains(out, "\x1b[200~") || strings.Contains(strings.Join(sent, ""), "\x1b") {
				t.Errorf("escape bytes leaked: sent %q", sent)
			}
		})
	}
}

// Criterion: a signal while the terminal is out of line mode restores it
// before the process exits; SIGQUIT included (#4203).
func TestChat_PTYSignalRestoresTerminal(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGQUIT} {
		t.Run(sig.String(), func(t *testing.T) { testChatPTYSignal(t, sig) })
	}
}

func testChatPTYSignal(t *testing.T, sig syscall.Signal) {
	master, slave, drawn := openPTYCapture(t)
	before := ptyTermios(t, slave)
	exited := make(chan int, 1)
	old := guardrailChatExit
	guardrailChatExit = func(code int) { exited <- code }
	t.Cleanup(func() { guardrailChatExit = old })

	fc := &fakeClaude{}
	s, _, _ := chatTestSession(t, fc)
	var redirected bytes.Buffer // stderr sent to a file
	s.errOut = &redirected
	done := make(chan error, 1)
	go func() {
		done <- runChatInteractive(s, newChatInput(slave, chatPasteGrace), slave, func(p string) error { return s.turn(context.Background(), p) })
	}()
	waitPTYRaw(t, slave)
	must(t, syscall.Kill(os.Getpid(), sig))
	select {
	case code := <-exited:
		if code != 128+int(sig) {
			t.Errorf("exit status %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("no exit on %v", sig)
	}
	if after := ptyTermios(t, slave); after.Lflag != before.Lflag || after.Iflag != before.Iflag {
		t.Errorf("terminal not restored on a signal")
	}
	// The paste-off sent on a signal goes to the terminal, not to stderr (#4237).
	waitDrawn(t, drawn, "\x1b[?2004l")
	if strings.Contains(redirected.String(), "\x1b[?2004") {
		t.Errorf("paste toggle reached stderr on a signal: %q", redirected.String())
	}
	// The process would be gone by now; end the loop the test left running.
	// Its read began in raw mode, so an end of input typed now in line mode
	// is not seen: send an empty line. The loop then may not enter raw mode
	// again (#4238), so it stops at the next prompt.
	_, err := master.WriteString("\n")
	must(t, err)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("loop still running")
	}
	if after := ptyTermios(t, slave); after.Lflag != before.Lflag || after.Iflag != before.Iflag {
		t.Errorf("terminal left raw after the loop ended on a signal")
	}
	if len(fc.calls) != 0 {
		t.Errorf("claude ran: %+v", fc.calls)
	}
}

// Criterion (#4202): the editor echoes typed input to the terminal device, so
// a redirect of stderr never captures the prompt, secret included.
func TestChat_PTYEchoNotOnStderr(t *testing.T) {
	master, slave, drawn := openPTYCapture(t)
	fc := &fakeClaude{}
	s, _, _ := chatTestSession(t, fc)
	var redirected bytes.Buffer // stderr sent to a file
	s.errOut = &redirected
	in := newChatInput(slave, chatPasteGrace)
	done := make(chan error, 1)
	go func() {
		done <- runChatInteractive(s, in, slave, func(p string) error { return s.turn(context.Background(), p) })
	}()
	waitPTYRaw(t, slave)
	const secret = "sk-test-0123456789abcdefSECRET"
	for _, st := range steps(typed("my key is "+secret), []ptyStep{{ptyEnter, 0}}) {
		_, err := master.WriteString(st.data)
		must(t, err)
		time.Sleep(st.pause)
	}
	time.Sleep(chatPastedLineGrace + 300*time.Millisecond)
	waitPTYRaw(t, slave)
	_, err := master.WriteString("\x04")
	must(t, err)
	select {
	case err := <-done:
		must(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("the prompt loop did not end on Ctrl-D")
	}
	if strings.Contains(redirected.String(), "SECRET") || strings.Contains(redirected.String(), "my key") {
		t.Errorf("typed input reached stderr: %q", redirected.String())
	}
	if !strings.Contains(drawn(), "my key is "+secret) {
		t.Errorf("typed input was not echoed to the terminal: %q", drawn())
	}
}

// waitDrawn polls the pty capture until it contains want, failing at a
// deadline, and returns what was drawn.
func waitDrawn(t *testing.T, drawn func() string, want string) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		d := drawn()
		if strings.Contains(d, want) {
			return d
		}
		if time.Now().After(deadline) {
			t.Fatalf("terminal never drew %q: %q", want, d)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Criterion (#4237): the prompt and the bracketed-paste toggles go to the
// terminal device, not stderr, so with stderr redirected the prompt still
// shows, paste mode is switched on and off there, and a bracketed multi-line
// paste is accepted.
func TestChat_PTYPromptAndPasteModeNotOnStderr(t *testing.T) {
	master, slave, drawn := openPTYCapture(t)
	fc := &fakeClaude{}
	s, _, _ := chatTestSession(t, fc)
	var redirected bytes.Buffer // stderr sent to a file
	s.errOut = &redirected
	in := newChatInput(slave, chatPasteGrace)
	done := make(chan error, 1)
	go func() {
		done <- runChatInteractive(s, in, slave, func(p string) error { return s.turn(context.Background(), p) })
	}()
	waitPTYRaw(t, slave)
	_, err := master.WriteString(ptyPS + "line one\nline two" + ptyPE + ptyEnter)
	must(t, err)
	time.Sleep(chatPastedLineGrace + 300*time.Millisecond)
	waitPTYRaw(t, slave)
	_, err = master.WriteString("\x04")
	must(t, err)
	select {
	case err := <-done:
		must(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("the prompt loop did not end on Ctrl-D")
	}
	if strings.Contains(redirected.String(), "\x1b[?2004") || strings.Contains(redirected.String(), "> ") {
		t.Errorf("prompt or paste toggle reached stderr: %q", redirected.String())
	}
	// The capture goroutine may not have read the last writes yet.
	d := waitDrawn(t, drawn, "\x1b[?2004l")
	for _, want := range []string{"> ", "\x1b[?2004h", "\x1b[?2004l"} {
		if !strings.Contains(d, want) {
			t.Errorf("terminal did not draw %q: %q", want, d)
		}
	}
	if len(fc.calls) != 1 || fc.calls[0].stdin != "line one\nline two" {
		t.Errorf("the bracketed paste was not accepted whole: %+v", fc.calls)
	}
}

// A read-only stdin terminal (`chat < /dev/tty`) cannot be echoed to: the echo
// moves to the controlling terminal when there is one and is skipped when not,
// but is never sent to the read-only file nor to stderr.
func TestChat_PTYEchoTerminalReadOnly(t *testing.T) {
	_, slave := openPTY(t)
	rw, closeRW := chatEchoTerminal(slave)
	defer closeRW()
	if rw != io.Writer(slave) {
		t.Errorf("a writable terminal should be echoed to directly, got %v", rw)
	}
	ro, err := os.OpenFile(slave.Name(), os.O_RDONLY|syscall.O_NOCTTY, 0)
	must(t, err)
	defer func() { _ = ro.Close() }()
	w, closeW := chatEchoTerminal(ro)
	defer closeW()
	if w == io.Writer(ro) {
		t.Error("a read-only terminal was chosen as the echo target")
	}
}

// Criterion (#4203): Ctrl-C ends the session even inside a bracketed paste
// whose end marker never comes; Ctrl-D there is not needed to get out.
func TestChat_PTYCtrlCEndsUnterminatedPaste(t *testing.T) {
	master, slave := openPTY(t)
	before := ptyTermios(t, slave)
	fc := &fakeClaude{}
	s, _, _ := chatTestSession(t, fc)
	done := make(chan error, 1)
	go func() {
		done <- runChatInteractive(s, newChatInput(slave, chatPasteGrace), slave, func(p string) error { return s.turn(context.Background(), p) })
	}()
	waitPTYRaw(t, slave)
	for _, st := range []ptyStep{{ptyPS + "pasted text, no end marker\r", 100 * time.Millisecond}, {"\x03", 0}} {
		_, err := master.WriteString(st.data)
		must(t, err)
		time.Sleep(st.pause)
	}
	select {
	case err := <-done:
		must(t, err)
	case <-time.After(5 * time.Second):
		// Free the loop so the test can finish: end the paste, then Ctrl-D.
		_, _ = master.WriteString(ptyPE + "\x15\x04")
		t.Fatal("Ctrl-C inside an unterminated paste did not end the session")
	}
	if after := ptyTermios(t, slave); after.Lflag != before.Lflag || after.Iflag != before.Iflag || after.Oflag != before.Oflag {
		t.Errorf("terminal not restored: before %+v after %+v", before, after)
	}
	if len(fc.calls) != 0 {
		t.Errorf("claude ran: %+v", fc.calls)
	}
}

// Criterion (#4238): Ctrl-C ends the session when it arrives in the input
// discarded after an Enter: in the same read as the extra input, or while
// that input is being drained.
func TestChat_PTYCtrlCInDiscardedInput(t *testing.T) {
	cases := []struct {
		name  string
		input []ptyStep
	}{
		{"in the same read as the extra input", []ptyStep{{"l1\nl2\x03", 0}}},
		{"while the extra input is drained", []ptyStep{{"l1\nl2\n", 100 * time.Millisecond}, {"\x03", 0}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			master, slave := openPTY(t)
			before := ptyTermios(t, slave)
			fc := &fakeClaude{}
			s, _, _ := chatTestSession(t, fc)
			done := make(chan error, 1)
			go func() {
				done <- runChatInteractive(s, newChatInput(slave, chatPasteGrace), slave, func(p string) error { return s.turn(context.Background(), p) })
			}()
			waitPTYRaw(t, slave)
			for _, st := range c.input {
				_, err := master.WriteString(st.data)
				must(t, err)
				time.Sleep(st.pause)
			}
			select {
			case err := <-done:
				must(t, err)
			case <-time.After(3 * time.Second):
				// Free the loop so the test can finish.
				waitPTYRaw(t, slave)
				_, _ = master.WriteString("\x04")
				<-done
				t.Fatal("a Ctrl-C in discarded input did not end the session")
			}
			if after := ptyTermios(t, slave); after.Lflag != before.Lflag || after.Iflag != before.Iflag || after.Oflag != before.Oflag {
				t.Errorf("terminal not restored: before %+v after %+v", before, after)
			}
			if len(fc.calls) != 0 {
				t.Errorf("claude ran: %+v", fc.calls)
			}
		})
	}
}

// Criterion (#4238): the LF of a CR LF Enter that arrives after the grace,
// when the next prompt is already open, is that CR's continuation: it is not
// an empty Enter, and what is typed right behind it is not refused as
// multi-line.
func TestChat_PTYLateLFAfterCR(t *testing.T) {
	in := steps(typed("hello"), []ptyStep{{ptyEnter, 300 * time.Millisecond}},
		[]ptyStep{{"\nworld", 100 * time.Millisecond}, {ptyEnter, 0}})
	sent, out := runPTYChat(t, in)
	if strings.Contains(out, errChatMultiLine.Error()) {
		t.Errorf("input after a late LF was refused as multi-line: %q", out)
	}
	if strings.Join(sent, "\x00") != "hello\x00world" {
		t.Errorf("sent to claude %q, want [hello world]", sent)
	}
}

// Criterion (#4238): a signal that arrives while a turn runs restores the
// terminal, and the loop cannot put it back in raw mode before the process
// exits.
func TestChat_PTYSignalDuringTurn(t *testing.T) {
	master, slave := openPTY(t)
	before := ptyTermios(t, slave)
	exited := make(chan int, 1)
	old := guardrailChatExit
	guardrailChatExit = func(code int) { exited <- code }
	t.Cleanup(func() { guardrailChatExit = old })

	fc := &fakeClaude{}
	s, _, _ := chatTestSession(t, fc)
	inTurn, release := make(chan string, 1), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- runChatInteractive(s, newChatInput(slave, chatPasteGrace), slave, func(p string) error {
			inTurn <- p
			<-release
			return nil
		})
	}()
	waitPTYRaw(t, slave)
	for _, st := range steps(typed("hi"), typed(ptyEnter)) {
		_, err := master.WriteString(st.data)
		must(t, err)
		time.Sleep(st.pause)
	}
	select {
	case <-inTurn:
	case <-time.After(5 * time.Second):
		t.Fatal("the turn never started")
	}
	must(t, syscall.Kill(os.Getpid(), syscall.SIGTERM))
	select {
	case code := <-exited:
		if code != 128+int(syscall.SIGTERM) {
			t.Errorf("exit status %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no exit on SIGTERM")
	}
	// The turn ends after the restore, while the process would be exiting.
	// The loop must not take the terminal out of line mode again.
	close(release)
	deadline := time.Now().Add(chatPastedLineGrace)
	for time.Now().Before(deadline) {
		if after := ptyTermios(t, slave); after.Lflag != before.Lflag || after.Iflag != before.Iflag || after.Oflag != before.Oflag {
			_, _ = master.WriteString("\x04") // free a loop now reading in raw mode
			t.Fatalf("raw mode restarted after the signal restore: before %+v after %+v", before, after)
		}
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		_, _ = master.WriteString("\n\x04")
		t.Error("the loop did not stop after the signal")
	}
}
