package runhook

import (
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// A commit message is data git stores. The effect guards must not read it as
// shell text: an e-mail trailer is not a redirect.
func TestDecide_CommitMessageIsNotShell(t *testing.T) {
	const trailer = "Co-Authored-By: A <a@example.com>"
	heredoc := func(body string) string {
		return "git commit -m \"$(cat <<'EOF'\n" + body + "\nEOF\n)\""
	}
	for _, cmd := range []string{
		`git commit -m "x <a@example.com>"`,
		`git commit -m 'handle List<BigDecimal>'`,
		`git commit -m 'use ` + "`x`" + ` <a@example.com>'`,
		`git commit -m "x" -m "` + trailer + `"`,
		"git commit -m \"subject\n\n" + trailer + "\"",
		`git commit -am "x <a@example.com>"`,
		`git commit --message "x <a@example.com>"`,
		`git commit --message="x <a@example.com>"`,
		`git commit -m "x" --trailer "` + trailer + `"`,
		`git commit -m "x" --trailer="` + trailer + `"`,
		`git commit -m "x" --author="A <a@example.com>"`,
		`git commit -m "x" --author "A <a@example.com>"`,
		`git -C repo commit -m "x <a@example.com>"`,
		`git add -A && git commit -m "x <a@example.com>"`,
		`git commit -m 'x <a@example.com>' 2>&1 | tail -5`,
		`git commit --amend --no-edit --trailer "` + trailer + `"`,
		`git commit --allow-empty -s --no-verify -qm "x <a@example.com>"`,
		`git commit -m "x <a@example.com>" -- file.go`,
		heredoc("subject\n\n" + trailer),
		heredoc("subject (see `Foo`, $HOME)\n\nnever sudo this\n\n" + trailer),
	} {
		if reason, guarded := guarded(cmd); guarded {
			t.Errorf("%q: refused by %q, want no guard", cmd, reason)
		}
	}
}

// Everything the shell would still run, or write, stays guarded.
func TestDecide_CommitMessageExemptionIsNarrow(t *testing.T) {
	for _, cmd := range []string{
		// a live substitution inside the message
		`git commit -m "$(echo x > /etc/passwd)"`,
		"git commit -m \"`echo x > /etc/passwd`\"",
		`git commit -m "$(cat ~/.ssh/id_rsa)"`,
		`git commit --trailer="$(sudo id)"`,
		// a real redirect on the commit itself
		`git commit -m "x" > /etc/passwd`,
		// the heredoc ends early and a command follows it
		"git commit -m \"$(cat <<'EOF'\nx\nEOF\necho y > /etc/passwd\nEOF\n)\"",
		// the delimiter is unquoted, so the body expands
		"git commit -m \"$(cat <<EOF\n$(echo y > /etc/passwd)\nEOF\n)\"",
		// a second command after the heredoc, inside the substitution
		"git commit -m \"$(cat <<'EOF'\nx\nEOF\n) $(echo y > /etc/passwd)\"",
		// a shell may end the heredoc at `EOF)`
		"git commit -m \"$(cat <<'EOF'\nx\nEOF) > /etc/passwd #\nEOF\n)\"",
		// ParseCommand reads these differently from the shell: a later line runs
		"true # ; git commit -m '\necho y > /etc/passwd\n# '",
		"cat <<E\ngit commit -m '\nE\necho y > /etc/passwd\n# '",
		"echo \"$(echo \"; git commit -m '\")\"\necho y > /etc/passwd\ntrue \\'",
		// the commit's output is run
		`git commit -m 'x; echo y > /etc/passwd' | sh`,
		`git commit -m 'x; echo y > /etc/passwd' | cat | bash`,
		// -m is here the value of another option, so what follows is a path
		`git commit -F -m /etc/shadow`,
		`git commit -aF -m /etc/shadow`,
		`git commit --file -m /etc/shadow`,
		`git commit -t -m /etc/shadow`,
		// git accepts an abbreviated option name, so `--fil` consumes -m as a
		// value and the later word is a file git reads
		`git commit --allow-empty --fil -m --file=/etc/shadow`,
		`git commit --templat -m /etc/shadow`,
		`git commit --pathspec-from-f -m /etc/shadow`,
		// an option the reader does not know leaves every message guarded
		`git commit --unknown -m "x > /etc/passwd"`,
		`git commit -m "x > /etc/passwd" --unknown`,
		`git commit -S -m "x > /etc/passwd"`,
		// not a commit message
		`sh -c "echo x > /etc/passwd"`,
		`git log -m "x > /etc/passwd"`,
		`git commit -F "x > /etc/passwd"`,
		`git commit -- -m "x > /etc/passwd"`,
		`echo -m "x > /etc/passwd"`,
		`sh -c "git commit -m x > /etc/passwd"`,
	} {
		if _, ok := guarded(cmd); !ok {
			t.Errorf("%q: allowed, want a guard", cmd)
		}
	}
}

// `2>&1` followed by more text is one redirect word to the shell, which the
// strict reader must not split in two.
func TestReadPlainLine_DuplicationMustEndItsWord(t *testing.T) {
	for _, line := range []string{`echo 2>&1"abc"`, `echo 2>&1''`, `echo 2>&1abc`} {
		if _, ok := readPlainLine(line); ok {
			t.Errorf("%q: read, want refused", line)
		}
	}
	for _, line := range []string{`echo 2>&1`, `echo 2>&1 | tail`, `echo 2>&1;echo`} {
		if _, ok := readPlainLine(line); !ok {
			t.Errorf("%q: refused, want read", line)
		}
	}
}

// guarded reports whether Decide refused cmd by an effect guard, and why.
func guarded(cmd string) (string, bool) {
	d := Decide(Config{ToolAccess: pb.BoxToolAccess_BOX_TOOL_ACCESS_BUILD_TOOLS}, cmd)
	return d.Reason, d.Class == pb.AgentCommandClass_AGENT_COMMAND_CLASS_GUARDED
}
