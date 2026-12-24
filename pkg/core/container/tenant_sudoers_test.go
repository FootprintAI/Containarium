package container

import (
	"errors"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// currentWrapper and oldWrapper are trimmed copies of the two containarium-shell
// generations: the current one (#4545) runs only `incus info` and `incus exec`;
// the one installed by v0.159.0 and earlier also starts the box and writes its
// config itself.
const (
	currentWrapper = `#!/bin/bash
# wake-on-SSH: the daemon starts it, never this wrapper (#4530)
sudo incus info "$CONTAINER" &>/dev/null
/usr/local/bin/containariumd ssh-wake </dev/null >&2
exec sudo incus exec "$CONTAINER" -t -- su -l "$USERNAME"
`
	oldWrapper = `#!/bin/bash
sudo incus info "$CONTAINER" &>/dev/null
    sudo incus start "$CONTAINER" >/dev/null 2>&1
    sudo incus config set "$CONTAINER" user.containarium.last_started_at "$(date +%s)"
exec sudo incus exec "$CONTAINER" -t -- su -l "$USERNAME"
`
	// oldPeerWrapper is the wrapper setup-peer-user.sh installed before
	// #4555: for a collaborator login it first probes "<login>-container",
	// a name the narrow entry does not list.
	oldPeerWrapper = `#!/bin/bash
USERNAME="$(whoami)"
CONTAINER="${USERNAME}-container"
if ! sudo incus info "$CONTAINER" &>/dev/null; then
    STRIPPED="${USERNAME%-*}"
    if [ "$STRIPPED" != "$USERNAME" ] && sudo incus info "$STRIPPED" &>/dev/null; then
        CONTAINER="$STRIPPED"
    fi
fi
exec sudo incus exec "$CONTAINER" -t -- su -l "$USERNAME"
`
)

// useTempSudoers points the sudoers directory, the wrapper path and the
// visudo check at test doubles. wrapper "" means no wrapper is installed.
func useTempSudoers(t *testing.T, wrapper string, check func(string) error) string {
	t.Helper()
	dir := t.TempDir()
	wrapperFile := filepath.Join(t.TempDir(), "containarium-shell")
	if wrapper != "" {
		if err := os.WriteFile(wrapperFile, []byte(wrapper), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	oldDir, oldWrapperPath, oldCheck, oldBox := sudoersDir, tenantWrapperPath, visudoCheck, tenantBoxExists
	sudoersDir, tenantWrapperPath, visudoCheck = dir, wrapperFile, check
	tenantBoxExists = func(string) (bool, error) { return false, nil }
	t.Cleanup(func() {
		sudoersDir, tenantWrapperPath, visudoCheck, tenantBoxExists = oldDir, oldWrapperPath, oldCheck, oldBox
	})
	return dir
}

func okVisudo(string) error { return nil }

func writeEntry(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o440); err != nil {
		t.Fatal(err)
	}
	return p
}

func readEntry(t *testing.T, dir, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(b)
}

func onlyFiles(t *testing.T, dir string, want ...string) {
	t.Helper()
	entries, _ := os.ReadDir(dir)
	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("files in sudoers dir = %v, want %v (a temp file left behind?)", got, want)
	}
}

// #4544 criterion 1: the entry allows exec and info, nothing else, on the
// account's own container. The container comes from naming.BoxOwnerForLogin,
// the rule the login wrapper and the collaborator code use, so this also pins
// that a collaborator login reaches the owner's container and no other.
func TestTenantSudoersContent_OnlyExecAndInfoOnOwnContainer(t *testing.T) {
	for login, want := range map[string]string{
		"alice":               "alice ALL=(root) NOPASSWD: /usr/bin/incus info alice-container, /usr/bin/incus exec alice-container *\n",
		"alice-container-bob": "alice-container-bob ALL=(root) NOPASSWD: /usr/bin/incus info alice-container, /usr/bin/incus exec alice-container *\n",
	} {
		if got := tenantSudoersContent(login); got != want {
			t.Errorf("tenantSudoersContent(%q) =\n  %q\nwant\n  %q", login, got, want)
		}
	}
	for _, banned := range []string{" start ", " config "} {
		if strings.Contains(tenantSudoersContent("alice"), banned) {
			t.Errorf("entry grants %q, which the current wrapper never runs", banned)
		}
	}
}

// #4544 criterion 2: a wrapper that still starts or reconfigures the box, or
// cannot be read, needs the old entry; no wrapper or the current one does not.
// A wrapper is read as current only when every incus call is `info` or `exec`
// on "$CONTAINER" and CONTAINER is only ever the login's or the owner's box;
// anything the check cannot recognise keeps the old entry.
//
// The same table drives the script's awk rule (tenant_wrapper_is_current in
// scripts/setup-peer-user.sh), so the two cannot drift.
var wrapperRuleCases = []struct {
	name, body string
	broad      bool
}{
	{"current wrapper", currentWrapper, false},
	{"old wrapper", oldWrapper, true},
	{"config only", "sudo incus config unset \"$C\" user.containarium.stopped_at\n", true},
	{"mention in a comment only", "# we used to run: sudo incus start \"$C\"\nsudo incus info \"$CONTAINER\"\n", false},
	{"a word containing incus is not an incus call", "command myincus start x\nsudo incus info \"$CONTAINER\"\n", false},
	{"owner mapping is current", "CONTAINER=\"${USERNAME}-container\"\ncase \"$USERNAME\" in\n    *-container-*) CONTAINER=\"${USERNAME%-container-*}-container\" ;;\nesac\nsudo incus exec \"$CONTAINER\" -t -- su -l \"$USERNAME\"\n", false},
	{"old peer wrapper probes another name", oldPeerWrapper, true},
	{"another subcommand", "sudo incus info \"$CONTAINER\"\nsudo incus list\n", true},
	{"another instance", "sudo incus exec \"$OTHER\" -- true\n", true},
	{"CONTAINER set to something else", "CONTAINER=\"$1\"\nsudo incus exec \"$CONTAINER\" -- true\n", true},
	{"no incus call at all", "#!/bin/bash\nexec /bin/false\n", true},
	// Forms of a hand-edited wrapper the rule cannot follow keep the broad
	// entry (S9): each is the current wrapper plus one line.
	{"quoted incus", currentWrapper + "sudo \"incus\" start \"$CONTAINER\"\n", true},
	{"quoted absolute path", currentWrapper + "sudo \"/usr/bin/incus\" start \"$CONTAINER\"\n", true},
	{"command in a variable", currentWrapper + "INCUS=/usr/bin/incus\nsudo $INCUS start \"$CONTAINER\"\n", true},
	{"sudo and incus in a variable", currentWrapper + "I=\"sudo incus\"\n$I start \"$CONTAINER\"\n", true},
	{"command name built at the sudo call", currentWrapper + "X=inc\nsudo ${X}us start \"$CONTAINER\"\n", true},
	{"alias", currentWrapper + "alias i='sudo incus'\ni start \"$CONTAINER\"\n", true},
	{"eval of a split string", currentWrapper + "eval \"sudo inc\"\"us start \\\"$CONTAINER\\\"\"\n", true},
	{"incus at a continued line end", currentWrapper + "sudo incus\\\n    start \"$CONTAINER\"\n", true},
	{"call after a quoted hash", currentWrapper + "echo \" #\"; sudo incus start \"$CONTAINER\"\n", true},
	{"call in a trailing comment is read as code", currentWrapper + "true # sudo incus start \"$CONTAINER\"\n", true},
	{"CONTAINER appended to", currentWrapper + "CONTAINER+=\"-other\"\n", true},
	{"CONTAINER read", currentWrapper + "read -r CONTAINER\n", true},
	{"CONTAINER assigned by expansion", currentWrapper + ": \"${CONTAINER:=other}\"\n", true},
	{"info with an option", currentWrapper + "sudo incus info \"$CONTAINER\" --show-log\n", true},
	{"sudo runs something else", currentWrapper + "sudo systemctl restart ssh\n", true},
	{"info piped and redirected is current", "IP=$(/usr/bin/incus info \"${CONTAINER}\" 2>/dev/null | head -1)\nif ! sudo incus info $CONTAINER &>/dev/null; then exit 1; fi\nexec sudo incus exec \"$CONTAINER\" -t -- su -l \"$USERNAME\"\n", false},
	{"a word starting with incus is not an incus call", "command incusx start x\nsudo incus info \"$CONTAINER\"\n", false},
	{"incus in a path reads as old (safe side)", currentWrapper + "[ -S /var/lib/incus/unix.socket ] || exit 1\n", true},
	{"instance directly followed by ; reads as old (safe side)", currentWrapper + "if sudo incus info \"$CONTAINER\"; then true; fi\n", true},
	// S13: USERNAME, which CONTAINER is built from, may be set only as the
	// repo wrappers set it.
	{"USERNAME from the login is current", "USERNAME=\"$(whoami)\"\nCONTAINER=\"${USERNAME}-container\"\nsudo incus info \"$CONTAINER\" &>/dev/null\nexec sudo incus exec \"$CONTAINER\" -t -- su -l \"$USERNAME\"\n", false},
	{"USERNAME from an argument", "USERNAME=\"$1\"\n" + currentWrapper, true},
	{"USERNAME rewritten", "USERNAME=\"$(whoami)\"\nUSERNAME=\"${USERNAME#ssh-}\"\n" + currentWrapper, true},
	{"USERNAME fixed", "USERNAME=shared\n" + currentWrapper, true},
	{"USERNAME read", "read -r USERNAME\n" + currentWrapper, true},
	// S13: `info <c>` takes only redirections up to the end of the command.
	{"info option after a redirection", currentWrapper + "sudo incus info \"$CONTAINER\" >/dev/null --show-log\n", true},
	{"info option after 2>&1", currentWrapper + "sudo incus info \"$CONTAINER\" 2>&1 --resources\n", true},
	{"info option after an input redirection", currentWrapper + "sudo incus info \"$CONTAINER\" </dev/null --show-log\n", true},
	{"info continued after a redirection", currentWrapper + "sudo incus info \"$CONTAINER\" 2>/dev/null \\\n    --show-log\n", true},
	{"info with spaced redirections then a pipe is current", "sudo incus info \"$CONTAINER\" 2> /dev/null < /dev/null | grep -q RUNNING\n", false},
	// S15: `&>` is a redirection, not the end of the command, and a
	// redirection target does not swallow a continuation backslash.
	{"info option after &>", currentWrapper + "sudo incus info \"$CONTAINER\" &>/dev/null --show-log\n", true},
	{"info option after &> and a blank", currentWrapper + "sudo incus info \"$CONTAINER\" &> /dev/null --show-log\n", true},
	{"info option after &>>", currentWrapper + "sudo incus info \"$CONTAINER\" &>>/x --show-log\n", true},
	{"info option after two redirections", currentWrapper + "sudo incus info \"$CONTAINER\" >/dev/null &>/dev/null --show-log\n", true},
	{"info continued right after a redirection target", currentWrapper + "sudo incus info \"$CONTAINER\" >/dev/null\\\n    --show-log\n", true},
	{"info continued right after 2>&1", currentWrapper + "sudo incus info \"$CONTAINER\" 2>&1\\\n    --resources\n", true},
	// S15 remainder: bash joins `&\` + newline + `>` into `&>`.
	{"info: & continued into >", currentWrapper + "sudo incus info \"$CONTAINER\" &\\\n>/dev/null --show-log\n", true},
	{"info: & continued into >>", currentWrapper + "sudo incus info \"$CONTAINER\" &\\\n>>/x --show-log\n", true},
	{"info: redirection then & continued into >", currentWrapper + "sudo incus info \"$CONTAINER\" >/dev/null &\\\n>/x --show-log\n", true},
	{"info: 2>&1 then & continued into >", currentWrapper + "sudo incus info \"$CONTAINER\" 2>&1 &\\\n> /x --resources\n", true},
	// S17: bash drops a NUL byte, so a NUL can hide an operator or split a
	// name; a wrapper with a NUL anywhere reads as old.
	{"NUL inside &>", currentWrapper + "sudo incus info \"$CONTAINER\" &\x00>/dev/null --show-log\n", true},
	{"NUL before a continued >", currentWrapper + "sudo incus info \"$CONTAINER\" &\x00\\\n>/x --show-log\n", true},
	{"NUL inside sudo and incus", currentWrapper + "su\x00do inc\x00us start x\n", true},
	{"info then && is current", "sudo incus info \"$CONTAINER\" &>/dev/null && echo up\nexec sudo incus exec \"$CONTAINER\" -t -- su -l \"$USERNAME\"\n", false},
	// S13 remainder, the cheap forms: an empty expansion after a word
	// character, a backslash-newline right after one, brace or glob syntax
	// right after one.
	{"sudo split by empty backticks", currentWrapper + "su``do /usr/bin/inc``us start \"$CONTAINER\"\n", true},
	{"sudo split by $!", currentWrapper + "su$!do inc$!us start \"$CONTAINER\"\n", true},
	{"CONTAINER split by $*", currentWrapper + "read -r CONT$*AINER\n", true},
	{"sudo split over a continued line", currentWrapper + "su\\\ndo inc\\\nus start \"$CONTAINER\"\n", true},
	{"USERNAME split over a continued line", "USER\\\nNAME=other\n" + currentWrapper, true},
	{"sudo built by brace expansion", currentWrapper + "s{ud,ud}o inc{u,u}s start x\n", true},
	{"CONTAINER built by brace expansion", currentWrapper + "declare CONTAINE{R,R}=other\n", true},
	{"sudo matched by a glob", currentWrapper + "/usr/bin/sud[o] /usr/bin/incu[s] start \"$CONTAINER\"\n", true},
	// S16: the split-word check is per line, so these harmless edits read as
	// old too (safe side; the fragment says so and how to avoid it).
	{"harmless: printf with an escape", currentWrapper + "printf \"hello\\n\"\n", true},
	{"harmless: an apostrophe in a message", currentWrapper + "echo \"can't reach box\"\n", true},
	{"harmless: a command substitution after a word", currentWrapper + "LOG=/tmp/x$(date +%s)\n", true},
	{"harmless: an expansion after a word", currentWrapper + "F=/var/log/x${N}.log\n", true},
	// S13: a name hidden by quoting or escaping inside a word.
	{"sudo and incus split by quotes", currentWrapper + "su\"\"do inc\"\"us start \"$CONTAINER\"\n", true},
	{"sudo and incus split by backslashes", currentWrapper + "s\\udo in\\cus start \"$CONTAINER\"\n", true},
	{"CONTAINER name split by a quote", currentWrapper + "read -r C\"ONTAINER\"\n", true},
	{"CONTAINER name split by an expansion", currentWrapper + "declare \"CONT${x}AINER=other\"\n", true},
	{"CRLF line ends", strings.ReplaceAll("CONTAINER=\"${USERNAME}-container\"\nsudo incus info \"$CONTAINER\"\n", "\n", "\r\n"), true},
}

func TestTenantWrapperNeedsBroadEntry(t *testing.T) {
	for _, tt := range wrapperRuleCases {
		t.Run(tt.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "containarium-shell")
			if err := os.WriteFile(p, []byte(tt.body), 0o755); err != nil {
				t.Fatal(err)
			}
			got, why := tenantWrapperNeedsBroadEntry(p)
			if got != tt.broad {
				t.Errorf("needsBroad = %v (%s), want %v", got, why, tt.broad)
			}
		})
	}
	if got, _ := tenantWrapperNeedsBroadEntry(filepath.Join(t.TempDir(), "missing")); got {
		t.Error("no wrapper installed must allow the narrow entry")
	}
	if got, why := tenantWrapperNeedsBroadEntry(t.TempDir()); !got || why == "" {
		t.Errorf("an unreadable wrapper must keep the broad entry with a reason, got %v %q", got, why)
	}
}

// S16: the reason names the whole line the rule did not recognise, quoted
// and bounded, and its number, not only the characters it matched.
func TestTenantWrapperNeedsBroadEntry_ReasonQuotesTheLine(t *testing.T) {
	p := filepath.Join(t.TempDir(), "containarium-shell")
	long := "echo \"" + strings.Repeat("x", 400) + "\"\n"
	body := currentWrapper + "echo \"can't reach box\"\n"
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	broad, why := tenantWrapperNeedsBroadEntry(p)
	if !broad || !strings.Contains(why, "line 6 ") || !strings.Contains(why, `"echo \"can't reach box\""`) {
		t.Errorf("reason %q does not name line 6 and quote it", why)
	}
	if err := os.WriteFile(p, []byte(currentWrapper+"sudo incus start \"$CONTAINER\" "+long), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, why := tenantWrapperNeedsBroadEntry(p); len(why) > 400 || !strings.Contains(why, "...") {
		t.Errorf("a long line is not bounded in the reason (%d bytes): %q", len(why), why)
	}
}

// The reason quotes what came from the wrapper (the line and the matched
// text) once, and the warning logs the reason as it is: a control byte is
// escaped exactly once, never raw and never doubled.
func TestTenantWrapperNeedsBroadEntry_ReasonQuotesControlBytes(t *testing.T) {
	p := filepath.Join(t.TempDir(), "containarium-shell")
	if err := os.WriteFile(p, []byte(currentWrapper+"echo a$\x1b[2J\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	broad, why := tenantWrapperNeedsBroadEntry(p)
	if !broad {
		t.Fatal("want old")
	}
	var logged strings.Builder
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&logged)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) })
	logOldWrapperWarning(why, []string{"alice"})
	out := logged.String()
	want := `line 6 "echo a$\x1b[2J" splits a word with "a$\x1b"; keeping the broad`
	if strings.ContainsRune(out, 0x1b) || !strings.Contains(out, want) || strings.Contains(out, `\\x1b`) {
		t.Errorf("warning = %q, want it to contain %q (escaped once)", out, want)
	}
}

// The matched text is bounded like the line.
func TestTenantWrapperNeedsBroadEntry_ReasonBoundsTheMatch(t *testing.T) {
	p := filepath.Join(t.TempDir(), "containarium-shell")
	line := "a" + strings.Repeat("'", 10000) + "b\n"
	if err := os.WriteFile(p, []byte(currentWrapper+line), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, why := tenantWrapperNeedsBroadEntry(p); len(why) > 1000 {
		t.Errorf("reason is %d bytes; the match is not bounded", len(why))
	}
}

// The wrappers the repo installs today must be read as current; if one of them
// starts calling `incus start` again, this fails before the daemon narrows a
// host into a broken wake path.
func TestTenantWrapperNeedsBroadEntry_RepoWrappersAreCurrent(t *testing.T) {
	for script, re := range map[string]string{
		"scripts/setup-ssh-container-proxy.sh":                   `(?s)<< 'SHELLEOF'\n(.*?\n)SHELLEOF\n`,
		"scripts/setup-peer-user.sh":                             `(?s)<< 'SHELL'\n(.*?\n)SHELL\n`,
		"scripts/install-lab-phase-b.sh":                         `(?s)<<'SHELL'\n(.*?\n)SHELL\n`,
		"terraform/modules/containarium/scripts/startup-spot.sh": `(?s)containarium-shell <<'SHELLEOF'\n(.*?\n)SHELLEOF\n`,
	} {
		b, err := os.ReadFile(filepath.Join("..", "..", "..", filepath.FromSlash(script)))
		if err != nil {
			t.Fatal(err)
		}
		m := regexp.MustCompile(re).FindSubmatch(b)
		if m == nil {
			t.Fatalf("%s: wrapper heredoc not found", script)
		}
		body := m[1]
		if strings.HasPrefix(script, "terraform/") {
			// Terraform templatefile escaping: $${ and %%{ become ${ and %{ on the host.
			body = []byte(strings.NewReplacer("$${", "${", "%%{", "%{").Replace(string(body)))
		}
		p := filepath.Join(t.TempDir(), "containarium-shell")
		if err := os.WriteFile(p, body, 0o755); err != nil {
			t.Fatal(err)
		}
		if broad, why := tenantWrapperNeedsBroadEntry(p); broad {
			t.Errorf("%s installs a wrapper read as old (%s)", script, why)
		}
		if current, ok := scriptWrapperIsCurrent(t, string(body)); ok && !current {
			t.Errorf("%s installs a wrapper the script's rule reads as old", script)
		}
	}
}

// scriptWrapperIsCurrent runs tenant_wrapper_is_current, as shipped in
// scripts/setup-peer-user.sh, on body. ok is false when bash is missing.
func scriptWrapperIsCurrent(t *testing.T, body string) (current, ok bool) {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		return false, false
	}
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "scripts", "setup-peer-user.sh"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)# BEGIN write_tenant_sudoers\n(.*?)# END write_tenant_sudoers\n`).FindSubmatch(b)
	if m == nil {
		t.Fatal("write_tenant_sudoers block not found in setup-peer-user.sh")
	}
	p := filepath.Join(t.TempDir(), "containarium-shell")
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bash, "-c", string(m[1])+"\ntenant_wrapper_is_current \"$1\"\n", "bash", p)
	err = cmd.Run()
	var exitErr *exec.ExitError
	if err != nil && (!errors.As(err, &exitErr) || exitErr.ExitCode() != 1) {
		t.Fatalf("tenant_wrapper_is_current failed to run: %v", err)
	}
	return err == nil, true
}

// The script's awk rule gives the same answer as the daemon's on every row of
// wrapperRuleCases.
func TestSetupPeerUserScript_TenantWrapperIsCurrentAgreesWithDaemon(t *testing.T) {
	for _, tt := range wrapperRuleCases {
		t.Run(tt.name, func(t *testing.T) {
			current, ok := scriptWrapperIsCurrent(t, tt.body)
			if !ok {
				t.Skip("bash not installed")
			}
			if current == tt.broad {
				t.Errorf("script reads it as current=%v, want broad=%v", current, tt.broad)
			}
		})
	}
}

func TestEnsureTenantSudoers(t *testing.T) {
	narrow := tenantSudoersContent("alice")
	legacy := legacyTenantSudoersContent("alice")
	custom := "alice ALL=(root) NOPASSWD: /usr/bin/incus list\n"
	tests := []struct {
		name     string
		wrapper  string
		existing string // "" = no file
		created  bool
		want     string
		result   tenantSudoersResult
	}{
		{"new account, no wrapper", "", "", true, narrow, sudoersWritten},
		{"new account, current wrapper", currentWrapper, "", true, narrow, sudoersWritten},
		{"existing account without a file", currentWrapper, "", false, narrow, sudoersWritten},
		{"old broad entry is narrowed", currentWrapper, legacy, false, narrow, sudoersWritten},
		{"narrow entry is left as is", currentWrapper, narrow, false, narrow, sudoersUnchanged},
		{"old wrapper keeps the old entry", oldWrapper, legacy, false, legacy, sudoersKeptForOldWrapper},
		{"old wrapper, new account gets what the old wrapper needs", oldWrapper, "", true, legacy, sudoersKeptForOldWrapper},
		{"an entry of another shape is left alone", currentWrapper, custom, false, custom, sudoersLeftUnknown},
		// A deleted and recreated login must not inherit what was left
		// behind under its name.
		{"recreated login does not inherit an old broad file", currentWrapper, legacy, true, narrow, sudoersWritten},
		{"recreated login does not inherit an unknown file", currentWrapper, custom, true, narrow, sudoersWritten},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := useTempSudoers(t, tt.wrapper, okVisudo)
			if tt.existing != "" {
				writeEntry(t, dir, "containarium-alice", tt.existing)
			}
			res, err := ensureTenantSudoers("alice", tt.created)
			if err != nil {
				t.Fatal(err)
			}
			if res != tt.result {
				t.Errorf("result = %v, want %v", res, tt.result)
			}
			if got := readEntry(t, dir, "containarium-alice"); got != tt.want {
				t.Errorf("entry = %q, want %q", got, tt.want)
			}
			onlyFiles(t, dir, "containarium-alice")
		})
	}
}

// #4544 criterion 6: the login "incus" would name the shared rule's file.
func TestEnsureTenantSudoers_ReservedLoginNeverTouchesSharedRule(t *testing.T) {
	dir := useTempSudoers(t, currentWrapper, okVisudo)
	shared := "ALL ALL=(root) NOPASSWD: /usr/bin/incus exec *, /usr/bin/incus info *\n"
	writeEntry(t, dir, "containarium-incus", shared)
	for _, created := range []bool{true, false} {
		if _, err := ensureTenantSudoers("incus", created); !errors.Is(err, errReservedTenantLogin) {
			t.Errorf("created=%v: err = %v, want errReservedTenantLogin", created, err)
		}
	}
	if got := readEntry(t, dir, "containarium-incus"); got != shared {
		t.Errorf("the shared rule was changed: %q", got)
	}
	if _, err := ensureTenantSudoers("a b", true); err == nil {
		t.Error("an invalid username must be refused")
	}
}

func TestEnsureTenantSudoers_RejectedByVisudoKeepsOldFile(t *testing.T) {
	dir := useTempSudoers(t, currentWrapper, func(string) error { return errors.New("syntax error") })
	legacy := legacyTenantSudoersContent("alice")
	writeEntry(t, dir, "containarium-alice", legacy)
	if _, err := ensureTenantSudoers("alice", false); err == nil {
		t.Fatal("a rejected entry must be an error")
	}
	if got := readEntry(t, dir, "containarium-alice"); got != legacy {
		t.Errorf("the existing file changed after a failed check: %q", got)
	}
	if _, err := ensureTenantSudoers("bob", true); err == nil {
		t.Error("a new account must not get an unchecked entry")
	}
	onlyFiles(t, dir, "containarium-alice")
}

// The file visudo checks is a dot-named temp file (sudo's includedir skips
// names with a dot), unique per call, already at mode 0440.
func TestEnsureTenantSudoers_ChecksUniqueDotNamedTempFile(t *testing.T) {
	var seen []string
	dir := useTempSudoers(t, currentWrapper, func(p string) error {
		fi, err := os.Stat(p)
		if err != nil {
			return err
		}
		if fi.Mode().Perm() != 0o440 {
			t.Errorf("checked file mode = %v, want 0440", fi.Mode().Perm())
		}
		seen = append(seen, p)
		return nil
	})
	for _, created := range []bool{true, true} {
		if _, err := ensureTenantSudoers("alice", created); err != nil {
			t.Fatal(err)
		}
	}
	if len(seen) != 2 || seen[0] == seen[1] {
		t.Fatalf("temp names = %v, want two distinct names", seen)
	}
	for _, p := range seen {
		base := filepath.Base(p)
		if filepath.Dir(p) != dir || !strings.HasPrefix(base, ".containarium-alice.") {
			t.Errorf("temp file %q is not a dot-named file in the sudoers dir", p)
		}
	}
}

// #4544 criteria 3 and 4: at daemon start only an entry that is exactly the
// old line is rewritten; the shared rule, the reserved name, unknown shapes
// and names sudo ignores are left alone.
func TestNarrowTenantSudoersAtStart(t *testing.T) {
	shared := "ALL ALL=(root) NOPASSWD: /usr/bin/incus exec *, /usr/bin/incus info *\n"
	custom := "carol ALL=(root) NOPASSWD: /usr/bin/incus list\n"
	setup := func(t *testing.T, wrapper string) string {
		dir := useTempSudoers(t, wrapper, okVisudo)
		writeEntry(t, dir, "containarium-alice", legacyTenantSudoersContent("alice"))
		writeEntry(t, dir, "containarium-bob", tenantSudoersContent("bob"))
		writeEntry(t, dir, "containarium-carol", custom)
		writeEntry(t, dir, "containarium-incus", shared)
		writeEntry(t, dir, ".containarium-dave.tmp", legacyTenantSudoersContent("dave"))
		writeEntry(t, dir, "90-other", legacyTenantSudoersContent("other"))
		return dir
	}

	t.Run("current wrapper", func(t *testing.T) {
		dir := setup(t, currentWrapper)
		rep := narrowTenantSudoers()
		if strings.Join(rep.Narrowed, ",") != "alice" {
			t.Errorf("narrowed = %v, want [alice]", rep.Narrowed)
		}
		if strings.Join(rep.Unknown, ",") != "carol" {
			t.Errorf("unknown = %v, want [carol]", rep.Unknown)
		}
		for name, want := range map[string]string{
			"containarium-alice":     tenantSudoersContent("alice"),
			"containarium-bob":       tenantSudoersContent("bob"),
			"containarium-carol":     custom,
			"containarium-incus":     shared,
			".containarium-dave.tmp": legacyTenantSudoersContent("dave"),
			"90-other":               legacyTenantSudoersContent("other"),
		} {
			if got := readEntry(t, dir, name); got != want {
				t.Errorf("%s = %q, want %q", name, got, want)
			}
		}
	})

	t.Run("old wrapper keeps every entry", func(t *testing.T) {
		dir := setup(t, oldWrapper)
		rep := narrowTenantSudoers()
		if len(rep.Narrowed) != 0 || rep.OldWrapper == "" || strings.Join(rep.KeptForOldWrapper, ",") != "alice" {
			t.Errorf("report = %+v, want nothing narrowed, alice kept with a reason", rep)
		}
		if got := readEntry(t, dir, "containarium-alice"); got != legacyTenantSudoersContent("alice") {
			t.Errorf("alice's entry changed under the old wrapper: %q", got)
		}
	})
}

// The entry is removed when the account is deleted, so a later account with
// the same login does not find it.
func TestDeleteJumpServerAccount_RemovesSudoersEntry(t *testing.T) {
	dir := useTempSudoers(t, currentWrapper, okVisudo)
	writeEntry(t, dir, "containarium-alice", legacyTenantSudoersContent("alice"))
	writeEntry(t, dir, "containarium-incus", "shared\n")
	prevExists, prevDel := jumpUserExists, jumpUserdel
	jumpUserExists = func(string) bool { return true }
	jumpUserdel = func(string, bool) error { return nil }
	t.Cleanup(func() { jumpUserExists, jumpUserdel = prevExists, prevDel })

	if err := DeleteJumpServerAccount("alice", false); err != nil {
		t.Fatal(err)
	}
	onlyFiles(t, dir, "containarium-incus")

	jumpUserdel = func(string, bool) error { return errors.New("userdel failed") }
	writeEntry(t, dir, "containarium-bob", tenantSudoersContent("bob"))
	if err := DeleteJumpServerAccount("bob", false); err == nil {
		t.Fatal("want the userdel error")
	}
	if _, err := os.Stat(filepath.Join(dir, "containarium-bob")); err != nil {
		t.Error("the entry of an account that still exists must stay")
	}
}

// A new account's sudoers step (newAccountSteps) writes the scoped entry,
// even over a file left behind by an earlier account with the same login.
func TestNewAccountSudoersStep_WritesScopedEntry(t *testing.T) {
	dir := useTempSudoers(t, currentWrapper, okVisudo)
	writeEntry(t, dir, "containarium-alice", legacyTenantSudoersContent("alice"))
	if err := newAccountSteps.sudoers("alice"); err != nil {
		t.Fatal(err)
	}
	if got := readEntry(t, dir, "containarium-alice"); got != tenantSudoersContent("alice") {
		t.Errorf("entry = %q, want the scoped content", got)
	}
}

// The ensure path (EnsureJumpServerAccount → ensureJumpAccountState) narrows
// an existing account's old entry. Reverting its sudoers step to a plain
// os.WriteFile of the broad line fails this test.
func TestEnsureJumpAccountState_NarrowsSudoersEntry(t *testing.T) {
	dir := useTempSudoers(t, currentWrapper, okVisudo)
	writeEntry(t, dir, "containarium-alice", legacyTenantSudoersContent("alice"))
	prev := jumpAccountPrep
	jumpAccountPrep = func(string) error { return nil }
	t.Cleanup(func() { jumpAccountPrep = prev })

	if err := ensureJumpAccountState("alice", false); err != nil {
		t.Fatal(err)
	}
	if got := readEntry(t, dir, "containarium-alice"); got != tenantSudoersContent("alice") {
		t.Errorf("entry = %q, want the scoped content", got)
	}
	// An existing account named "incus" keeps working; its entry is skipped.
	if err := ensureJumpAccountState("incus", false); err != nil {
		t.Errorf("existing reserved login: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "containarium-incus")); err == nil {
		t.Error("an entry was written under the shared rule's name")
	}
}

// A new account may not be named "incus".
func TestJumpAccount_ReservedLoginRefusedForNewAccounts(t *testing.T) {
	useTempSudoers(t, currentWrapper, okVisudo)
	prevExists, prevAdd := jumpUserExists, jumpUseradd
	jumpUserExists = func(string) bool { return false }
	jumpUseradd = func(string, bool) error { t.Error("useradd ran for a reserved login"); return nil }
	t.Cleanup(func() { jumpUserExists, jumpUseradd = prevExists, prevAdd })

	if err := CreateJumpServerAccount("incus", "ssh-ed25519 AAAA test", false); !errors.Is(err, errReservedTenantLogin) {
		t.Errorf("CreateJumpServerAccount: err = %v", err)
	}
	if err := EnsureJumpServerAccount("incus"); !errors.Is(err, errReservedTenantLogin) {
		t.Errorf("EnsureJumpServerAccount: err = %v", err)
	}
}

// With a real visudo available, the generated line must parse.
func TestTenantSudoersContent_ParsesWithRealVisudo(t *testing.T) {
	if _, err := exec.LookPath("visudo"); err != nil {
		t.Skip("visudo not installed")
	}
	p := filepath.Join(t.TempDir(), "containarium-alice")
	if err := os.WriteFile(p, []byte(tenantSudoersContent("alice")), 0o440); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("visudo", "-cf", p).CombinedOutput(); err != nil {
		t.Fatalf("visudo rejected the entry: %v: %s", err, out)
	}
}

// scripts/setup-peer-user.sh writes its entry with write_tenant_sudoers. Run
// that function on its own against a temp directory and a stub visudo.
func TestSetupPeerUserScript_WriteTenantSudoers(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not installed")
	}
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "scripts", "setup-peer-user.sh"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)# BEGIN write_tenant_sudoers\n(.*?)# END write_tenant_sudoers\n`).FindSubmatch(b)
	if m == nil {
		t.Fatal("write_tenant_sudoers block not found in setup-peer-user.sh")
	}
	run := func(t *testing.T, login, container, wrapper, visudo, existing string) (string, string, error) {
		t.Helper()
		dir, bin := t.TempDir(), t.TempDir()
		wrapperPath := filepath.Join(bin, "containarium-shell")
		if wrapper != "" {
			if err := os.WriteFile(wrapperPath, []byte(wrapper), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(bin, "visudo"), []byte("#!/bin/bash\n"+visudo+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if existing != "" {
			writeEntry(t, dir, "containarium-"+login, existing)
		}
		script := "set -euo pipefail\n" + string(m[1]) + "\nwrite_tenant_sudoers \"$1\" \"$2\" \"$3\" \"$4\"\n"
		cmd := exec.Command(bash, "-c", script, "bash", login, container, wrapperPath, dir)
		cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
		var stderr strings.Builder
		cmd.Stderr = &stderr
		err := cmd.Run()
		got, _ := os.ReadFile(filepath.Join(dir, "containarium-"+login))
		entries, _ := os.ReadDir(dir)
		if len(entries) > 1 {
			t.Errorf("temp file left behind: %v", entries)
		}
		return string(got), stderr.String(), err
	}

	t.Run("current wrapper writes the narrow entry", func(t *testing.T) {
		got, _, err := run(t, "alice-container-bob", "alice-container", currentWrapper, "exit 0", legacyTenantSudoersContent("alice-container-bob"))
		if err != nil || got != tenantSudoersContent("alice-container-bob") {
			t.Errorf("entry = %q, err %v; want the same line the daemon writes", got, err)
		}
	})
	t.Run("old wrapper keeps the broad entry and warns", func(t *testing.T) {
		got, stderr, err := run(t, "alice", "alice-container", oldWrapper, "exit 0", "")
		if err != nil || got != legacyTenantSudoersContent("alice") || !strings.Contains(stderr, "setup-ssh-container-proxy.sh") {
			t.Errorf("entry = %q, stderr %q, err %v", got, stderr, err)
		}
	})
	t.Run("rejected entry leaves the old file", func(t *testing.T) {
		got, _, err := run(t, "alice", "alice-container", currentWrapper, "exit 1", legacyTenantSudoersContent("alice"))
		if err == nil || got != legacyTenantSudoersContent("alice") {
			t.Errorf("entry = %q, err %v; want an error and the old file", got, err)
		}
	})
	t.Run("old peer wrapper keeps the broad entry and warns", func(t *testing.T) {
		got, stderr, err := run(t, "alice-container-bob", "alice-container", oldPeerWrapper, "exit 0", "")
		if err != nil || got != legacyTenantSudoersContent("alice-container-bob") || !strings.Contains(stderr, "setup-ssh-container-proxy.sh") {
			t.Errorf("entry = %q, stderr %q, err %v", got, stderr, err)
		}
	})
	t.Run("unrecognised wrapper keeps the broad entry", func(t *testing.T) {
		got, _, err := run(t, "alice", "alice-container", "sudo incus info \"$CONTAINER\"\nsudo incus list\n", "exit 0", "")
		if err != nil || got != legacyTenantSudoersContent("alice") {
			t.Errorf("entry = %q, err %v", got, err)
		}
	})
	for _, tt := range wrapperRuleCases {
		t.Run("wrapper rule: "+tt.name, func(t *testing.T) {
			want := tenantSudoersContent("alice")
			if tt.broad {
				want = legacyTenantSudoersContent("alice")
			}
			got, _, err := run(t, "alice", "alice-container", tt.body, "exit 0", "")
			if err != nil || got != want {
				t.Errorf("entry = %q, err %v; want %q", got, err, want)
			}
		})
	}
	t.Run("invalid login refused", func(t *testing.T) {
		got, _, err := run(t, "a,b", "a,b-container", currentWrapper, "exit 0", "")
		if err == nil || got != "" {
			t.Errorf("entry = %q, err %v; want an error and no file", got, err)
		}
	})
	t.Run("reserved login refused", func(t *testing.T) {
		got, _, err := run(t, "incus", "incus-container", currentWrapper, "exit 0", "shared\n")
		if err == nil || got != "shared\n" {
			t.Errorf("entry = %q, err %v; want an error and the shared rule untouched", got, err)
		}
	})
}

// S5: a legacy owner whose name contains "-container-" maps to another
// owner's box. When a box named "<login>-container" exists, the login is
// such an owner: no entry is written on the other box, the current file is
// left as it is, and a new account is refused.
func TestEnsureTenantSudoers_LegacyOwnerWithInfixIsSkipped(t *testing.T) {
	login := "x-container-y"
	legacy := legacyTenantSudoersContent(login)
	t.Run("existing account keeps its file", func(t *testing.T) {
		dir := useTempSudoers(t, currentWrapper, okVisudo)
		tenantBoxExists = func(name string) (bool, error) { return name == login+"-container", nil }
		writeEntry(t, dir, "containarium-"+login, legacy)
		res, err := ensureTenantSudoers(login, false)
		if err != nil || res != sudoersSkippedOtherOwner {
			t.Fatalf("res %v err %v, want sudoersSkippedOtherOwner", res, err)
		}
		if got := readEntry(t, dir, "containarium-"+login); got != legacy {
			t.Errorf("entry changed: %q", got)
		}
	})
	t.Run("lookup failure is a skip, not a guess", func(t *testing.T) {
		dir := useTempSudoers(t, currentWrapper, okVisudo)
		tenantBoxExists = func(string) (bool, error) { return false, errors.New("incus down") }
		writeEntry(t, dir, "containarium-"+login, legacy)
		if res, err := ensureTenantSudoers(login, false); err != nil || res != sudoersSkippedOtherOwner {
			t.Fatalf("res %v err %v", res, err)
		}
		if res, err := ensureTenantSudoers("new-container-z", true); err == nil {
			t.Fatalf("a new account must not be given an entry it cannot check, got %v", res)
		}
		onlyFiles(t, dir, "containarium-"+login)
	})
	t.Run("new account is refused", func(t *testing.T) {
		dir := useTempSudoers(t, currentWrapper, okVisudo)
		tenantBoxExists = func(name string) (bool, error) { return name == login+"-container", nil }
		_, err := ensureTenantSudoers(login, true)
		if err == nil {
			t.Fatal("want an error")
		}
		// S11: the pointer names the daemon binary, which has `audit names`;
		// the client binary does not.
		if !strings.Contains(err.Error(), "containariumd audit names") {
			t.Errorf("error %q does not point to `containariumd audit names`", err)
		}
		onlyFiles(t, dir)
	})
	t.Run("collaborator login with no such box gets the owner's box", func(t *testing.T) {
		dir := useTempSudoers(t, currentWrapper, okVisudo)
		if _, err := ensureTenantSudoers("alice-container-bob", true); err != nil {
			t.Fatal(err)
		}
		if got := readEntry(t, dir, "containarium-alice-container-bob"); got != tenantSudoersContent("alice-container-bob") {
			t.Errorf("entry = %q", got)
		}
	})
}

// ensure reads the entry before it asks Incus: an entry that needs no change
// (already narrow, of another shape, or kept for an old wrapper) costs no
// lookup and logs no "left as it is".
func TestEnsureTenantSudoers_NoLookupWhenNothingToWrite(t *testing.T) {
	login := "x-container-y"
	for _, tt := range []struct {
		name, wrapper, existing string
		want                    tenantSudoersResult
	}{
		{"already narrow", currentWrapper, tenantSudoersContent(login), sudoersUnchanged},
		{"another shape", currentWrapper, "x-container-y ALL=(root) NOPASSWD: /usr/bin/incus list\n", sudoersLeftUnknown},
		{"old wrapper keeps the broad line", oldWrapper, legacyTenantSudoersContent(login), sudoersKeptForOldWrapper},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := useTempSudoers(t, tt.wrapper, okVisudo)
			tenantBoxExists = func(string) (bool, error) {
				t.Error("Incus was asked although the entry needs no change")
				return false, errors.New("unexpected lookup")
			}
			writeEntry(t, dir, "containarium-"+login, tt.existing)
			res, err := ensureTenantSudoers(login, false)
			if err != nil || res != tt.want {
				t.Fatalf("res %v err %v, want %v", res, err, tt.want)
			}
			if got := readEntry(t, dir, "containarium-"+login); got != tt.existing {
				t.Errorf("entry changed: %q", got)
			}
		})
	}
}

// S8, a documented limit: the lab and Terraform wrappers set CONTAINER to
// "<login>-container" only, so a collaborator login never reached the owner's
// box through them. The entry still names the owner's box (the narrow entry
// is not widened for a session that could not work before); such a login now
// gets a sudo refusal where it used to get "Container ... not found".
func TestEnsureTenantSudoers_WrapperWithoutOwnerMappingStillNarrowsCollaborator(t *testing.T) {
	const noOwnerMapping = `#!/bin/bash
USERNAME="$(whoami)"
CONTAINER="${USERNAME}-container"
if ! sudo incus info "$CONTAINER" &>/dev/null; then exit 1; fi
exec sudo incus exec "$CONTAINER" -t -- su -l "$USERNAME"
`
	dir := useTempSudoers(t, noOwnerMapping, okVisudo)
	res, err := ensureTenantSudoers("alice-container-bob", true)
	if err != nil || res != sudoersWritten {
		t.Fatalf("res %v err %v", res, err)
	}
	if got := readEntry(t, dir, "containarium-alice-container-bob"); got != tenantSudoersContent("alice-container-bob") {
		t.Errorf("entry = %q, want the owner's box", got)
	}
}

func TestNarrowTenantSudoersAtStart_SkipsLegacyOwnerWithInfix(t *testing.T) {
	dir := useTempSudoers(t, currentWrapper, okVisudo)
	tenantBoxExists = func(name string) (bool, error) { return name == "x-container-y-container", nil }
	writeEntry(t, dir, "containarium-x-container-y", legacyTenantSudoersContent("x-container-y"))
	writeEntry(t, dir, "containarium-a-container-b", legacyTenantSudoersContent("a-container-b"))
	rep := narrowTenantSudoers()
	if strings.Join(rep.SkippedOtherOwner, ",") != "x-container-y" || strings.Join(rep.Narrowed, ",") != "a-container-b" {
		t.Errorf("report = %+v", rep)
	}
	if got := readEntry(t, dir, "containarium-x-container-y"); got != legacyTenantSudoersContent("x-container-y") {
		t.Errorf("legacy owner's entry changed: %q", got)
	}
}

// The entry goes even when the account itself is already gone.
func TestDeleteJumpServerAccount_RemovesEntryOfMissingAccount(t *testing.T) {
	dir := useTempSudoers(t, currentWrapper, okVisudo)
	writeEntry(t, dir, "containarium-alice", legacyTenantSudoersContent("alice"))
	prevExists, prevDel := jumpUserExists, jumpUserdel
	jumpUserExists = func(string) bool { return false }
	jumpUserdel = func(string, bool) error { t.Error("userdel ran for a missing account"); return nil }
	t.Cleanup(func() { jumpUserExists, jumpUserdel = prevExists, prevDel })
	if err := DeleteJumpServerAccount("alice", false); err != nil {
		t.Fatal(err)
	}
	onlyFiles(t, dir)
}

// S7: setup-peer-user.sh refuses a login isValidUsername would refuse, before
// it is used anywhere (sudoers line, mktemp path, wrapper).
func TestSetupPeerUserScript_RejectsInvalidLogin(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not installed")
	}
	script := filepath.Join("..", "..", "..", "scripts", "setup-peer-user.sh")
	for _, login := range []string{"a b", "a,b", "a/b", "a\nb", "a*"} {
		// No sentinel key: a script without the check stops at the key check
		// and never reaches a step that needs root.
		cmd := exec.Command(bash, script, login)
		cmd.Env = append(os.Environ(), "SENTINEL_PUBKEY=")
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "invalid username") {
			t.Errorf("login %q: err %v, output %q; want an invalid-username refusal", login, err, out)
		}
	}
}

// setup-peer-user.sh maps a "-container-" login to the owner's box and then
// copies authorized_keys out of that box. For an owner named before the
// naming rule ("x-container-y", box "x-container-y-container") that box is
// another tenant's, so the script applies the daemon's
// tenantLoginMapsToOtherBox rule: refuse when "<login>-container" exists or
// cannot be looked up.
func TestSetupPeerUserScript_LegacyOwnerWithInfixIsRefused(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not installed")
	}
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "scripts", "setup-peer-user.sh"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)# BEGIN write_tenant_sudoers\n(.*?)# END write_tenant_sudoers\n`).FindSubmatch(b)
	if m == nil {
		t.Fatal("write_tenant_sudoers block not found in setup-peer-user.sh")
	}
	// run reports whether the guard refuses login. incus is the body of a
	// stub `incus`; it records that it was called.
	run := func(t *testing.T, login, incus string) (refused bool, stderr string, called bool) {
		t.Helper()
		bin := t.TempDir()
		mark := filepath.Join(bin, "called")
		stub := "#!/bin/bash\n: > " + mark + "\n" + incus + "\n"
		if err := os.WriteFile(filepath.Join(bin, "incus"), []byte(stub), 0o755); err != nil {
			t.Fatal(err)
		}
		script := "set -euo pipefail\n" + string(m[1]) + "\ntenant_login_maps_to_other_box \"$1\"\n"
		cmd := exec.Command(bash, "-c", script, "bash", login)
		cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
		var errOut strings.Builder
		cmd.Stderr = &errOut
		runErr := cmd.Run()
		var exitErr *exec.ExitError
		if runErr != nil && (!errors.As(runErr, &exitErr) || exitErr.ExitCode() != 1) {
			t.Fatalf("guard failed to run: %v: %s", runErr, errOut.String())
		}
		_, statErr := os.Stat(mark)
		return runErr == nil, errOut.String(), statErr == nil
	}
	const others = "printf '%s\\n' x-container alice-container x-container-y-container-2"

	t.Run("plain login needs no lookup", func(t *testing.T) {
		if refused, _, called := run(t, "alice", "exit 1"); refused || called {
			t.Errorf("refused %v, incus called %v; want neither", refused, called)
		}
	})
	t.Run("collaborator login with no box of its own is allowed", func(t *testing.T) {
		if refused, stderr, _ := run(t, "x-container-y", others); refused {
			t.Errorf("refused: %s", stderr)
		}
	})
	t.Run("legacy owner whose own box exists is refused", func(t *testing.T) {
		refused, stderr, _ := run(t, "x-container-y", others+" x-container-y-container")
		if !refused || !strings.Contains(stderr, "x-container-y-container exists") {
			t.Errorf("refused %v, stderr %q; want a refusal that names the box", refused, stderr)
		}
	})
	t.Run("lookup failure is a refusal, not a guess", func(t *testing.T) {
		refused, stderr, _ := run(t, "x-container-y", "echo 'Error: cannot connect' >&2\nexit 1")
		if !refused || !strings.Contains(stderr, "cannot check") {
			t.Errorf("refused %v, stderr %q; want a refusal that says the lookup failed", refused, stderr)
		}
	})

	// The guard must run before the script touches the account: refusing at
	// the sudoers step is too late, the keys are already copied.
	body := string(b)
	guard := strings.Index(body, "\nif tenant_login_maps_to_other_box \"$USERNAME\"; then")
	if guard < 0 {
		t.Fatal("setup-peer-user.sh does not call tenant_login_maps_to_other_box \"$USERNAME\"")
	}
	for _, step := range []string{"# 1. Install containarium-shell", "useradd ", "usermod ", "passwd -d", "authorized_keys\"\n", "incus exec \"$CONTAINER\" -- cat"} {
		i := strings.Index(body[strings.Index(body, "# END write_tenant_sudoers"):], step)
		if i < 0 {
			t.Fatalf("step %q not found in setup-peer-user.sh", step)
		}
		if i += strings.Index(body, "# END write_tenant_sudoers"); i < guard {
			t.Errorf("step %q comes before the legacy-owner guard", step)
		}
	}
}

// The lookup behind tenantLoginMapsToOtherBox runs synchronously at daemon
// start (startHostAccounts), so it must give up on an Incus that accepts the
// connection and never answers.
func TestTenantBoxExists_UnresponsiveIncusTimesOut(t *testing.T) {
	sockDir, err := os.MkdirTemp("", "tbx")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "s")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Skipf("cannot listen on a unix socket: %v", err)
	}
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop); _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { <-stop; _ = conn.Close() }() // accept, never answer
		}
	}()

	oldSock, oldTimeout := tenantBoxLookupSocket, tenantBoxLookupTimeout
	tenantBoxLookupSocket, tenantBoxLookupTimeout = sock, 200*time.Millisecond
	t.Cleanup(func() { tenantBoxLookupSocket, tenantBoxLookupTimeout = oldSock, oldTimeout })

	done := make(chan error, 1)
	go func() {
		_, err := lookUpTenantBox("x-container-y-container")
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("want an error from an Incus that never answers")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the lookup did not give up: an unresponsive Incus would stall daemon start")
	}

	// The outcome the caller sees: the existing entry is kept, and the reason
	// is logged.
	dir := useTempSudoers(t, currentWrapper, okVisudo)
	tenantBoxExists = lookUpTenantBox
	legacy := legacyTenantSudoersContent("x-container-y")
	writeEntry(t, dir, "containarium-x-container-y", legacy)
	var logged strings.Builder
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&logged)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) })
	res, err := ensureTenantSudoers("x-container-y", false)
	if err != nil || res != sudoersSkippedOtherOwner {
		t.Fatalf("res %v err %v, want sudoersSkippedOtherOwner", res, err)
	}
	if got := readEntry(t, dir, "containarium-x-container-y"); got != legacy {
		t.Errorf("entry changed after a timed-out lookup: %q", got)
	}
	if out := logged.String(); !strings.Contains(out, "left as it is") || !strings.Contains(out, "cannot check whether x-container-y-container exists") {
		t.Errorf("log = %q, want the kept entry and the failed lookup named", out)
	}
}
