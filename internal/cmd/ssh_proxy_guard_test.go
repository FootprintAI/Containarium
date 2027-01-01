//go:build !windows

package cmd

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/hostharden"
)

// The setup script must change nothing unless the root helper can take over.
// Only the part before the first write is run, with every host command and path
// replaced by a stand-in.
func TestSSHProxyScriptGuards(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not installed")
	}
	guards, _, ok := strings.Cut(readSSHProxyScript(t), "# Sudoers before the wrapper")
	if !ok {
		t.Fatal("guard marker not found")
	}
	for name, tc := range map[string]struct {
		helper, owner, perm, groups, allow string
		record                             bool
		wantOK                             bool
	}{
		"all good":           {helper: "exit 0", owner: "0", groups: "containarium-box", record: true, wantOK: true},
		"helper too old":     {helper: "exit 1", owner: "0", groups: "containarium-box", record: true},
		"helper not root's":  {helper: "exit 0", owner: "1000", groups: "containarium-box", record: true},
		"helper writable":    {helper: "exit 0", owner: "0", perm: "found", groups: "containarium-box", record: true},
		"login unrecorded":   {helper: "exit 0", owner: "0", groups: "containarium-box"},
		"login not in group": {helper: "exit 0", owner: "0", groups: "users", record: true},
		"operator overrides": {helper: "exit 0", owner: "0", groups: "users", allow: "1", wantOK: true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			write := func(file, body string) string {
				p := filepath.Join(dir, file)
				if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil { // #nosec G306 -- test stub
					t.Fatal(err)
				}
				return p
			}
			helper := write("containariumd", tc.helper)
			write("stat", "echo "+tc.owner)
			write("find", "echo "+tc.perm)
			write("groupadd", "exit 0")
			write("id", "echo "+tc.groups)
			write("getent", "echo 'alice:x:1:1::/home/alice:/usr/local/bin/containarium-shell'")
			records := t.TempDir()
			if tc.record {
				if err := os.WriteFile(filepath.Join(records, "alice"), []byte("alice-container\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			script := strings.NewReplacer(
				`HELPER="/usr/local/bin/containariumd"`, `HELPER="`+helper+`"`,
				`RECORD_DIR="/etc/containarium/box-accounts"`, `RECORD_DIR="`+records+`"`,
			).Replace(guards) + "\necho GUARDS-PASSED\n"
			cmd := exec.Command(bash, write("guards.sh", script)) // #nosec G204 -- test-owned path
			cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin", "CONTAINARIUM_ALLOW_UNRECORDED=" + tc.allow}
			out, err := cmd.CombinedOutput()
			if passed := err == nil && strings.Contains(string(out), "GUARDS-PASSED"); passed != tc.wantOK {
				t.Fatalf("passed=%v want %v: %v\n%s", passed, tc.wantOK, err, out)
			}
		})
	}
}

// scriptSandbox returns a directory of stub commands and a runner for a script
// fragment with those stubs first on PATH.
func scriptSandbox(t *testing.T, stubs map[string]string) (string, func(script string, env ...string) (string, error)) {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not installed")
	}
	dir := t.TempDir()
	for name, body := range stubs {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil { // #nosec G306 -- test stub
			t.Fatal(err)
		}
	}
	return dir, func(script string, env ...string) (string, error) {
		p := filepath.Join(dir, "fragment.sh")
		if err := os.WriteFile(p, []byte(script), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(bash, p) // #nosec G204 -- test-owned path
		cmd.Env = append([]string{"PATH=" + dir + ":/usr/bin:/bin"}, env...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
}

const boxRule = "%containarium-box ALL=(root) CWD=/ NOPASSWD: "

func TestSSHProxyScriptSudoersRule(t *testing.T) {
	section, _, ok := strings.Cut(readSSHProxyScript(t), "# 1. Create containarium-shell wrapper")
	_, section, ok2 := strings.Cut(section, "# Sudoers before the wrapper")
	if !ok || !ok2 {
		t.Fatal("section markers not found")
	}
	for name, tc := range map[string]struct {
		visudo, runuser, want string
		wantErr               bool
	}{
		"installed":        {visudo: "exit 0", runuser: "exit 0", want: boxRule + "/h box-exec *"},
		"sudo without CWD": {visudo: `! grep -q CWD= "$2"`, runuser: "exit 0", want: "%containarium-box ALL=(root) NOPASSWD: /h box-exec *"},
		"rule not matched": {visudo: "exit 0", runuser: "exit 1", want: "previous rule", wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			dir, run := scriptSandbox(t, map[string]string{
				"visudo":  tc.visudo,
				"runuser": tc.runuser,
				"id":      "echo containarium-box",
				"getent":  "echo 'alice:x:1:1::/home/alice:/w'",
			})
			rule := filepath.Join(dir, "rule")
			if err := os.WriteFile(rule, []byte("previous rule\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			out, err := run("set -e\nHELPER=/h\nBOX_GROUP=containarium-box\nWRAPPER_SCRIPT=/w\nSUDOERS_FILE=" + rule + "\n#" + section)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v\n%s", err, out)
			}
			got, err := os.ReadFile(rule)
			if err != nil || !strings.Contains(string(got), tc.want) {
				t.Fatalf("rule = %q, %v", got, err)
			}
		})
	}
}

func TestPeerScriptNeverGuessesTheBox(t *testing.T) {
	src, err := os.ReadFile("../../scripts/setup-peer-user.sh")
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(src), "\nCONTAINER=\"${USERNAME}-container\"")
	section, _, ok2 := strings.Cut(section, "# 2. Create or update host user")
	if !ok || !ok2 {
		t.Fatal("section markers not found")
	}
	for name, tc := range map[string]struct {
		login, boxes, override, want string
		lookupFails                  bool
	}{
		"owner":            {login: "alice", want: "alice-container"},
		"collaborator":     {login: "a-container-bob", boxes: "a-container", want: "a-container"},
		"older owner name": {login: "t-container-q", boxes: "t-container-q-container", want: "t-container-q-container"},
		"both exist":       {login: "t-container-q", boxes: "t-container-q-container t-container"},
		"neither exists":   {login: "t-container-q"},
		"told":             {login: "t-container-q", override: "t-container", want: "t-container"},
		"lookup fails":     {login: "t-container-q", boxes: "t-container", lookupFails: true},
	} {
		t.Run(name, func(t *testing.T) {
			_, run := scriptSandbox(t, map[string]string{
				"incus": `[ "$FAIL" = true ] && exit 1; printf '%s\n' $BOXES`,
			})
			out, err := run("set -euo pipefail\nUSERNAME="+tc.login+"\nCONTAINER=\"${USERNAME}-container\""+section+"echo \"box=$CONTAINER\"\n",
				"BOXES="+tc.boxes, "CONTAINARIUM_BOX="+tc.override, "FAIL="+strconv.FormatBool(tc.lookupFails))
			if tc.want == "" {
				if err == nil {
					t.Fatalf("guessed: %s", out)
				}
			} else if err != nil || !strings.Contains(out, "box="+tc.want+"\n") {
				t.Fatalf("out = %q, %v", out, err)
			}
		})
	}
}

// A peer account joins the tenant group before it gets a key, so the tenant
// loopback block covers its first session.
func TestPeerScriptJoinsTenantGroupBeforeKeys(t *testing.T) {
	src, err := os.ReadFile("../../scripts/setup-peer-user.sh")
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(src), "# 2. Create or update host user\n")
	section, _, ok2 := strings.Cut(section, "# Start with sentinel upstream key")
	if !ok || !ok2 {
		t.Fatal("section markers not found")
	}
	section, _, _ = strings.Cut(section, "# 3. Setup authorized_keys")
	for _, exists := range []string{"true", "false"} {
		t.Run("account exists "+exists, func(t *testing.T) {
			stubs := map[string]string{"id": "$EXISTS"}
			for _, c := range []string{"useradd", "usermod", "groupadd", "passwd", "chmod"} {
				stubs[c] = `echo "` + c + ` $*" >>"$LOG"`
			}
			dir, run := scriptSandbox(t, stubs)
			log := filepath.Join(dir, "log")
			out, err := run("set -euo pipefail\nrefuse_symlink() { :; }\nUSERNAME=alice\n"+section, "EXISTS="+exists, "LOG="+log)
			if err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			got, err := os.ReadFile(log) // #nosec G304 -- test-owned path
			if err != nil {
				t.Fatal(err)
			}
			group := strings.Index(string(got), "groupadd -f "+hostharden.TenantGroup+"\n")
			join := strings.Index(string(got), "usermod -aG "+hostharden.TenantGroup+" alice\n")
			if group < 0 || join < group {
				t.Fatalf("account not added to the tenant group before its keys:\n%s", got)
			}
		})
	}
}

// A restarted Terraform VM replaces the wrapper that runs incus as root.
func TestSpotStartupReplacesOldWrapperOnRestart(t *testing.T) {
	src, err := os.ReadFile("../../terraform/modules/containarium/scripts/startup-spot.sh")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(src), "$${", "${") // templatefile escaping
	_, module, ok0 := strings.Cut(text, "\nmodule_login_wrapper() {")
	module, _, ok5 := strings.Cut(module, "\n# Warn when the installed wrapper")
	_, fn, ok := strings.Cut(text, "\ninstall_box_login_wrapper() {")
	fn, rest, ok2 := strings.Cut(fn, "# end install_box_login_wrapper")
	_, trigger, ok3 := strings.Cut(rest, "# A VM built before box-exec")
	trigger, _, ok4 := strings.Cut(trigger, "echo \"==> Fast path complete")
	if !ok0 || !ok || !ok2 || !ok3 || !ok4 || !ok5 {
		t.Fatal("restart path does not install the wrapper")
	}
	for name, tc := range map[string]struct {
		wrapper, helper string
		replaced        bool
	}{
		"old wrapper":        {wrapper: "sudo incus exec x", helper: "exit 0", replaced: true},
		"new wrapper":        {wrapper: "box-exec, hand installed", helper: "exit 0"},
		"daemon without cmd": {wrapper: "sudo incus exec x", helper: "exit 1"},
		"no wrapper":         {helper: "exit 0", replaced: true},
	} {
		t.Run(name, func(t *testing.T) {
			dir, run := scriptSandbox(t, map[string]string{
				"containariumd": tc.helper, "visudo": "exit 0", "groupadd": "exit 0", "systemctl": "exit 0",
			})
			wrapper, rule := filepath.Join(dir, "shell"), filepath.Join(dir, "rule")
			if tc.wrapper != "" {
				if err := os.WriteFile(wrapper, []byte(tc.wrapper+"\n"), 0o700); err != nil { // #nosec G306 -- test stub
					t.Fatal(err)
				}
			}
			script := strings.NewReplacer(
				"/usr/local/bin/containarium-shell", wrapper,
				"/usr/local/bin/containariumd", filepath.Join(dir, "containariumd"),
				"/etc/sudoers.d/containarium-incus", rule,
				"/etc/shells", filepath.Join(dir, "shells"),
			).Replace("set -euo pipefail\nwarn_if_login_wrapper_differs() { :; }\nmodule_login_wrapper() {" + module + "\ninstall_box_login_wrapper() {" + fn + "#" + trigger)
			if out, err := run(script); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			got, err := os.ReadFile(wrapper)
			if err != nil {
				t.Fatal(err)
			}
			if replaced := strings.Contains(string(got), "BOX_EXEC=("); replaced != tc.replaced {
				t.Fatalf("replaced = %v", replaced)
			}
			_, serr := os.Stat(rule)
			if (serr == nil) != tc.replaced {
				t.Fatalf("rule written = %v", serr == nil)
			}
		})
	}
}
