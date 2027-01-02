package container

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/footprintai/containarium/pkg/core/ostype"
)

// podmanBoxBackend records the commands Create runs for a podman box.
type podmanBoxBackend struct {
	stagesBackend
	podman bool
	baked  bool // a baked image matches, so the package install is skipped
	fail   bool // the AppArmor step fails
	cmds   [][]string
}

func (b *podmanBoxBackend) GetImageAliasProperties(string) (map[string]string, bool, error) {
	if !b.baked {
		return nil, false, nil
	}
	return map[string]string{
		bakedPropBaked:  "true",
		bakedPropSource: "images:ubuntu/24.04",
		bakedPropPodman: strconv.FormatBool(b.podman),
	}, true, nil
}

func (b *podmanBoxBackend) ExecWithExitCode(name string, cmd []string) (string, string, int, error) {
	b.cmds = append(b.cmds, cmd)
	if isAppArmorStep(cmd) && b.fail {
		return "", "could not download the apparmor package\n", 1, nil
	}
	return b.stagesBackend.ExecWithExitCode(name, cmd)
}

func isAppArmorStep(c []string) bool { return slices.Contains(c, podmanAppArmorScript) }

func TestCreate_PodmanAppArmorProfiles(t *testing.T) {
	tests := []struct {
		name       string
		podman     bool
		privileged bool
		baked      bool
		fail       bool
		want       bool // the step runs
	}{
		{name: "unprivileged, baked image", podman: true, baked: true, want: true},
		{name: "unprivileged, full install", podman: true, want: true},
		// A privileged box has no AppArmor namespace of its own: a profile
		// loaded in it could replace the host's.
		{name: "privileged, baked image", podman: true, privileged: true, baked: true},
		{name: "privileged, full install", podman: true, privileged: true},
		{name: "no podman", baked: true},
		{name: "a failure is a warning", podman: true, baked: true, fail: true, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			b := &podmanBoxBackend{podman: tt.podman, baked: tt.baked, fail: tt.fail}
			opts := stagesOpts()
			opts.EnablePodman = tt.podman
			opts.EnablePodmanPrivileged = tt.privileged

			info, err := NewWithBackend(b).Create(opts)
			if err != nil {
				t.Fatalf("Create: %v", err)
			}
			if got := slices.ContainsFunc(b.cmds, isAppArmorStep); got != tt.want {
				t.Fatalf("step ran = %v, want %v; commands: %v", got, tt.want, b.cmds)
			}
			warned := slices.ContainsFunc(info.Warnings, func(w string) bool { return strings.Contains(w, "rootless podman") })
			if warned != tt.fail {
				t.Errorf("owner warned = %v, want %v; warnings: %q", warned, tt.fail, info.Warnings)
			}
		})
	}
}

func TestInstallPodmanAppArmorProfiles_SkipsRHEL(t *testing.T) {
	b := &podmanBoxBackend{podman: true}
	if w := NewWithBackend(b).installPodmanAppArmorProfiles("box-container", ostype.RHEL); w != "" || len(b.cmds) != 0 {
		t.Errorf("warning %q, commands %v on the RHEL family, want nothing", w, b.cmds)
	}
}

// The script runs for real against stub commands. userns works once the file
// "fixed" exists; the stub apt-get creates it on install unless told otherwise.
func TestPodmanAppArmorScript(t *testing.T) {
	const apt = `echo "apt-get $*" >>"$DIR/log"; `
	tests := []struct {
		name    string
		fixed   bool   // user namespaces work from the start
		aptGet  string // body of the stub apt-get
		timeout string // body of the stub timeout
		wantErr string
		wantLog []string // in order; nil means apt-get never ran
	}{
		{name: "already works", fixed: true, aptGet: apt},
		{
			name:    "installs",
			aptGet:  apt + `case "$*" in *--no-download*) touch "$DIR/fixed";; esac`,
			wantLog: []string{"update", "--download-only", "--no-download"},
		},
		{name: "mirror stalls", aptGet: apt, timeout: "exit 124", wantErr: "could not download"},
		{
			name:    "update fails",
			aptGet:  apt + `exit 100`,
			wantErr: "could not download", wantLog: []string{"update"},
		},
		{
			name:    "install fails",
			aptGet:  apt + `case "$*" in *--no-download*) exit 100;; esac`,
			wantErr: "could not install", wantLog: []string{"update", "--download-only", "--no-download"},
		},
		{
			name:    "package has no profile",
			aptGet:  apt,
			wantErr: "no profile", wantLog: []string{"update", "--download-only", "--no-download"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if tt.timeout == "" {
				tt.timeout = `[ "$1 $2" = "-k 10" ] && [ "$3" -le 120 ] || exit 99; shift 3; exec "$@"`
			}
			for name, body := range map[string]string{
				"runuser": `[ -e "$DIR/fixed" ]`,
				"apt-get": tt.aptGet,
				"timeout": tt.timeout,
			} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil { //nolint:gosec // G306: a stub command must be executable.
					t.Fatal(err)
				}
			}
			if tt.fixed {
				if err := os.WriteFile(filepath.Join(dir, "fixed"), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("/bin/sh", "-c", podmanAppArmorScript)
			cmd.Env = []string{"DIR=" + dir, "PATH=" + dir + ":/usr/bin:/bin"}
			out, err := cmd.CombinedOutput()
			if (err != nil) != (tt.wantErr != "") || !strings.Contains(string(out), tt.wantErr) {
				t.Fatalf("err = %v, output %q, want error %q", err, out, tt.wantErr)
			}
			raw, _ := os.ReadFile(filepath.Join(dir, "log"))
			lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
			if len(raw) == 0 {
				lines = nil
			}
			if len(lines) != len(tt.wantLog) {
				t.Fatalf("apt-get calls %q, want %d matching %q", lines, len(tt.wantLog), tt.wantLog)
			}
			for i, want := range tt.wantLog {
				if !strings.Contains(lines[i], want) {
					t.Errorf("apt-get call %d = %q, want it to contain %q", i, lines[i], want)
				}
			}
		})
	}
}
