package container

import (
	"slices"
	"strconv"
	"testing"

	"github.com/footprintai/containarium/pkg/core/ostype"
)

// podmanBoxBackend is a baked-image create that records its checked commands.
// Podman is not in the baked image's own steps, so what it records is what
// Create runs on every path.
type podmanBoxBackend struct {
	stagesBackend
	podman      bool
	hasAppArmor bool // the image already ships the apparmor package
	failInstall bool
	cmds        [][]string
}

func (b *podmanBoxBackend) GetImageAliasProperties(string) (map[string]string, bool, error) {
	return map[string]string{
		bakedPropBaked:  "true",
		bakedPropSource: "images:ubuntu/24.04",
		bakedPropPodman: strconv.FormatBool(b.podman),
	}, true, nil
}

func (b *podmanBoxBackend) ExecWithExitCode(name string, cmd []string) (string, string, int, error) {
	b.cmds = append(b.cmds, cmd)
	switch {
	case slices.Equal(cmd, []string{"test", "-x", "/usr/sbin/apparmor_parser"}) && !b.hasAppArmor:
		return "", "", 1, nil
	case installsAppArmor(cmd) && b.failInstall:
		return "", "E: Unable to fetch some archives\n", 100, nil
	}
	return b.stagesBackend.ExecWithExitCode(name, cmd)
}

func installsAppArmor(c []string) bool {
	return slices.Contains(c, "install") && slices.Contains(c, "apparmor")
}

func TestCreate_PodmanAppArmorProfiles(t *testing.T) {
	tests := []struct {
		name        string
		podman      bool
		privileged  bool
		hasAppArmor bool
		failInstall bool
		want        bool // the apparmor package is installed
	}{
		{name: "unprivileged podman box", podman: true, want: true},
		// A privileged box has no AppArmor namespace of its own: a profile
		// loaded in it could replace the host's.
		{name: "privileged podman box", podman: true, privileged: true},
		{name: "no podman"},
		{name: "already in the image", podman: true, hasAppArmor: true},
		{name: "a failed install does not fail the create", podman: true, failInstall: true, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			b := &podmanBoxBackend{podman: tt.podman, hasAppArmor: tt.hasAppArmor, failInstall: tt.failInstall}
			opts := stagesOpts()
			opts.EnablePodman = tt.podman
			opts.EnablePodmanPrivileged = tt.privileged

			if _, err := NewWithBackend(b).Create(opts); err != nil {
				t.Fatalf("Create: %v", err)
			}
			i := slices.IndexFunc(b.cmds, installsAppArmor)
			if got := i >= 0; got != tt.want {
				t.Fatalf("apparmor installed = %v, want %v; commands: %v", got, tt.want, b.cmds)
			}
			if tt.want && !slices.ContainsFunc(b.cmds[:i], func(c []string) bool { return slices.Contains(c, "update") }) {
				t.Errorf("package lists not updated before the install: %v", b.cmds[:i])
			}
		})
	}
}

func TestInstallPodmanAppArmorProfiles_SkipsRHEL(t *testing.T) {
	b := &podmanBoxBackend{podman: true}
	NewWithBackend(b).installPodmanAppArmorProfiles("box-container", ostype.RHEL)
	if len(b.cmds) != 0 {
		t.Errorf("ran %v on the RHEL family, want nothing", b.cmds)
	}
}
