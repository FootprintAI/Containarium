package container

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/footprintai/containarium/pkg/core/incus"
)

// failingUserStepBackend is a stagesBackend on which the android-studio
// stack's SDK post-install step, run as the user, exits non-zero, so the
// create succeeds with one warning (#4171).
type failingUserStepBackend struct {
	stagesBackend
	failConfigWrite bool
}

func (b *failingUserStepBackend) ExecWithExitCode(_ string, cmd []string) (string, string, int, error) {
	if len(cmd) == 3 && cmd[2] == "command -v cloud-init" {
		return "", "", 1, nil
	}
	if len(cmd) >= 5 && cmd[0] == "su" && strings.Contains(cmd[4], "ANDROID_SDK_ROOT") {
		return "", "sdkmanager: not found", 127, nil
	}
	return "", "", 0, nil
}

func (b *failingUserStepBackend) ReadFile(string, string) ([]byte, error) {
	return nil, errors.New("no such file")
}

func (b *failingUserStepBackend) SetConfig(name, key, value string) error {
	if b.failConfigWrite && key == incus.ProvisioningWarningsKey {
		return errors.New("config write refused")
	}
	return b.stagesBackend.SetConfig(name, key, value)
}

// #4200: a stack-step warning is kept in the box's instance config, so a
// GetContainer after an async create can return it; the create result still
// carries the full list, as before.
func TestCreate_StackWarningsAreKeptInTheInstanceConfig(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	b := &failingUserStepBackend{}
	opts := stagesOpts()
	opts.Stack = "android-studio"
	info, err := NewWithBackend(b).Create(opts)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if len(info.Warnings) == 0 {
		t.Fatal("the failed user step produced no warning")
	}

	raw, ok := b.config[incus.ProvisioningWarningsKey]
	if !ok {
		t.Fatalf("%s not written; config keys: %v", incus.ProvisioningWarningsKey, b.config)
	}
	var stored []string
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		t.Fatalf("%s = %q is not a JSON list: %v", incus.ProvisioningWarningsKey, raw, err)
	}
	want := incus.BoundProvisioningWarnings(info.Warnings)
	if strings.Join(stored, "\n") != strings.Join(want, "\n") {
		t.Errorf("stored %q, want the bounded create warnings %q", stored, want)
	}
	if strings.Join(info.ProvisioningWarnings, "\n") != strings.Join(want, "\n") {
		t.Errorf("create result ProvisioningWarnings = %q, want %q", info.ProvisioningWarnings, want)
	}
	if _, inCreate := b.createdConfig.ExtraConfig[incus.ProvisioningWarningsKey]; inCreate {
		t.Error("the warnings key must not ride in the create request: it is only known once the steps ran")
	}
}

// A create whose steps all succeed writes no key: the instance is new, so it
// starts with none, and a box re-created under the same name does not show
// the previous box's warnings.
func TestCreate_NoWarningsWritesNoKey(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	b := newUserTableBackend()
	opts := stagesOpts()
	opts.Stack = "docker"
	info, err := NewWithBackend(b).Create(opts)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, ok := b.config[incus.ProvisioningWarningsKey]; ok {
		t.Errorf("%s written on a create with no warnings", incus.ProvisioningWarningsKey)
	}
	if _, ok := b.createdConfig.ExtraConfig[incus.ProvisioningWarningsKey]; ok {
		t.Errorf("%s present in the new instance's config", incus.ProvisioningWarningsKey)
	}
	if len(info.ProvisioningWarnings) != 0 {
		t.Errorf("ProvisioningWarnings = %q, want none", info.ProvisioningWarnings)
	}
}

// Keeping the warnings is best-effort: a refused config write does not fail
// the create, and the create result then claims nothing was kept.
func TestCreate_WarningsWriteFailureDoesNotFailTheCreate(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	b := &failingUserStepBackend{failConfigWrite: true}
	opts := stagesOpts()
	opts.Stack = "android-studio"
	info, err := NewWithBackend(b).Create(opts)
	if err != nil {
		t.Fatalf("a refused warnings write failed the create: %v", err)
	}
	if len(info.Warnings) == 0 {
		t.Error("the create result lost its warnings")
	}
	if len(info.ProvisioningWarnings) != 0 {
		t.Errorf("ProvisioningWarnings = %q although nothing was kept", info.ProvisioningWarnings)
	}
}
