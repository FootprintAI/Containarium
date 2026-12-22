package server

import (
	"errors"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/secrets"
	"github.com/footprintai/containarium/pkg/core/container"
	"github.com/footprintai/containarium/pkg/core/incus"
)

// fakeSecretsBox is a box whose Exec result a test decides per command.
type fakeSecretsBox struct {
	execs  []string
	failOn func(cmd string) error
	writes []string
	envs   []string
	state  string // "" means GetInfo fails (state unknown)

	envFileErr error // returned by WriteEnvFile
	envFiles   int   // WriteEnvFile calls
}

func (f *fakeSecretsBox) GetInfo(string) (*incus.ContainerInfo, error) {
	if f.state == "" {
		return nil, errors.New("no state")
	}
	return &incus.ContainerInfo{State: f.state}, nil
}

func (f *fakeSecretsBox) Exec(_ string, command []string) error {
	cmd := strings.Join(command, " ")
	f.execs = append(f.execs, cmd)
	if f.failOn != nil {
		return f.failOn(cmd)
	}
	return nil
}

func (f *fakeSecretsBox) WriteFile(_, path string, _ []byte, _ string) error {
	f.writes = append(f.writes, path)
	return nil
}
func (f *fakeSecretsBox) SetEnv(_, k, _ string) error {
	f.envs = append(f.envs, k)
	return nil
}
func (f *fakeSecretsBox) WriteEnvFile(_ string, _ container.EnvFile, _ map[string]string) error {
	f.envFiles++
	return f.envFileErr
}
func (f *fakeSecretsBox) RemoveEnvFile(_ string, _ container.EnvFile) error { return nil }

// #4195: preparing /run/secrets is a must-succeed step for file-mode rows. A
// chown failure falls back to root-only mode; if that fails too, nothing can
// be delivered and the error must come back instead of a silent zero.
func TestDeliverSecretsToLXC_PrepareFailure(t *testing.T) {
	fileRows := map[string]secrets.SecretValue{"TOKEN": {Value: "v", Delivery: secrets.DeliveryFile}}

	t.Run("both prep attempts fail: error, nothing written", func(t *testing.T) {
		box := &fakeSecretsBox{failOn: func(string) error { return &incus.ExitError{Code: 1} }}
		res, err := deliverSecretsToLXC(box, "alice-container", "alice", fileRows)
		if err == nil || !strings.Contains(err.Error(), `"alice-container"`) {
			t.Fatalf("err = %v, want the prepare failure naming the box", err)
		}
		var exitErr *incus.ExitError
		if !errors.As(err, &exitErr) {
			t.Errorf("err = %v, want it to wrap the exit error", err)
		}
		if res.Delivered != 0 || len(box.writes) != 0 {
			t.Errorf("stamped = %d, writes = %v, want none", res.Delivered, box.writes)
		}
	})

	t.Run("the root-only fallback works: delivered, no error", func(t *testing.T) {
		box := &fakeSecretsBox{failOn: func(cmd string) error {
			if strings.Contains(cmd, "chown root:alice /run/secrets") {
				return &incus.ExitError{Code: 1}
			}
			return nil
		}}
		res, err := deliverSecretsToLXC(box, "alice-container", "alice", fileRows)
		if err != nil || res.Delivered != 1 {
			t.Fatalf("res, err = %+v, %v, want 1 delivered, nil", res, err)
		}
	})
}

// #4209: a stopped box cannot exec. File rows are delivered at start, so a
// refresh skips them and succeeds; env rows are still stamped.
func TestDeliverSecretsToLXC_StoppedBox(t *testing.T) {
	rows := map[string]secrets.SecretValue{
		"TOKEN": {Value: "v", Delivery: secrets.DeliveryFile},
		"API":   {Value: "v", Delivery: secrets.DeliveryEnv},
	}
	box := &fakeSecretsBox{state: "Stopped", failOn: func(string) error { return &incus.ExitError{Code: 1} }}
	res, err := deliverSecretsToLXC(box, "alice-container", "alice", rows)
	if err != nil {
		t.Fatalf("err = %v, want nil for a stopped box", err)
	}
	if res.Delivered != 1 || len(box.envs) != 1 || box.envs[0] != "API" {
		t.Errorf("n = %d, envs = %v, want only the env row stamped", res.Delivered, box.envs)
	}
	if len(box.execs) != 0 || len(box.writes) != 0 {
		t.Errorf("execs = %v, writes = %v, want none on a stopped box", box.execs, box.writes)
	}
}

// #4209: delivered rows are counted next to a prepare error, as the doc
// comment on deliverSecretsToLXC promises.
func TestDeliverSecretsToLXC_CountsDeliveredBesideError(t *testing.T) {
	rows := map[string]secrets.SecretValue{
		"TOKEN": {Value: "v", Delivery: secrets.DeliveryFile},
		"API":   {Value: "v", Delivery: secrets.DeliveryEnv},
	}
	box := &fakeSecretsBox{state: "Running", failOn: func(string) error { return &incus.ExitError{Code: 1} }}
	res, err := deliverSecretsToLXC(box, "alice-container", "alice", rows)
	if err == nil {
		t.Fatal("err = nil, want the prepare failure on a running box")
	}
	if res.Delivered != 1 {
		t.Errorf("n = %d, want the env row counted next to the error", res.Delivered)
	}
}

// #4246: a box that is not running defers file and compose rows. The result
// counts them apart from the delivered env rows, and attempts neither write.
func TestDeliverSecretsToLXC_NotRunningDefers(t *testing.T) {
	rows := map[string]secrets.SecretValue{
		"TOKEN": {Value: "v", Delivery: secrets.DeliveryFile},
		"DB":    {Value: "v", Delivery: secrets.DeliveryCompose},
		"API":   {Value: "v", Delivery: secrets.DeliveryEnv},
	}
	for _, state := range []string{"Stopped", "Frozen"} {
		t.Run(state, func(t *testing.T) {
			box := &fakeSecretsBox{state: state}
			res, err := deliverSecretsToLXC(box, "alice-container", "alice", rows)
			if err != nil {
				t.Fatalf("err = %v, want nil", err)
			}
			want := stampResult{Delivered: 1, Deferred: 2, BoxState: state}
			if res != want {
				t.Errorf("result = %+v, want %+v", res, want)
			}
			if len(box.execs) != 0 || len(box.writes) != 0 || box.envFiles != 0 {
				t.Errorf("execs = %v, writes = %v, env files = %d, want none", box.execs, box.writes, box.envFiles)
			}
		})
	}
}

// #4246: compose rows are delivered only when the dotenv file was written.
func TestDeliverSecretsToLXC_ComposeCountedOnlyWhenWritten(t *testing.T) {
	rows := map[string]secrets.SecretValue{
		"DB":  {Value: "v", Delivery: secrets.DeliveryCompose},
		"DB2": {Value: "v", Delivery: secrets.DeliveryCompose},
		"API": {Value: "v", Delivery: secrets.DeliveryEnv},
	}
	for _, tc := range []struct {
		name      string
		state     string
		writeErr  error
		delivered int
	}{
		{"written", "Running", nil, 3},
		{"write fails", "Running", errors.New("disk full"), 1},
		{"write fails, state unknown", "", errors.New("no exec"), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			box := &fakeSecretsBox{state: tc.state, envFileErr: tc.writeErr}
			res, err := deliverSecretsToLXC(box, "alice-container", "alice", rows)
			if err != nil {
				t.Fatalf("err = %v, want nil", err)
			}
			if res.Delivered != tc.delivered || res.Deferred != 0 {
				t.Errorf("result = %+v, want %d delivered, 0 deferred", res, tc.delivered)
			}
		})
	}
}
