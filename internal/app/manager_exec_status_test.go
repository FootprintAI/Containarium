package app

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/incus/incustest"
	v1 "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// oneAppStore is an AppStore holding a single app; Save keeps the last state.
type oneAppStore struct {
	AppStore
	app *v1.App
}

func (s *oneAppStore) GetByName(_ context.Context, _, _ string) (*v1.App, error) { return s.app, nil }
func (s *oneAppStore) Save(_ context.Context, a *v1.App) error                   { s.app = a; return nil }

func newExecStatusManager(state v1.AppState, exec func(string, []string) error) (*Manager, *oneAppStore) {
	backend := incustest.NewMockBackend()
	backend.ExecFunc = exec
	store := &oneAppStore{app: &v1.App{Name: "web", Username: "alice", ContainerName: "alice-container", State: state}}
	return &Manager{store: store, incusClient: backend}, store
}

// An app that is already stopped (or whose podman container is gone) is what
// StopApp asked for: `podman stop` runs with --ignore so that is not an error.
func TestStopApp_StopsWithIgnoreSoAMissingContainerIsNotAnError(t *testing.T) {
	var got []string
	m, store := newExecStatusManager(v1.AppState_APP_STATE_RUNNING, func(_ string, c []string) error {
		got = c
		return nil
	})
	if _, err := m.StopApp(context.Background(), "alice", "web"); err != nil {
		t.Fatalf("StopApp: %v", err)
	}
	if !slices.Contains(got, "--ignore") {
		t.Errorf("podman stop must run with --ignore; ran %v", got)
	}
	if store.app.State != v1.AppState_APP_STATE_STOPPED {
		t.Errorf("state = %v, want STOPPED", store.app.State)
	}
}

// A podman command that runs and fails for a real reason leaves the state alone
// and returns the error.
func TestAppLifecycle_FailedPodmanCommandReturnsError(t *testing.T) {
	exit := &incus.ExitError{Code: 125}
	tests := []struct {
		name  string
		state v1.AppState
		run   func(*Manager) error
	}{
		{"stop", v1.AppState_APP_STATE_RUNNING, func(m *Manager) error { _, err := m.StopApp(context.Background(), "alice", "web"); return err }},
		{"start", v1.AppState_APP_STATE_STOPPED, func(m *Manager) error { _, err := m.StartApp(context.Background(), "alice", "web"); return err }},
		{"restart", v1.AppState_APP_STATE_RUNNING, func(m *Manager) error { _, err := m.RestartApp(context.Background(), "alice", "web"); return err }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, store := newExecStatusManager(tt.state, func(string, []string) error { return exit })
			err := tt.run(m)
			if !errors.Is(err, exit) {
				t.Fatalf("want an error wrapping the exit status; got %v", err)
			}
			if tt.name != "restart" && store.app.State != tt.state {
				t.Errorf("state moved to %v on a failed command", store.app.State)
			}
			if tt.name == "restart" && store.app.State != v1.AppState_APP_STATE_FAILED {
				t.Errorf("restart state = %v, want FAILED", store.app.State)
			}
		})
	}
}

// Deploy steps that must succeed return the error.
func TestUploadSourceAndRunContainer_FailedStepReturnsError(t *testing.T) {
	exit := &incus.ExitError{Code: 2}
	for _, step := range []string{"mkdir", "tar"} {
		t.Run(step, func(t *testing.T) {
			m, _ := newExecStatusManager(v1.AppState_APP_STATE_RUNNING, func(_ string, c []string) error {
				if c[0] == step {
					return exit
				}
				return nil
			})
			if err := m.uploadSource(context.Background(), "alice-container", "/home/alice/apps/web", []byte("x")); !errors.Is(err, exit) {
				t.Fatalf("want an error wrapping the exit status; got %v", err)
			}
		})
	}
	t.Run("podman run", func(t *testing.T) {
		m, _ := newExecStatusManager(v1.AppState_APP_STATE_RUNNING, func(_ string, c []string) error {
			if len(c) > 1 && c[1] == "run" {
				return exit
			}
			return nil
		})
		err := m.runContainer(context.Background(), "alice-container", &v1.App{Name: "web", Username: "alice", ContainerImage: "img"}, nil)
		if !errors.Is(err, exit) {
			t.Fatalf("want an error wrapping the exit status; got %v", err)
		}
	})
}
