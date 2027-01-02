package app

import (
	"context"
	"strings"
	"testing"
	"time"

	v1 "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// The lifecycle calls take the app lock: while another operation holds it,
// StopApp/StartApp/RestartApp wait for it instead of reading the app and
// saving a state the lock holder is about to overwrite (#4698).
func TestAppLifecycleCallsWaitForTheAppLock(t *testing.T) {
	tests := []struct {
		name  string
		state v1.AppState
		call  func(m *Manager) (*v1.App, error)
		want  v1.AppState
	}{
		{"stop", v1.AppState_APP_STATE_RUNNING,
			func(m *Manager) (*v1.App, error) { return m.StopApp(context.Background(), "alice", "web") },
			v1.AppState_APP_STATE_STOPPED},
		{"start", v1.AppState_APP_STATE_STOPPED,
			func(m *Manager) (*v1.App, error) { return m.StartApp(context.Background(), "alice", "web") },
			v1.AppState_APP_STATE_RUNNING},
		{"restart", v1.AppState_APP_STATE_RUNNING,
			func(m *Manager) (*v1.App, error) { return m.RestartApp(context.Background(), "alice", "web") },
			v1.AppState_APP_STATE_RUNNING},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, store := newExecStatusManager(tt.state, nil)
			release, ok := m.locks.tryLock("alice", "web")
			if !ok {
				t.Fatal("tryLock: app lock already held")
			}
			done := make(chan struct{})
			go func() {
				_, _ = tt.call(m)
				close(done)
			}()
			// The call must wait for the held lock, not run to completion
			// against the state the lock holder is about to overwrite.
			select {
			case <-done:
				t.Fatalf("%s ran while the app lock was held", tt.name)
			case <-time.After(200 * time.Millisecond):
			}
			release()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatalf("%s did not finish after the lock was released", tt.name)
			}
			if store.app == nil || store.app.State != tt.want {
				t.Errorf("state = %v, want %v", store.app, tt.want)
			}
		})
	}
}

// StopApp holds the app lock from before its read until its save, so no
// other operation of the app (a deploy's final save) can interleave.
func TestStopAppHoldsTheAppLockWhileStoppingTheContainer(t *testing.T) {
	execStarted := make(chan struct{})
	releaseExec := make(chan struct{})
	m, store := newExecStatusManager(v1.AppState_APP_STATE_RUNNING, func(_ string, _ []string) error {
		close(execStarted)
		<-releaseExec
		return nil
	})
	done := make(chan struct{})
	go func() {
		_, _ = m.StopApp(context.Background(), "alice", "web")
		close(done)
	}()
	<-execStarted
	if _, ok := m.locks.tryLock("alice", "web"); ok {
		t.Fatal("tryLock succeeded while StopApp held the app lock")
	}
	close(releaseExec)
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("StopApp did not finish")
	}
	if store.app == nil || store.app.State != v1.AppState_APP_STATE_STOPPED {
		t.Errorf("state = %v, want %v", store.app, v1.AppState_APP_STATE_STOPPED)
	}
}

// A lifecycle call issued while a deploy of the same app is in flight waits
// for the deploy's lock (and its final save), so it sees the deployed state
// rather than the mid-deploy BUILDING state, and its own save is not
// overwritten by the deploy's final save (#4698).
func TestAppLifecycleCallsDuringDeployAreSerializedByTheAppLock(t *testing.T) {
	tests := []struct {
		name         string
		call         func(*Manager) (*v1.App, error)
		wantErr      string
		want         v1.AppState
		wantRestarts int32
	}{
		{"stop",
			func(m *Manager) (*v1.App, error) { return m.StopApp(context.Background(), "alice", "web") },
			"", v1.AppState_APP_STATE_STOPPED, 0},
		{"start",
			func(m *Manager) (*v1.App, error) { return m.StartApp(context.Background(), "alice", "web") },
			"app is not stopped (current state: APP_STATE_RUNNING)", v1.AppState_APP_STATE_RUNNING, 0},
		{"restart",
			func(m *Manager) (*v1.App, error) { return m.RestartApp(context.Background(), "alice", "web") },
			"", v1.AppState_APP_STATE_RUNNING, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, store, _, backend := newDeployManagerWithBackend(t)
			building, unblock, _ := blockingBuild(backend)

			deployDone := make(chan error, 1)
			go func() {
				_, _, err := m.DeployApp(context.Background(), deployReq(t, "shop"))
				deployDone <- err
			}()
			awaitBuild(t, building, deployDone)

			// The deploy holds the app lock (blocked at the build), so the
			// lifecycle call must wait instead of reading the mid-deploy state.
			callDone := make(chan error, 1)
			go func() {
				_, err := tt.call(m)
				callDone <- err
			}()
			select {
			case err := <-callDone:
				t.Fatalf("%s ran during the deploy's build: %v", tt.name, err)
			case <-time.After(250 * time.Millisecond):
			}

			close(unblock)
			deployErr, ok := recvErr(t, deployDone, "DeployApp")
			if !ok {
				return
			}
			if deployErr != nil {
				t.Fatalf("DeployApp: %v", deployErr)
			}
			callErr, ok := recvErr(t, callDone, tt.name)
			if !ok {
				return
			}
			if tt.wantErr != "" {
				if callErr == nil || !strings.Contains(callErr.Error(), tt.wantErr) {
					t.Errorf("%s error = %v, want %q", tt.name, callErr, tt.wantErr)
				}
			} else if callErr != nil {
				t.Fatalf("%s: %v", tt.name, callErr)
			}
			app, err := store.GetByName(context.Background(), "alice", "web")
			if err != nil {
				t.Fatalf("GetByName: %v", err)
			}
			if app.State != tt.want {
				t.Errorf("stored state = %v, want %v", app.State, tt.want)
			}
			if app.RestartCount != tt.wantRestarts {
				t.Errorf("restart count = %d, want %d", app.RestartCount, tt.wantRestarts)
			}
		})
	}
}
