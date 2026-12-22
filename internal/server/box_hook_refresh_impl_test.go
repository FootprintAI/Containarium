package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/pkg/core/box"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// refreshBox is a running box: it records the files pushed into it and answers
// the probe and rename scripts the refresh runs.
type refreshBox struct {
	fakeGetBoxBackend
	currentLine string // what the probe says about /usr/local/bin/agent-box
	newVersion  string // what the pushed file reports; "" is unreadable
	pushed      map[string][]byte
	scripts     []string
	renamed     bool
}

func (b *refreshBox) Exec(context.Context, box.BoxRef, []string) (string, string, error) {
	return "", "", nil
}

func (b *refreshBox) WriteFile(_ context.Context, _ box.BoxRef, path string, content []byte, _ string) error {
	b.pushed[path] = content
	return nil
}

func (b *refreshBox) run(_, script string) (string, error) {
	b.scripts = append(b.scripts, script)
	switch {
	case strings.HasPrefix(script, "mv -f "):
		b.renamed = true
		return "", nil
	case strings.HasPrefix(script, "rm -f "):
		return "", nil
	}
	for path, content := range b.pushed {
		if !b.renamed && strings.Contains(script, path) {
			sum := sha256.Sum256(content)
			if b.newVersion == "" {
				return "unreadable " + hex.EncodeToString(sum[:]) + "\n", nil
			}
			return "present " + b.newVersion + " " + hex.EncodeToString(sum[:]) + "\n", nil
		}
	}
	if b.renamed {
		for _, content := range b.pushed {
			sum := sha256.Sum256(content)
			return "present " + b.newVersion + " " + hex.EncodeToString(sum[:]) + "\n", nil
		}
	}
	return b.currentLine + "\n", nil
}

func TestRefreshBoxHook_LocalBox(t *testing.T) {
	binary := []byte("new agent-box build")
	sum := sha256.Sum256(binary)
	digest := hex.EncodeToString(sum[:])
	old := "present 0.150.2 " + strings.Repeat("a", 64)

	releases := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v0.152.1/agent-box-linux-amd64" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(binary)
	}))
	t.Cleanup(releases.Close)

	for _, tc := range []struct {
		name, current, newVersion, release, sha string
		state                                   pb.ContainerState
		downgrade, admin                        bool
		want                                    codes.Code
		wantRenamed                             bool
	}{
		{name: "replaces an old hook", current: old, newVersion: "0.152.1", release: "v0.152.1", sha: digest, want: codes.OK, wantRenamed: true},
		{name: "replaces an unreadable hook", current: "unreadable " + strings.Repeat("a", 64), newVersion: "0.152.1", release: "v0.152.1", sha: digest, want: codes.OK, wantRenamed: true},
		{name: "wrong digest", current: old, newVersion: "0.152.1", release: "v0.152.1", sha: strings.Repeat("0", 64), want: codes.DataLoss},
		{name: "no such release", current: old, newVersion: "0.152.1", release: "v9.9.9", sha: digest, want: codes.Unavailable},
		{name: "pushed file has no version", current: old, release: "v0.152.1", sha: digest, want: codes.FailedPrecondition},
		{name: "downgrade refused", current: "present 0.160.0 " + strings.Repeat("a", 64), newVersion: "0.152.1", release: "v0.152.1", sha: digest, want: codes.FailedPrecondition},
		{name: "downgrade allowed", current: "present 0.160.0 " + strings.Repeat("a", 64), newVersion: "0.152.1", release: "v0.152.1", sha: digest, downgrade: true, admin: true, want: codes.OK, wantRenamed: true},
		{name: "downgrade needs an admin", current: "present 0.160.0 " + strings.Repeat("a", 64), newVersion: "0.152.1", release: "v0.152.1", sha: digest, downgrade: true, want: codes.PermissionDenied},
		{name: "not installed", current: "not_installed", newVersion: "0.152.1", release: "v0.152.1", sha: digest, want: codes.FailedPrecondition},
		{name: "untrusted", current: "untrusted", newVersion: "0.152.1", release: "v0.152.1", sha: digest, want: codes.FailedPrecondition},
		{name: "stopped box", current: old, release: "v0.152.1", sha: digest, state: pb.ContainerState_CONTAINER_STATE_STOPPED, want: codes.FailedPrecondition},
		{name: "release is a URL", current: old, release: "https://evil.example/x", sha: digest, want: codes.InvalidArgument},
		{name: "release walks up", current: old, release: "v1.0.0/../x", sha: digest, want: codes.InvalidArgument},
		{name: "digest is not hex", current: old, release: "v0.152.1", sha: "abc", want: codes.InvalidArgument},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := tc.state
			if state == pb.ContainerState_CONTAINER_STATE_UNSPECIFIED {
				state = pb.ContainerState_CONTAINER_STATE_RUNNING
			}
			b := &refreshBox{
				fakeGetBoxBackend: fakeGetBoxBackend{state: state},
				currentLine:       tc.current, newVersion: tc.newVersion, pushed: map[string][]byte{},
			}
			s := &ContainerServer{boxBackend: b, boxRunExec: b.run, agentBoxBaseURL: releases.URL}
			ctx := tenantCtx("alice")
			if tc.admin {
				ctx = adminCtx()
			}
			resp, err := s.RefreshBoxHook(ctx, &pb.RefreshBoxHookRequest{
				Username: "alice", Release: tc.release, Sha256: tc.sha, AllowDowngrade: tc.downgrade,
			})
			if got := status.Code(err); got != tc.want {
				t.Fatalf("code = %v (%v), want %v", got, err, tc.want)
			}
			if b.renamed != tc.wantRenamed {
				t.Fatalf("renamed = %v, want %v", b.renamed, tc.wantRenamed)
			}
			// A digest that does not match never reaches the box.
			if (tc.want == codes.DataLoss || tc.want == codes.InvalidArgument || tc.want == codes.PermissionDenied) && len(b.pushed) != 0 {
				t.Fatalf("pushed %d files before refusing", len(b.pushed))
			}
			for path := range b.pushed {
				if !strings.HasPrefix(path, "/usr/local/bin/.agent-box.new-") {
					t.Fatalf("pushed over %q instead of a fresh name", path)
				}
				// A refused file is removed.
				if !tc.wantRenamed && !slices.ContainsFunc(b.scripts, func(s string) bool { return strings.HasPrefix(s, "rm -f ") }) {
					t.Fatal("the pushed file was left behind")
				}
			}
			if tc.want == codes.OK {
				if resp.GetAfter().GetVersion() != tc.newVersion || resp.GetAfter().GetSha256() != digest {
					t.Fatalf("after = %v", resp.GetAfter())
				}
				if resp.GetBefore().GetStatus() == pb.BoxHookStatus_BOX_HOOK_STATUS_UNSPECIFIED {
					t.Fatalf("before = %v", resp.GetBefore())
				}
			}
		})
	}
}

func TestRefreshBoxHook_BoxOnAPeer(t *testing.T) {
	peer := func(t *testing.T, code int, body string) *PeerClient {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/containers":
				_, _ = w.Write([]byte(`{"containers":[{"name":"alice-container","username":"alice"}]}`))
			case "/v1/containers/alice/box-hook:refresh":
				if r.Method != http.MethodPost {
					t.Errorf("method %s", r.Method)
				}
				w.WriteHeader(code)
				_, _ = w.Write([]byte(body))
			default:
				t.Errorf("unexpected %s", r.URL.Path)
			}
		}))
		t.Cleanup(srv.Close)
		return &PeerClient{ID: "peer-1", Addr: strings.TrimPrefix(srv.URL, "http://"), Healthy: true, client: srv.Client()}
	}
	req := &pb.RefreshBoxHookRequest{Username: "alice", Release: "v0.152.1", Sha256: strings.Repeat("a", 64)}

	resp, err := peerServer(peer(t, 200, `{"after":{"status":"BOX_HOOK_STATUS_PRESENT","version":"0.152.1"}}`)).RefreshBoxHook(tenantCtx("alice"), req)
	if err != nil || resp.GetAfter().GetVersion() != "0.152.1" {
		t.Fatalf("forwarded: %v %v", resp, err)
	}
	for name, tc := range map[string]struct {
		code int
		body string
		want codes.Code
	}{
		"peer without the route": {404, `{"error":"rpc error: code = NotFound desc = Not Found","code":404,"message":"Not Found"}`, codes.Unimplemented},
		"digest mismatch there":  {500, `{"error":"rpc error: code = DataLoss desc = mismatch","code":500,"message":"mismatch"}`, codes.DataLoss},
		"peer proxy is failing":  {502, `bad gateway`, codes.Unavailable},
	} {
		if _, err := peerServer(peer(t, tc.code, tc.body)).RefreshBoxHook(tenantCtx("alice"), req); status.Code(err) != tc.want {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
}

func TestDaemonCapabilities_BoxHookRefresh(t *testing.T) {
	if !slices.Contains(daemonCapabilities(), DaemonCapBoxHookRefresh) || DaemonCapBoxHookRefresh != "box_hook_refresh" {
		t.Fatalf("box_hook_refresh is not advertised: %v", daemonCapabilities())
	}
}

// Two refreshes of one box would both compare against the same old version, and
// the later rename could put an older build over a newer one.
func TestRefreshBoxHook_OneAtATimePerBox(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	b := &refreshBox{
		fakeGetBoxBackend: fakeGetBoxBackend{state: pb.ContainerState_CONTAINER_STATE_RUNNING},
		currentLine:       "not_installed", pushed: map[string][]byte{},
	}
	var paused atomic.Bool
	s := &ContainerServer{boxBackend: b, boxRunExec: func(box, script string) (string, error) {
		if paused.CompareAndSwap(false, true) {
			close(entered)
			<-release
		}
		return b.run(box, script)
	}}
	req := &pb.RefreshBoxHookRequest{Username: "alice", Release: "v0.152.1", Sha256: strings.Repeat("a", 64)}

	first := make(chan error, 1)
	go func() { _, err := s.RefreshBoxHook(tenantCtx("alice"), req); first <- err }()
	<-entered
	if _, err := s.RefreshBoxHook(tenantCtx("alice"), req); status.Code(err) != codes.Aborted {
		t.Fatalf("overlapping refresh: %v, want Aborted", err)
	}
	close(release)
	if err := <-first; status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("first refresh: %v", err)
	}
	// The lock is released when a refresh ends, however it ends.
	if _, err := s.RefreshBoxHook(tenantCtx("alice"), req); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("a later refresh: %v", err)
	}
}
