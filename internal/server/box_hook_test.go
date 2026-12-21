package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	gwruntime "github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/pkg/core/box"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func fakeHookBinary(t *testing.T, path, body string, mode os.FileMode) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\n" + body + "\n"
	if err := os.WriteFile(path, []byte(script), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil { // not narrowed by the umask
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(script))
	return hex.EncodeToString(sum[:])
}

func says(line string) string { return "printf '%s\\n' " + shellSingleQuote(line) + " >&2; exit 0" }

// The probe runs for real under sh, with this test's uid standing in for root.
func TestBoxHookProbeScript(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the probe runs in a Linux box and reads /proc")
	}
	current := says("2026/01/02 agent-box starting (version 0.152.1, token unset)")
	cases := []struct {
		name string
		// system and home are the two candidate files; "" leaves one out.
		system, home         string
		systemMode, homeMode os.FileMode
		uid                  string
		wantStatus, wantVer  string
		wantShaOf            string // "system", "home" or ""
	}{
		{name: "current build", system: current, systemMode: 0o755, wantStatus: "present", wantVer: "0.152.1", wantShaOf: "system"},
		{name: "old build with a v and a suffix", system: says("x (version v0.99.0-rc1) y"), systemMode: 0o755, wantStatus: "present", wantVer: "0.99.0", wantShaOf: "system"},
		{name: "none", wantStatus: "not_installed"},
		{name: "not executable", system: current, systemMode: 0o644, wantStatus: "not_installed"},
		{name: "group writable", system: current, systemMode: 0o775, wantStatus: "untrusted"},
		{name: "owned by someone else", home: current, homeMode: 0o755, uid: "4294967294", wantStatus: "untrusted"},
		{name: "a writable system copy is skipped for the next", system: says("(version 9.9.9)"), systemMode: 0o777, home: current, homeMode: 0o755, wantStatus: "present", wantVer: "0.152.1", wantShaOf: "home"},
		{name: "the system copy wins", system: current, systemMode: 0o755, home: says("(version 9.9.9)"), homeMode: 0o755, wantStatus: "present", wantVer: "0.152.1", wantShaOf: "system"},
		{name: "garbage", system: says("hello"), systemMode: 0o755, wantStatus: "unreadable", wantShaOf: "system"},
		{name: "two-part version", system: says("(version 0.152)"), systemMode: 0o755, wantStatus: "unreadable", wantShaOf: "system"},
		{name: "hang", system: "sleep 30", systemMode: 0o755, wantStatus: "unreadable", wantShaOf: "system"},
		{name: "endless output", system: "while :; do echo noise; done", systemMode: 0o755, wantStatus: "unreadable", wantShaOf: "system"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			candidates := []string{filepath.Join(dir, "system", "agent-box"), filepath.Join(dir, "home", "agent-box")}
			shas := map[string]string{}
			if c.system != "" {
				shas["system"] = fakeHookBinary(t, candidates[0], c.system, c.systemMode)
			}
			if c.home != "" {
				shas["home"] = fakeHookBinary(t, candidates[1], c.home, c.homeMode)
			}
			uid := c.uid
			if uid == "" {
				uid = fmt.Sprint(os.Getuid())
			}
			out, err := exec.Command("sh", "-c", boxHookProbeScript(candidates, uid, 1)).Output()
			if err != nil {
				t.Fatalf("probe: %v\n%s", err, out)
			}
			got, err := parseBoxHookProbe(string(out))
			if err != nil {
				t.Fatalf("parse %q: %v", out, err)
			}
			want := map[string]pb.BoxHookStatus{
				"present":       pb.BoxHookStatus_BOX_HOOK_STATUS_PRESENT,
				"not_installed": pb.BoxHookStatus_BOX_HOOK_STATUS_NOT_INSTALLED,
				"untrusted":     pb.BoxHookStatus_BOX_HOOK_STATUS_UNTRUSTED,
				"unreadable":    pb.BoxHookStatus_BOX_HOOK_STATUS_UNREADABLE,
			}[c.wantStatus]
			if got.GetStatus() != want || got.GetVersion() != c.wantVer || got.GetSha256() != shas[c.wantShaOf] {
				t.Fatalf("got status=%v version=%q sha=%q, want %v %q %q", got.GetStatus(), got.GetVersion(), got.GetSha256(), want, c.wantVer, shas[c.wantShaOf])
			}
		})
	}
}

// Anything but the four shapes the script prints is refused, and not echoed.
func TestParseBoxHookProbe_RefusesOtherOutput(t *testing.T) {
	sha := strings.Repeat("a", 64)
	for _, out := range []string{"", "present", "present 1.2.3 short", "present 1.2 " + sha, "secret-output", "untrusted\nextra", "unreadable " + sha + " more"} {
		if _, err := parseBoxHookProbe(out); err == nil || strings.Contains(err.Error(), "secret-output") {
			t.Errorf("parseBoxHookProbe(%q) = %v, want a refusal that does not quote it", out, err)
		}
	}
}

type fakeGetBoxBackend struct {
	box.BoxBackend
	state pb.ContainerState
}

func (f *fakeGetBoxBackend) Get(context.Context, box.BoxRef) (*box.BoxStatus, error) {
	return &box.BoxStatus{State: f.state}, nil
}

func TestGetBoxHook_LocalBox(t *testing.T) {
	sha := strings.Repeat("b", 64)
	var scripts []string
	server := func(state pb.ContainerState, probeErr error) *ContainerServer {
		scripts = nil
		return &ContainerServer{
			boxBackend: &fakeGetBoxBackend{state: state},
			boxRunExec: func(boxName, script string) (string, error) {
				if boxName != "alice-container" {
					t.Errorf("exec in %q", boxName)
				}
				scripts = append(scripts, script)
				if strings.HasPrefix(script, "getent ") {
					return "/home/alice\n", nil
				}
				return "present 0.152.1 " + sha + "\n", probeErr
			},
		}
	}
	req := &pb.GetBoxHookRequest{Username: "alice"}

	resp, err := server(pb.ContainerState_CONTAINER_STATE_RUNNING, nil).GetBoxHook(tenantCtx("alice"), req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetVersion() != "0.152.1" || resp.GetSha256() != sha || resp.GetStatus() != pb.BoxHookStatus_BOX_HOOK_STATUS_PRESENT {
		t.Fatalf("got %v", resp)
	}
	if len(scripts) != 2 || scripts[1] != boxHookProbeScript([]string{"/usr/local/bin/agent-box", "/home/alice/.local/bin/agent-box"}, "0", boxHookTimeoutSeconds) {
		t.Fatalf("probe is not the root-owned check over both install paths: %q", scripts)
	}

	// A stopped box is refused and nothing runs in it.
	_, err = server(pb.ContainerState_CONTAINER_STATE_STOPPED, nil).GetBoxHook(tenantCtx("alice"), req)
	if status.Code(err) != codes.FailedPrecondition || len(scripts) != 0 {
		t.Fatalf("stopped box: %v, ran %d scripts", err, len(scripts))
	}

	_, err = server(pb.ContainerState_CONTAINER_STATE_RUNNING, errors.New("exit 1: secret-output")).GetBoxHook(tenantCtx("alice"), req)
	if status.Code(err) != codes.Unavailable || strings.Contains(err.Error(), "secret-output") {
		t.Fatalf("a failed probe: %v", err)
	}

	s := server(pb.ContainerState_CONTAINER_STATE_RUNNING, nil)
	for name, tc := range map[string]struct {
		ctx      context.Context
		username string
		want     codes.Code
	}{
		"no username":          {tenantCtx("alice"), "", codes.InvalidArgument},
		"not a box name":       {tenantCtx("alice"), "a';id", codes.InvalidArgument},
		"another tenant's box": {tenantCtx("mallory"), "alice", codes.PermissionDenied},
	} {
		if _, err := s.GetBoxHook(tc.ctx, &pb.GetBoxHookRequest{Username: tc.username}); status.Code(err) != tc.want {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
}

func TestGetBoxHook_BoxOnAPeer(t *testing.T) {
	peer := func(t *testing.T, code int, body string) *PeerClient {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/containers":
				_, _ = w.Write([]byte(`{"containers":[{"name":"alice-container","username":"alice"}]}`))
			case "/v1/containers/alice/box-hook":
				w.WriteHeader(code)
				_, _ = w.Write([]byte(body))
			default:
				t.Errorf("unexpected %s", r.URL.Path)
			}
		}))
		t.Cleanup(srv.Close)
		return &PeerClient{ID: "peer-1", Addr: strings.TrimPrefix(srv.URL, "http://"), Healthy: true, client: srv.Client()}
	}
	req := &pb.GetBoxHookRequest{Username: "alice"}

	resp, err := peerServer(peer(t, 200, `{"status":"BOX_HOOK_STATUS_PRESENT","version":"0.150.2","sha256":"ab","later":1}`)).GetBoxHook(tenantCtx("alice"), req)
	if err != nil || resp.GetVersion() != "0.150.2" || resp.GetStatus() != pb.BoxHookStatus_BOX_HOOK_STATUS_PRESENT {
		t.Fatalf("forwarded read: %v %v", resp, err)
	}

	for name, tc := range map[string]struct {
		code int
		body string
		want codes.Code
	}{
		"peer without the route":   {404, `{"error":"rpc error: code = NotFound desc = Not Found","code":404,"message":"Not Found"}`, codes.Unimplemented},
		"peer with only the stub":  {501, `{"error":"rpc error: code = Unimplemented desc = not implemented","code":501,"message":"not implemented"}`, codes.Unimplemented},
		"box stopped on the peer":  {400, `{"error":"rpc error: code = FailedPrecondition desc = stopped","code":400,"message":"stopped"}`, codes.FailedPrecondition},
		"box gone from the peer":   {404, `{"error":"rpc error: code = NotFound desc = box alice not found","code":404,"message":"box alice not found"}`, codes.NotFound},
		"peer proxy is failing":    {502, `bad gateway`, codes.Unavailable},
		"peer answers not as JSON": {200, `<html>`, codes.Unavailable},
	} {
		if _, err := peerServer(peer(t, tc.code, tc.body)).GetBoxHook(tenantCtx("alice"), req); status.Code(err) != tc.want {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}

	if _, err := peerServer(peer(t, 200, `{}`)).GetBoxHook(tenantCtx("bob"), &pb.GetBoxHookRequest{Username: "bob"}); status.Code(err) != codes.NotFound {
		t.Errorf("a box no backend has: %v, want NotFound", err)
	}
}

func TestDaemonCapabilities_BoxHookInfo(t *testing.T) {
	if !slices.Contains(daemonCapabilities(), DaemonCapBoxHookInfo) || DaemonCapBoxHookInfo != "box_hook_info" {
		t.Fatalf("box_hook_info is not advertised: %v", daemonCapabilities())
	}
}

func TestGetBoxHook_GatewayRoute(t *testing.T) {
	mux := gwruntime.NewServeMux()
	if err := pb.RegisterContainerServiceHandlerServer(context.Background(), mux, &ContainerServer{}); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/containers/alice/box-hook", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET box-hook = %d %s, want 401", rec.Code, rec.Body.String())
	}
}
