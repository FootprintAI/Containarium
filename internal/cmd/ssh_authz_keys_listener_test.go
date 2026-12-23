//go:build !windows && !containarium_client

package cmd

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/footprintai/containarium/internal/egressproxy"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// writeProcTCP writes a /proc/net/tcp under root with one 127.0.0.1 listener
// on port, owned by uid, with the given socket inode.
func writeProcTCP(t *testing.T, root string, port, uid, inode int) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	row := fmt.Sprintf("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:%04X 00000000:0000 0A 00000000:00000000 00:00000000 00000000 %5d        0 %d 1 0000000000000000 100 0 0 10 0\n", port, uid, inode)
	if err := os.WriteFile(filepath.Join(root, "net", "tcp"), []byte(row), 0o644); err != nil {
		t.Fatal(err)
	}
}

// fakeProc writes a /proc/net/tcp with one loopback listener on port owned by uid.
func fakeProc(t *testing.T, port, uid int) egressproxy.LoopbackOwner {
	t.Helper()
	root := t.TempDir()
	writeProcTCP(t, root, port, uid, 4242)
	return egressproxy.LoopbackOwner{ProcRoot: root}
}

func TestVerifyDaemonListener(t *testing.T) {
	ctx := context.Background()
	const url = "http://127.0.0.1:8080"
	if _, _, err := verifyDaemonListener(ctx, fakeProc(t, 8080, 0), url, 0); err != nil {
		t.Errorf("daemon-owned listener refused: %v", err)
	}
	if _, _, err := verifyDaemonListener(ctx, fakeProc(t, 8080, 1001), url, 0); err == nil {
		t.Error("a listener owned by a tenant account must be refused")
	}
	if _, _, err := verifyDaemonListener(ctx, fakeProc(t, 9999, 0), url, 0); err == nil {
		t.Error("no listener on the port must be refused")
	}
	if _, checked, err := verifyDaemonListener(ctx, fakeProc(t, 8080, 1001), url, -1); err != nil || checked {
		t.Errorf("check disabled with -1: checked = %v err = %v", checked, err)
	}
	if _, checked, err := verifyDaemonListener(ctx, fakeProc(t, 8080, 1001), "https://192.0.2.10:8080", 0); err != nil || checked {
		t.Errorf("a non-loopback URL is not checked: checked = %v err = %v", checked, err)
	}
}

// Only a literal 127.0.0.1 can be checked against the kernel's IPv4 table.
// Every other way of naming the loopback might dial a socket the check never
// looked at (a tenant's listener on [::1]:port while the daemon holds only
// 127.0.0.1:port), so it is refused rather than passed unchecked.
func TestVerifyDaemonListener_RefusesUnverifiableLoopbackSpellings(t *testing.T) {
	owner := fakeProc(t, 8080, 0) // the daemon owns 127.0.0.1:8080
	for _, host := range []string{
		"localhost", "LOCALHOST", "localhost.", "[::1]", "127.0.0.2", "[::ffff:127.0.0.1]",
		// Go dials an unspecified address as the local system.
		"0.0.0.0", "[::]",
	} {
		t.Run(host, func(t *testing.T) {
			_, _, err := verifyDaemonListener(context.Background(), owner, "http://"+host+":8080", 0)
			if err == nil || !strings.Contains(err.Error(), "127.0.0.1") {
				t.Fatalf("err = %v, want a refusal that points at 127.0.0.1", err)
			}
		})
	}
}

// B2: the authorizer itself runs the check, before the token file is read and
// before anything is sent.
func TestHTTPSSHAuthorizer_RefusesForeignListenerBeforeTokenOrRequest(t *testing.T) {
	var hits atomic.Int32
	daemon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		b, _ := protojson.Marshal(allowResp())
		_, _ = w.Write(b)
	}))
	defer daemon.Close()
	port := urlPort(t, daemon.URL)

	// The port is served by a tenant account (uid 1001), not the daemon (0).
	// The token file does not exist: an error about it would mean the token
	// was read before the check.
	absent := filepath.Join(t.TempDir(), "absent")
	authz := httpSSHAuthorizerWith(fakeProc(t, port, 1001), daemon.URL, absent, 0)
	_, err := authz(context.Background(), &pb.AuthorizeSSHRequest{Login: "alice"})
	if err == nil || !strings.Contains(err.Error(), "refusing to call the daemon") {
		t.Fatalf("err = %v, want the listener refusal (checked before the token file)", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("the daemon URL got %d request(s); nothing may be sent to a foreign listener", hits.Load())
	}
}

func TestHTTPSSHAuthorizer_DaemonOwnedListenerIsCalled(t *testing.T) {
	daemon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		b, _ := protojson.Marshal(allowResp())
		_, _ = w.Write(b)
	}))
	defer daemon.Close()
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("jwt-value"), 0o400); err != nil {
		t.Fatal(err)
	}
	authz := httpSSHAuthorizerWith(fakeProc(t, urlPort(t, daemon.URL), 0), daemon.URL, tokenFile, 0)
	resp, err := authz(context.Background(), &pb.AuthorizeSSHRequest{Login: "alice"})
	if err != nil || resp.GetDecision() != allowResp().GetDecision() {
		t.Fatalf("resp = %v err = %v, want the daemon's ALLOW", resp, err)
	}
}

// S2: a listener that changed while the call was in flight (the daemon
// restarted and something else took the port) is not trusted for its answer.
func TestHTTPSSHAuthorizer_ListenerChangedDuringCallIsNoDecision(t *testing.T) {
	root := t.TempDir()
	var port int
	daemon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// Same uid, a different socket: not the listener that was checked.
		writeProcTCP(t, root, port, 0, 9999)
		b, _ := protojson.Marshal(allowResp())
		_, _ = w.Write(b)
	}))
	defer daemon.Close()
	port = urlPort(t, daemon.URL)
	writeProcTCP(t, root, port, 0, 4242)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("jwt-value"), 0o400); err != nil {
		t.Fatal(err)
	}
	authz := httpSSHAuthorizerWith(egressproxy.LoopbackOwner{ProcRoot: root}, daemon.URL, tokenFile, 0)
	if resp, err := authz(context.Background(), &pb.AuthorizeSSHRequest{Login: "alice"}); err == nil {
		t.Fatalf("resp = %v, want an error: the answer came from a listener that was not checked", resp)
	}
}

func urlPort(t *testing.T, raw string) int {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	p, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	return p
}
