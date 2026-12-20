package gateway

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/auth"
)

// startRelayGateway runs the real gateway mux on a loopback port.
func startRelayGateway(t *testing.T, webhookURL string, configure func(*GatewayServer)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()

	tm, err := auth.NewTokenManager(strings.Repeat("k", 48), "test")
	if err != nil {
		t.Fatal(err)
	}
	gs := NewGatewayServer("127.0.0.1:1", port, auth.NewAuthMiddleware(tm), "", "", "")
	gs.SetAlertRelayConfig(webhookURL, "signing-secret")
	if configure != nil {
		configure(gs)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = gs.Start(ctx) }()

	base := "http://127.0.0.1:" + strconv.Itoa(port)
	for i := 0; i < 100; i++ {
		if resp, err := http.Get(base + "/health"); err == nil {
			_ = resp.Body.Close()
			return base
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("gateway did not start")
	return ""
}

func postRelay(t *testing.T, base, authorization string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, base+"/internal/alert-relay", strings.NewReader(`{"alerts":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func TestAlertRelayRejectsAnonymous(t *testing.T) {
	var delivered atomic.Int32
	hook := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { delivered.Add(1) }))
	defer hook.Close()

	status, _ := postRelay(t, startRelayGateway(t, hook.URL, nil), "")
	if status != http.StatusUnauthorized || delivered.Load() != 0 {
		t.Fatalf("status=%d deliveries=%d, want 401 and 0", status, delivered.Load())
	}
}

func TestAlertRelayToken(t *testing.T) {
	var delivered atomic.Int32
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		delivered.Add(1)
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte("provider detail"))
	}))
	defer hook.Close()
	token := AlertRelayToken([]byte("daemon-key"))
	base := startRelayGateway(t, hook.URL, func(gs *GatewayServer) { gs.SetAlertRelayToken(token) })

	for _, bad := range []string{"", "Bearer ", "Bearer wrong", token} {
		if status, _ := postRelay(t, base, bad); status != http.StatusUnauthorized {
			t.Errorf("Authorization %q: status=%d, want 401", bad, status)
		}
	}
	status, body := postRelay(t, base, "Bearer "+token)
	if status != http.StatusAccepted || body != "" || delivered.Load() != 1 {
		t.Fatalf("status=%d body=%q deliveries=%d, want 202, empty, 1", status, body, delivered.Load())
	}
	if AlertRelayToken(nil) != "" {
		t.Error("empty key must yield no token")
	}
}

func TestAlertRelayDoesNotLeakWebhookURL(t *testing.T) {
	hook := httptest.NewServer(http.NotFoundHandler())
	url := hook.URL + "/hook?api_key=placeholder-credential"
	hook.Close() // unreachable: forwarding fails

	token := AlertRelayToken([]byte("daemon-key"))
	base := startRelayGateway(t, url, func(gs *GatewayServer) { gs.SetAlertRelayToken(token) })
	status, body := postRelay(t, base, "Bearer "+token)
	if status != http.StatusBadGateway {
		t.Fatalf("status=%d, want 502", status)
	}
	if strings.Contains(body, "placeholder-credential") {
		t.Fatalf("response discloses the webhook URL: %s", body)
	}
}
