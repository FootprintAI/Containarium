package cmd

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/client"
	"google.golang.org/protobuf/types/known/emptypb"
)

type reachedNetwork struct{ urls []string }

func (r *reachedNetwork) RoundTrip(req *http.Request) (*http.Response, error) {
	r.urls = append(r.urls, req.URL.String())
	return nil, errors.New("reached the network")
}

// #4400: every CLI path that builds its own request refuses to send the token
// to a remote http:// server, naming the opt-in.
func TestCLIPathsRefuseTokenOverRemotePlaintext(t *testing.T) {
	const remote = "http://host.example.com:8080"
	t.Setenv(client.EnvAllowPlaintextFallback, "")
	rec := &reachedNetwork{}
	prevRT := http.DefaultTransport
	prevServer, prevToken, prevHTTP := serverAddr, authToken, httpMode
	http.DefaultTransport = rec
	serverAddr, authToken, httpMode = remote, "tok", true
	t.Cleanup(func() {
		http.DefaultTransport = prevRT
		serverAddr, authToken, httpMode = prevServer, prevToken, prevHTTP
	})

	// Keep connect / ssh / login away from the real credentials file.
	t.Setenv("HOME", t.TempDir())
	ctx := context.Background()

	paths := map[string]func() error{
		"backends list":             func() error { _, err := fetchBackends(); return err },
		"backends get":              func() error { return runBackendsGet(backendsGetCmd, []string{"b"}) },
		"backends profile":          func() error { return runBackendsProfile(backendsProfileCmd, []string{"b"}) },
		"backends self-measurement": func() error { return runBackendsSelfMeasurement(backendsSelfMeasurementCmd, []string{"b"}) },
		"backends upgrade":          func() error { return runBackendsUpgrade(backendsUpgradeCmd, nil) },
		"backends validate-gpu":     func() error { return runBackendsValidateGPU(backendsValidateGPUCmd, []string{"b"}) },
		"getJSON":                   func() error { return getJSON(remote+"/v1/x", &struct{}{}) },
		"capacity":                  func() error { return capacityCall(http.MethodGet, "/v1/x", nil) },
		"move": func() error {
			prev := moveTargetBackend
			moveTargetBackend = "b"
			defer func() { moveTargetBackend = prev }()
			return runMove(moveCmd, []string{"alice"})
		},
		"bad-destinations post":   func() error { return postJSON(remote+"/v1/x", []byte("{}"), &struct{}{}) },
		"bad-destinations delete": func() error { return deleteJSON(remote + "/v1/x") },
		"event stream": func() error {
			return streamGatewayEvents(ctx, remote+"/v1/x", io.Discard, false, nil)
		},
		"process policy": func() error {
			return policyRoundTrip(http.MethodGet, remote+"/v1/x", nil, &emptypb.Empty{})
		},
		"network-policy get":  func() error { _, _, err := getNetworkPolicy("t"); return err },
		"network-policy json": func() error { return doJSON(http.MethodGet, remote+"/v1/x", nil, nil) },
		"org":                 func() error { _, err := doCloudAPIRequest(http.MethodGet, "/v1/x", nil); return err },
		"traffic": func() error {
			prev := trafficServerFlag
			trafficServerFlag = remote
			defer func() { trafficServerFlag = prev }()
			return trafficGet(ctx, "/v1/x", nil, &struct{}{})
		},
		"connect": func() error {
			api, err := newConnectAPI(remote)
			if err != nil {
				return err
			}
			_, err = api.do(ctx, http.MethodGet, "/v1/x", nil, nil)
			return err
		},
		"ssh": func() error {
			api, err := newSSHHTTPClient(remote)
			if err != nil {
				return err
			}
			return api.doJSON(ctx, http.MethodGet, "/v1/x", nil, nil)
		},
		"console attach": func() error { return attachConsole("alice") },
		"login": func() error {
			prev := loginServer
			loginServer = remote
			defer func() { loginServer = prev }()
			return runLogin(loginCmd, nil)
		},
	}
	for name, run := range paths {
		t.Run(name, func(t *testing.T) {
			rec.urls = nil
			done := make(chan error, 1)
			go func() { done <- run() }()
			select {
			case err := <-done:
				if err == nil || !strings.Contains(err.Error(), client.EnvAllowPlaintextFallback) {
					t.Errorf("err = %v, want a refusal naming %s", err, client.EnvAllowPlaintextFallback)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("no refusal within 3s")
			}
			if len(rec.urls) != 0 {
				t.Errorf("request reached the network: %v", rec.urls)
			}
		})
	}
}

// A command file that sets Authorization itself must get its http.Client from
// tokenHTTPClient, so a new command cannot skip the check.
func TestCommandsUseTheGuardedClient(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f) // #nosec G304 -- files of this package
		if err != nil {
			t.Fatal(err)
		}
		src := string(b)
		if strings.Contains(src, `Header.Set("Authorization"`) && strings.Contains(src, "http.Client{") {
			t.Errorf("%s sets Authorization and builds its own http.Client; use tokenHTTPClient", f)
		}
	}
}
