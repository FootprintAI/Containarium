package cmd

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/client"
)

// redirectingTransport answers the first request with a redirect to target and
// every later one with body, recording what it was asked to send.
type redirectingTransport struct {
	target string
	body   string
	urls   []string
}

func (r *redirectingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r.urls = append(r.urls, req.URL.String())
	if req.Body != nil {
		_ = req.Body.Close()
	}
	resp := &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader(r.body)),
		Request:    req,
	}
	if len(r.urls) == 1 {
		resp.StatusCode = http.StatusTemporaryRedirect
		resp.Header.Set("Location", r.target)
		resp.Body = http.NoBody
	}
	return resp, nil
}

// #4400: login's requests carry no Authorization header, but the server returns
// the token in the response, so a redirect to remote http:// must not be followed.
func TestLoginRefusesRedirectToRemotePlaintext(t *testing.T) {
	const origin = "https://cp.example.test"
	calls := []struct {
		name string
		body string
		do   func(*http.Client) error
	}{
		{
			name: "create session",
			body: `{"sessionId":"s1","verificationUrl":"https://cp.example.test/approve"}`,
			do: func(hc *http.Client) error {
				_, err := createSession(context.Background(), hc, origin, "dev")
				return err
			},
		},
		{
			name: "session status",
			body: `{"status":"pending"}`,
			do: func(hc *http.Client) error {
				_, err := fetchSessionStatus(context.Background(), hc, origin+"/v1/cli/sessions/s1/status")
				return err
			},
		},
	}
	targets := []struct {
		name    string
		target  string
		optIn   string
		refused bool
	}{
		{name: "remote http", target: "http://plain.example.test/x", refused: true},
		{name: "remote http with opt-in", target: "http://plain.example.test/x", optIn: "1"},
		{name: "loopback http", target: "http://127.0.0.1:8080/x"},
		{name: "remote https", target: "https://other.example.test/x"},
	}
	for _, call := range calls {
		for _, tc := range targets {
			t.Run(call.name+"/"+tc.name, func(t *testing.T) {
				t.Setenv(client.EnvAllowPlaintextFallback, tc.optIn)
				rt := &redirectingTransport{target: tc.target, body: call.body}
				hc := loginHTTPClient()
				hc.Transport = rt
				err := call.do(hc)
				if tc.refused {
					if err == nil || !strings.Contains(err.Error(), client.EnvAllowPlaintextFallback) {
						t.Fatalf("error = %v, want a refusal naming %s", err, client.EnvAllowPlaintextFallback)
					}
					if len(rt.urls) != 1 {
						t.Fatalf("requests sent = %v, want only the https one", rt.urls)
					}
					return
				}
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if len(rt.urls) != 2 || rt.urls[1] != tc.target {
					t.Fatalf("requests sent = %v, want the redirect to %s followed", rt.urls, tc.target)
				}
			})
		}
	}
}

func TestLoginKeepsDefaultRedirectLimit(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "https://cp.example.test/", nil)
	if err != nil {
		t.Fatal(err)
	}
	check := loginHTTPClient().CheckRedirect
	if check == nil {
		t.Fatal("login client has no redirect policy")
	}
	if err := check(req, make([]*http.Request, 9)); err != nil {
		t.Fatalf("10th request refused: %v", err)
	}
	if err := check(req, make([]*http.Request, 10)); err == nil {
		t.Fatal("redirect past the limit of 10 was allowed")
	}
}
