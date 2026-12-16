package tokentransport

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// #4400: a token is not sent over plain http to a remote server.
func TestCheck(t *testing.T) {
	for _, tc := range []struct {
		url, optIn string
		refused    bool
	}{
		{"http://203.0.113.7:8080", "", true},
		{"HTTP://host.example.com", "", true},
		{"ws://host.example.com/v1/x", "", true},
		{"http://10.0.0.5:8080", "", true},
		{"http://localhost.example.com", "", true},
		{"http://0.0.0.0:8080", "", true},
		{"http://203.0.113.7:8080", "0", true},
		{"http://203.0.113.7:8080", "1", false},
		{"ws://host.example.com", "true", false},
		{"https://host.example.com", "", false},
		{"wss://host.example.com", "", false},
		{"http://localhost:8080", "", false},
		{"http://127.0.0.1:8080", "", false},
		{"http://[::1]:8080", "", false},
	} {
		t.Setenv(EnvAllowPlaintext, tc.optIn)
		u, err := url.Parse(tc.url)
		if err != nil {
			t.Fatal(err)
		}
		err = Check(u)
		if (err != nil) != tc.refused {
			t.Errorf("Check(%q, opt-in=%q) = %v, want refused=%v", tc.url, tc.optIn, err, tc.refused)
		}
		if err != nil && !strings.Contains(err.Error(), EnvAllowPlaintext) {
			t.Errorf("error %q does not name the opt-in %s", err, EnvAllowPlaintext)
		}
	}
}

type recorder struct {
	seen     []string
	redirect string
}

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	r.seen = append(r.seen, req.URL.String())
	resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody, Request: req}
	if r.redirect != "" && len(r.seen) == 1 {
		resp.StatusCode = http.StatusTemporaryRedirect
		resp.Header.Set("Location", r.redirect)
	}
	return resp, nil
}

func get(t *testing.T, c *http.Client, url, auth string) error {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := c.Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
	return err
}

func TestGuard(t *testing.T) {
	t.Setenv(EnvAllowPlaintext, "")
	rec := &recorder{}
	c := &http.Client{Transport: Guard(rec)}

	if err := get(t, c, "http://host.example.com/a", "Bearer tok"); err == nil {
		t.Error("token over remote http was not refused")
	}
	if len(rec.seen) != 0 {
		t.Fatalf("a refused request reached the network: %v", rec.seen)
	}
	for _, ok := range []struct{ url, auth string }{
		{"http://host.example.com/anon", ""},
		{"https://host.example.com/a", "Bearer tok"},
		{"http://127.0.0.1:8080/a", "Bearer tok"},
	} {
		if err := get(t, c, ok.url, ok.auth); err != nil {
			t.Errorf("GET %s: %v", ok.url, err)
		}
	}
}

// Go keeps Authorization across a redirect to the same host, so a downgrade
// from https has to be caught per request.
func TestGuard_RefusesRedirectToPlaintext(t *testing.T) {
	t.Setenv(EnvAllowPlaintext, "")
	rec := &recorder{redirect: "http://host.example.com/b"}
	c := &http.Client{Transport: Guard(rec)}
	if err := get(t, c, "https://host.example.com/a", "Bearer tok"); err == nil {
		t.Fatal("redirect to http carried the token")
	}
	if len(rec.seen) != 1 {
		t.Fatalf("requests sent = %v, want only the https one", rec.seen)
	}
}
