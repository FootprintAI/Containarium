package cmd

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/client"
	"github.com/footprintai/containarium/internal/credentials"
	"github.com/footprintai/containarium/internal/sshkey"
)

type keyListTransport struct{ urls []string }

func (k *keyListTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	k.urls = append(k.urls, req.URL.String())
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader(`{}`)),
		Request:    req,
	}, nil
}

// #4400: after an https:// login, the key check lists keys on the other saved
// servers with their stored tokens. One saved as remote http:// must not be
// sent its token unless the operator opted in.
func TestLoginKeyCheckRefusesTokenToOtherPlaintextServer(t *testing.T) {
	const (
		loginServer = "https://cp.example.test"
		otherServer = "http://plain.example.test:8080"
	)
	for _, tc := range []struct {
		name    string
		optIn   string
		refused bool
	}{
		{name: "refused without the opt-in", refused: true},
		{name: "sent with the opt-in", optIn: "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(client.EnvAllowPlaintextFallback, tc.optIn)
			t.Setenv("HOME", t.TempDir())
			path, err := credentials.DefaultPath()
			if err != nil {
				t.Fatal(err)
			}
			cf := credentials.NewCredentialsFile()
			cf.Set(loginServer, credentials.ServerCreds{Token: "login-token"})
			cf.Set(otherServer, credentials.ServerCreds{Token: "other-token"})
			if err := credentials.Save(path, cf); err != nil {
				t.Fatal(err)
			}

			rec := &keyListTransport{}
			prev := http.DefaultTransport
			http.DefaultTransport = rec
			t.Cleanup(func() { http.DefaultTransport = prev })

			now := time.Now()
			retired := now.Add(-time.Hour)
			keys := []sshkey.SSHKey{{Fingerprint: "SHA256:retired", RetiredAt: &retired}}
			_, err = protectKeysOnOtherServers(context.Background(), loginServer, keys, now)

			if tc.refused {
				if err == nil || !strings.Contains(err.Error(), client.EnvAllowPlaintextFallback) {
					t.Fatalf("error = %v, want a refusal naming %s", err, client.EnvAllowPlaintextFallback)
				}
				if len(rec.urls) != 0 {
					t.Fatalf("requests sent = %v, want none", rec.urls)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(rec.urls) != 1 || !strings.HasPrefix(rec.urls[0], otherServer) {
				t.Fatalf("requests sent = %v, want one to %s", rec.urls, otherServer)
			}
		})
	}
}
