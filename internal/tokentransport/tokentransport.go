// Package tokentransport holds the one rule for where a bearer token may be
// sent: never over plain http:// (or ws://) to a host other than this one,
// unless the operator opts in (#4400). An explicit http:// URL is not by
// itself the opt-in.
package tokentransport

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/footprintai/containarium/internal/hostport"
)

// EnvAllowPlaintext is the opt-in: a truthy value (1, true, yes, on) accepts
// plaintext to a remote server. It predates this rule as the opt-out for
// scheme-less endpoints (#3517, #4051), hence the name.
const EnvAllowPlaintext = "CONTAINARIUM_ALLOW_PLAINTEXT_FALLBACK"

// OptedIn reports whether the operator accepted plaintext to remote servers.
func OptedIn() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(EnvAllowPlaintext))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// Check refuses a URL that would carry a token in clear over the network.
func Check(u *url.URL) error {
	if u.Scheme != "http" && u.Scheme != "ws" { // url.Parse lower-cases it
		return nil
	}
	if hostport.IsLoopback(u.Host) || OptedIn() {
		return nil
	}
	return fmt.Errorf("refusing to send a token over plain %s:// to %s: use https://, or set %s=1 to accept that it crosses the network unencrypted",
		u.Scheme, u.Host, EnvAllowPlaintext)
}

// Guard wraps base (nil means http.DefaultTransport) so that a request with an
// Authorization header is checked before it is sent, redirects included.
func Guard(base http.RoundTripper) http.RoundTripper {
	return guard{base}
}

type guard struct{ base http.RoundTripper }

// Unwrap returns the guarded transport.
func (g guard) Unwrap() http.RoundTripper { return g.base }

func (g guard) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Header.Get("Authorization") != "" {
		if err := Check(req.URL); err != nil {
			if req.Body != nil {
				_ = req.Body.Close()
			}
			return nil, err
		}
	}
	base := g.base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(req)
}
