package cmd

import (
	"net/http"
	"time"

	"github.com/footprintai/containarium/internal/tokentransport"
)

// tokenHTTPClient is the http.Client for a command that sets Authorization on
// its own request: it refuses to send the token to a remote http:// server
// (#4400). Commands using internal/client get the same check there.
func tokenHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: tokentransport.Guard(nil)}
}
