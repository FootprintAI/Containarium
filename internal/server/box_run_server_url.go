package server

import (
	"net"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// DaemonCapBoxRunServerURL: StartBoxRunRequest.server_url is honoured: the
// run's environment names the server its box-side tools report to.
const DaemonCapBoxRunServerURL = "box_run_server_url"

// boxRunServerURLEnv is the variable the run exports; the guardrail hook and
// `containarium guardrail flush` read it (guardrailhook.ServerURLEnv).
const boxRunServerURLEnv = "CONTAINARIUM_SERVER_URL"

// boxRunServerURLMaxBytes bounds StartBoxRunRequest.server_url.
const boxRunServerURLMaxBytes = 2048

// validateBoxRunServerURL refuses a server_url the run's tools would refuse
// to use. The run presents its token to this address, so it must be https, or
// http to a loopback host (the same rule the guardrail flush applies), and it
// is an origin, not a place to carry a credential or a query. Empty sets none.
func validateBoxRunServerURL(raw string) error {
	if raw == "" {
		return nil
	}
	switch {
	case len(raw) > boxRunServerURLMaxBytes:
		return status.Errorf(codes.InvalidArgument, "server_url is longer than %d bytes", boxRunServerURLMaxBytes)
	case !utf8.ValidString(raw):
		return status.Error(codes.InvalidArgument, "server_url is not valid UTF-8")
	case strings.ContainsFunc(raw, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }):
		return status.Error(codes.InvalidArgument, "server_url contains a control character or whitespace")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return status.Error(codes.InvalidArgument, "server_url is not an absolute URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return status.Error(codes.InvalidArgument, "server_url must not carry credentials, a query or a fragment")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if ip := net.ParseIP(u.Hostname()); !(u.Hostname() == "localhost" || (ip != nil && ip.IsLoopback())) {
			return status.Error(codes.InvalidArgument, "server_url must be https (http is allowed only to a loopback address)")
		}
	default:
		return status.Error(codes.InvalidArgument, "server_url must be https (http is allowed only to a loopback address)")
	}
	return nil
}

// boxRunServerURLExport is the run shell's export of the server URL; empty
// when the run has none.
func boxRunServerURLExport(serverURL string) string {
	if serverURL == "" {
		return ""
	}
	return "export " + boxRunServerURLEnv + "=" + shellSingleQuote(serverURL) + "; "
}
