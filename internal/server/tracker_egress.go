package server

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/tracker"
	"github.com/footprintai/containarium/internal/tracker/submit"
)

// trackerEgressFromEnv reads the operator's allow-list. A bad value is logged
// and leaves the strict default.
func trackerEgressFromEnv() tracker.EgressPolicy {
	p, err := tracker.ParseEgressPolicy(os.Getenv(tracker.EgressAllowEnv))
	if err != nil {
		log.Printf("[tracker] ignoring allow-list: %v", err)
		return tracker.EgressPolicy{}
	}
	return p
}

// trackerRoundTripper is the one transport every tracker API request uses.
func (s *ContainerServer) trackerRoundTripper() http.RoundTripper {
	s.trackerTransportOnce.Do(func() { s.trackerTransport = s.trackerEgress.Transport() })
	return s.trackerTransport
}

// checkTrackerBaseURL applies to stored connections too, which may predate
// the check in SetTrackerConnection.
func checkTrackerBaseURL(baseURL string) error {
	if err := tracker.ValidateBaseURL(baseURL); err != nil {
		return status.Errorf(codes.FailedPrecondition, "tracker connection: %v", err)
	}
	return nil
}

// newGitPusher returns the production pusher, bound to the egress policy.
func (s *ContainerServer) newGitPusher() *submit.ExecGitPusher {
	p := submit.NewGitPusher()
	p.Egress = s.gitEgress
	return p
}

// gitEgress checks a push target and returns the git config that holds git to
// the checked addresses: it runs as a subprocess, outside our transport.
// http.curloptResolve needs git 2.37; older git ignores it, leaving only the
// check.
func (s *ContainerServer) gitEgress(ctx context.Context, remoteURL string) ([]submit.GitConfig, error) {
	u, err := url.Parse(remoteURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("remote URL must be an http(s) URL")
	}
	addrs, err := s.trackerEgress.Resolve(ctx, u.Hostname())
	if err != nil {
		return nil, err
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	ips := make([]string, len(addrs))
	for i, a := range addrs {
		ips[i] = a.String()
		if a.Is6() {
			ips[i] = "[" + ips[i] + "]"
		}
	}
	cfg := []submit.GitConfig{{Key: "http.followRedirects", Value: "false"}}
	if net.ParseIP(u.Hostname()) == nil {
		cfg = append(cfg, submit.GitConfig{Key: "http.curloptResolve",
			Value: u.Hostname() + ":" + port + ":" + strings.Join(ips, ",")})
	}
	return cfg, nil
}
