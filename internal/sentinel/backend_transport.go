package sentinel

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/footprintai/containarium/internal/hostport"
)

// #3515 — the sentinel→backend hop. /certs (which answers with private
// keys), /authorized-keys[/sentinel], the SSH authz requests and the SSH
// session shipper (which carries the audit-ingest bearer) all go to the
// backend daemon's gateway port. Request signatures authenticate the
// sentinel but encrypt nothing.
//
// Since #4051 the hop is TLS by default, verified against the pool's peer CA
// with the backend ID as the expected name (the daemon serves its
// sentinel-issued peer leaf on that port). Plain http off this host needs
// --backend-insecure-http, which warns on every call.
//
// A loopback address never leaves this host in clear: it is a daemon on the
// sentinel host, or a tunnel backend's alias, whose traffic is carried in the
// tunnel's TLS session. It stays plain http unless --backend-tls is set.

// backendInsecureOptOut names the plaintext opt-out in every refusal.
const backendInsecureOptOut = "--backend-insecure-http (CONTAINARIUM_BACKEND_INSECURE_HTTP=1)"

// BackendTransport is the http.RoundTripper for every sentinel→backend call.
// The zero value is TLS off this host and plain http on loopback.
type BackendTransport struct {
	TLS          bool          // --backend-tls: TLS on loopback too; wins over InsecureHTTP
	InsecureHTTP bool          // --backend-insecure-http
	CAPEM        func() []byte // the pool's peer CA; empty fails every TLS call
	// InFleetName is the certificate name expected from the in-fleet backend
	// (--backend-tls-name), whose sentinel-side ID is not the daemon's
	// --backend-id. Empty means the sentinel-side ID.
	InFleetName string
	Logf        func(format string, args ...any) // nil means log.Printf

	// dial overrides the TCP dialer; tests only.
	dial func(ctx context.Context, network, addr string) (net.Conn, error)

	mu    sync.Mutex
	hosts map[string]string          // "ip:port" → backend ID, recorded by BaseURL
	tlsTr map[string]*http.Transport // backend ID → transport pinned to caPEM
	caPEM []byte
	plain *http.Transport
}

// BaseURL returns the scheme://ip:port base of backendID's gateway.
func (t *BackendTransport) BaseURL(backendID, ip string, port int) (string, error) {
	host := net.JoinHostPort(ip, strconv.Itoa(port))
	if !t.TLS && (t.InsecureHTTP || hostport.IsLoopback(host)) {
		return "http://" + host, nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.hosts == nil {
		t.hosts = make(map[string]string)
	}
	t.hosts[host] = backendID
	return "https://" + host, nil
}

// certName is the certificate name expected from backendID.
func (t *BackendTransport) certName(backendID string) string {
	if backendID == inFleetBackendID && t.InFleetName != "" {
		return t.InFleetName
	}
	return backendID
}

// newTransport is a clone of the default transport with the test dialer.
func (t *BackendTransport) newTransport() *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if t.dial != nil {
		tr.DialContext, tr.Proxy = t.dial, nil
	}
	return tr
}

// Client returns an http.Client over this transport; timeout 0 means none.
func (t *BackendTransport) Client(timeout time.Duration) *http.Client {
	return &http.Client{Transport: t, Timeout: timeout}
}

// RoundTrip implements http.RoundTripper.
func (t *BackendTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme == "https" {
		rt, err := t.tlsTransport(req.URL.Host)
		if err != nil {
			return nil, err
		}
		resp, err := rt.RoundTrip(req)
		if err != nil {
			return nil, t.explainTLSError(req.URL.Host, err)
		}
		return resp, nil
	}
	if !hostport.IsLoopback(req.URL.Host) {
		if !t.InsecureHTTP {
			return nil, fmt.Errorf("plaintext http to backend %s refused: use TLS, or set %s to accept plaintext", req.URL.Host, backendInsecureOptOut)
		}
		logf := t.Logf
		if logf == nil {
			logf = log.Printf
		}
		logf("[sentinel] WARNING: plaintext http to backend %s for %s; unset %s to verify the backend against the pool's peer CA (#3515)", req.URL.Host, req.URL.Path, backendInsecureOptOut)
	}
	t.mu.Lock()
	if t.plain == nil {
		t.plain = t.newTransport()
	}
	rt := t.plain
	t.mu.Unlock()
	return rt.RoundTrip(req)
}

// explainTLSError adds what to set to a failed TLS call.
func (t *BackendTransport) explainTLSError(host string, err error) error {
	t.mu.Lock()
	id := t.hosts[host]
	t.mu.Unlock()
	var nameErr x509.HostnameError
	if errors.As(err, &nameErr) {
		return fmt.Errorf("backend TLS to %s: %w; the daemon's --backend-id must be %q, or for the in-fleet backend set --backend-tls-name to the daemon's --backend-id", host, err, t.certName(id))
	}
	return fmt.Errorf("backend TLS to %s: %w; the backend serves its peer certificate once its daemon has CONTAINARIUM_SENTINEL_URL, CONTAINARIUM_SENTINEL_AUTH_SECRET and (for an https sentinel URL) CONTAINARIUM_SENTINEL_CA_FILE, or set %s on the sentinel to accept plaintext", host, err, backendInsecureOptOut)
}

// tlsTransport returns host's transport, pinned to the current peer CA and to
// the backend's certificate name. Rebuilt when the CA changes.
func (t *BackendTransport) tlsTransport(host string) (*http.Transport, error) {
	var caPEM []byte
	if t.CAPEM != nil {
		caPEM = t.CAPEM()
	}
	if len(caPEM) == 0 {
		return nil, fmt.Errorf("backend TLS to %s: no peer CA configured on this sentinel; set CONTAINARIUM_CA_KEY_FILE (create the key with `containarium pki generate-ca`), or set %s to accept plaintext", host, backendInsecureOptOut)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	id, ok := t.hosts[host]
	if !ok {
		return nil, fmt.Errorf("backend TLS to %s: not a known backend address", host)
	}
	if !bytes.Equal(caPEM, t.caPEM) {
		t.caPEM, t.tlsTr = caPEM, make(map[string]*http.Transport)
	}
	if tr, ok := t.tlsTr[id]; ok {
		return tr, nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("backend TLS to %s: peer CA is not parseable", host)
	}
	tr := t.newTransport()
	tr.TLSClientConfig = &tls.Config{RootCAs: pool, ServerName: t.certName(id), MinVersion: tls.VersionTLS12}
	t.tlsTr[id] = tr
	return tr, nil
}

// defaultBackendTransport serves stores that were not given one: it has no
// peer CA, so only loopback backends are reachable.
var defaultBackendTransport = &BackendTransport{}

func orDefaultTransport(t *BackendTransport) *BackendTransport {
	if t == nil {
		return defaultBackendTransport
	}
	return t
}
