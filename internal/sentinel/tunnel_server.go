package sentinel

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
)

// tunnelTLSRequiredError is the answer a cleartext peer gets. It is written
// as the ordinary handshake response so an older client prints a readable
// reason instead of hanging.
const tunnelTLSRequiredError = "tls required; upgrade the tunnel client and set --sentinel-pin"

// DefaultTunnelAPIBindAddr is the IP the per-backend API listener
// (ExternalPortBase+N, forwarding to the backend's port 8080) binds to by
// default. Everything on the sentinel reaches a backend through its loopback
// alias or the tunnel registry; set TunnelServer.APIBindAddr to an internal
// address only when a daemon on another host lists this port in --peers.
const DefaultTunnelAPIBindAddr = "127.0.0.1"

// TunnelServer listens for incoming tunnel connections from remote spot instances.
// Each connected spot gets a loopback alias, and the server opens local TCP proxy
// listeners that forward traffic through the yamux session to the spot.
//
// A session arrives over TLS: a ClientHello offering TunnelALPN, terminated
// here with the identity set by SetTunnelIdentity. A peer that opens in the
// clear is answered with tunnelTLSRequiredError and closed.
type TunnelServer struct {
	listenAddr string
	policy     *TokenPolicy
	registry   *TunnelRegistry

	// httpsPort is the sentinel's own ConnMux HTTPS port (the maintenance/SNI
	// listener's wildcard bind). No spot ever gets a loopback listener for
	// it — see loopbackPortsFor. Zero disables the exclusion (e.g. in tests
	// that don't run a ConnMux).
	httpsPort int

	// APIBindAddr is the IP the per-backend API listener binds to.
	// NewTunnelServer sets DefaultTunnelAPIBindAddr; empty means the same.
	APIBindAddr string

	// tlsConfig terminates TLS tunnel sessions. Nil until SetTunnelIdentity
	// is called; TLS peers are closed while it is nil.
	tlsConfig *tls.Config

	// Callbacks for Manager integration
	OnConnect func(spot *TunnelSpot)
	// ClaimCheck, when set, can refuse a validated handshake before anything
	// is registered. The Manager uses it to keep a second owner from
	// replacing a pool's live primary.
	ClaimCheck   func(hs *TunnelHandshake) error
	OnDisconnect func(spot *TunnelSpot)

	// Active proxy listeners per spot. Keyed by spotID and tagged with the
	// registration generation that installed them, so a superseded watcher
	// cannot close the listeners belonging to the registration that replaced
	// it (#769).
	mu        sync.Mutex
	proxies   map[string]proxySet
	cancelCtx context.CancelFunc

	// goroutines counts every goroutine the server starts on behalf of a
	// tunnel session (connection handlers, session monitors, proxy loops and
	// proxied connections), so Wait can report when none is left.
	goroutines sync.WaitGroup
}

// proxySet is one registration's listeners plus the generation that owns them.
type proxySet struct {
	gen       uint64
	listeners []net.Listener
}

// NewTunnelServer creates a new tunnel server with a token-bound pool
// authorization policy. To preserve the legacy single-token behavior
// (any pool allowed), pass a policy with a single rule:
//
//	policy := NewTokenPolicy()
//	policy.Allow(token, "*")
//	srv := NewTunnelServer(addr, policy, registry, httpsPort)
//
// httpsPort is the sentinel's own ConnMux HTTPS port; pass 0 if this
// TunnelServer never runs alongside a ConnMux (e.g. in a test).
func NewTunnelServer(listenAddr string, policy *TokenPolicy, registry *TunnelRegistry, httpsPort int) *TunnelServer {
	return &TunnelServer{
		listenAddr:  listenAddr,
		policy:      policy,
		registry:    registry,
		httpsPort:   httpsPort,
		APIBindAddr: DefaultTunnelAPIBindAddr,
		proxies:     make(map[string]proxySet),
	}
}

// SetTunnelIdentity installs the identity presented to TLS tunnel peers.
// Call it before Serve.
func (ts *TunnelServer) SetTunnelIdentity(id *TunnelIdentity) {
	ts.tlsConfig = tunnelTLSServerConfig(id)
}

// tunnelTLSServerConfig is the listener side of the tunnel transport: the
// identity's certificate, TLS 1.3 only, the tunnel ALPN protocol, and no
// client certificate (the peer is authenticated by the token inside). It
// is separate from the HTTPS configs that serve the certificate store.
func tunnelTLSServerConfig(id *TunnelIdentity) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{id.TLSCertificate()},
		NextProtos:   []string{TunnelALPN},
		MinVersion:   tls.VersionTLS13,
		ClientAuth:   tls.NoClientCert,
	}
}

// acceptTransport classifies a freshly accepted connection by its first
// byte and returns the connection the handshake is read from. A TLS record
// (0x16) is terminated with the tunnel identity and must negotiate
// TunnelALPN. Anything else is answered with tunnelTLSRequiredError before
// its handshake line is read and counted as refused. The caller closes the
// returned connection on error.
func (ts *TunnelServer) acceptTransport(conn net.Conn) (net.Conn, TunnelTransport, error) {
	first := make([]byte, 1)
	if _, err := io.ReadFull(conn, first); err != nil {
		return conn, "", fmt.Errorf("read first byte: %w", err)
	}
	conn = &peekedConn{Conn: conn, peeked: first}

	if first[0] != 0x16 {
		ts.registry.noteCleartextRefused()
		_ = writeHandshakeResponse(conn, &TunnelHandshakeResponse{OK: false, Error: tunnelTLSRequiredError})
		return conn, "", errors.New("cleartext tunnel session refused: tls required")
	}

	if ts.tlsConfig == nil {
		return conn, "", errors.New("TLS tunnel session but no tunnel identity is configured")
	}
	tlsConn := tls.Server(conn, ts.tlsConfig)
	if err := tlsConn.Handshake(); err != nil {
		return tlsConn, "", fmt.Errorf("tunnel TLS handshake: %w", err)
	}
	if proto := tlsConn.ConnectionState().NegotiatedProtocol; proto != TunnelALPN {
		return tlsConn, "", fmt.Errorf("tunnel TLS session negotiated ALPN %q, want %q", proto, TunnelALPN)
	}
	return tlsConn, TunnelTransportTLS, nil
}

// spawn runs f on a goroutine tracked by Wait.
func (ts *TunnelServer) spawn(f func()) {
	ts.goroutines.Add(1)
	go func() {
		defer ts.goroutines.Done()
		f()
	}()
}

// Wait blocks until every goroutine the server started for a tunnel session
// has exited. It does not stop anything: cancel the context passed to Serve
// and close or unregister the sessions first, or it waits for them forever.
// Tests use it on cleanup so no session goroutine (notably monitorSession,
// whose cleanup logs and runs `ip addr del`) outlives the test that owns it.
func (ts *TunnelServer) Wait() { ts.goroutines.Wait() }

// Run starts the tunnel server on its own port. Blocks until ctx is cancelled.
func (ts *TunnelServer) Run(ctx context.Context) error {
	ln, err := net.Listen("tcp", ts.listenAddr)
	if err != nil {
		return fmt.Errorf("tunnel server listen on %s: %w", ts.listenAddr, err)
	}
	defer func() { _ = ln.Close() }()

	log.Printf("[tunnel-server] listening on %s", ts.listenAddr)
	return ts.Serve(ctx, ln)
}

// Serve accepts tunnel connections from the given listener. Use this when the
// listener is provided externally (e.g., from a ConnMux). Blocks until ctx is
// cancelled or the listener is closed.
func (ts *TunnelServer) Serve(ctx context.Context, ln net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	ts.cancelCtx = cancel

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
				// Check if the listener was closed (net.ErrClosed or similar)
				if isClosedErr(err) {
					return nil
				}
				log.Printf("[tunnel-server] accept error: %v", err)
				continue
			}
		}
		ts.spawn(func() { ts.handleConnection(ctx, conn) })
	}
}

func (ts *TunnelServer) handleConnection(ctx context.Context, conn net.Conn) {
	remoteAddr := conn.RemoteAddr().String()
	log.Printf("[tunnel-server] new connection from %s", remoteAddr)

	// Set deadline for the transport setup and the handshake
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	conn, transport, err := ts.acceptTransport(conn)
	if err != nil {
		log.Printf("[tunnel-server] %s: %v", remoteAddr, err)
		_ = conn.Close()
		return
	}

	// Read handshake
	hs, err := readHandshake(conn)
	if err != nil {
		log.Printf("[tunnel-server] handshake read error from %s: %v", remoteAddr, err)
		_ = conn.Close()
		return
	}

	// Validate. The handshake must be v2 and its proof must match the
	// keying material this end exports from the same session.
	if err := ts.validate(conn, hs); err != nil {
		log.Printf("[tunnel-server] handshake validation failed from %s: %v", remoteAddr, err)
		_ = writeHandshakeResponse(conn, &TunnelHandshakeResponse{OK: false, Error: err.Error()})
		_ = conn.Close()
		return
	}

	// Every claim below is keyed on the owner of the token whose proof
	// matched. A handshake that reached here without one is refused, so a
	// validator that stops setting it cannot switch the checks off.
	if hs.owner == "" {
		log.Printf("[tunnel-server] handshake from %s has no token owner; refusing", remoteAddr)
		_ = writeHandshakeResponse(conn, &TunnelHandshakeResponse{OK: false, Error: "handshake has no token owner"})
		_ = conn.Close()
		return
	}

	if ts.ClaimCheck != nil {
		if err := ts.ClaimCheck(hs); err != nil {
			log.Printf("[tunnel-server] handshake refused from %s: %v", remoteAddr, err)
			_ = writeHandshakeResponse(conn, &TunnelHandshakeResponse{OK: false, Error: err.Error()})
			_ = conn.Close()
			return
		}
	}

	// Clear deadline after successful handshake validation
	_ = conn.SetDeadline(time.Time{})

	// Create yamux session. The sentinel is the yamux *client* (it opens streams
	// to dial into the spot), even though the TCP connection was initiated by the spot.
	yamuxCfg := yamux.DefaultConfig()
	yamuxCfg.EnableKeepAlive = true
	// Generous timeouts so tunnel survives CPU-heavy workloads on peers
	yamuxCfg.KeepAliveInterval = 60 * time.Second
	yamuxCfg.ConnectionWriteTimeout = 60 * time.Second

	session, err := yamux.Client(conn, yamuxCfg)
	if err != nil {
		log.Printf("[tunnel-server] yamux client creation failed for %q: %v", hs.SpotID, err)
		_ = writeHandshakeResponse(conn, &TunnelHandshakeResponse{OK: false, Error: "yamux init failed"})
		_ = conn.Close()
		return
	}

	// Register in the registry (assigns loopback alias)
	localIP, gen, err := ts.registry.Register(hs, session, transport)
	if err != nil {
		log.Printf("[tunnel-server] registration failed for %q: %v", hs.SpotID, err)
		_ = writeHandshakeResponse(conn, &TunnelHandshakeResponse{OK: false, Error: err.Error()})
		_ = session.Close()
		return
	}

	// The token may have been revoked after its proof was checked above and
	// before the session was in the registry, where the revocation's sweep
	// (TunnelRegistry.RevokeToken) could not see it yet. A revocation removes
	// the token from the policy first and sweeps second, so asking the policy
	// again now, with the session registered, leaves no gap between the two.
	if !ts.policy.HasTokenID(hs.tokenID) {
		log.Printf("[tunnel-server] token for %q was revoked during the handshake; closing", hs.SpotID)
		_ = writeHandshakeResponse(conn, &TunnelHandshakeResponse{OK: false, Error: "invalid token"})
		ts.dropRegistration(hs.SpotID, gen, true)
		_ = session.Close()
		return
	}

	// Send success response
	if err := writeHandshakeResponse(conn, &TunnelHandshakeResponse{OK: true, AssignedIP: localIP}); err != nil {
		log.Printf("[tunnel-server] failed to send handshake response to %q: %v", hs.SpotID, err)
		ts.dropRegistration(hs.SpotID, gen, false)
		_ = session.Close()
		return
	}

	log.Printf("[tunnel-server] spot %q authenticated over %s, assigned %s, ports %v", hs.SpotID, transport, localIP, hs.Ports)

	// Start local TCP proxy listeners for each port. Skip the sentinel's own
	// HTTPS ConnMux port for every backend, not just tunnel-promoted
	// primaries — the ConnMux always holds a wildcard bind on it, so a
	// per-spot loopback listener there can never succeed, and the SNI router
	// already reaches every backend's HTTPS traffic via
	// TunnelRegistry.DialTunnel() instead (#1710). Also skip a promoted
	// primary's PublicPort in case it differs from the ConnMux's port.
	externalPort := 0
	if spot := ts.registry.Get(hs.SpotID); spot != nil {
		externalPort = spot.ExternalPort
	}
	loopbackPorts := loopbackPortsFor(hs.Ports, ts.httpsPort, hs.PublicPort)
	ts.startProxies(ctx, hs.SpotID, gen, localIP, externalPort, loopbackPorts, session)

	// Notify manager
	spot := ts.registry.Get(hs.SpotID)
	if spot != nil && ts.OnConnect != nil {
		ts.OnConnect(spot)
	}

	// Monitor session — when it closes, clean up. The generation is what
	// keeps this cleanup from firing against a LATER registration of the same
	// spot (#769).
	ts.spawn(func() { ts.monitorSession(hs.SpotID, gen, session) })
}

// dropRegistration removes a registration that handleConnection made and then
// has to give up, before its monitor exists. If the spot was reconnecting,
// Register already closed and replaced the earlier session, whose monitor
// sees a superseded generation and cleans up nothing; so whatever that
// earlier session left with the manager (its backend, its pool primary, its
// proxy listeners) is torn down here, through the same OnDisconnect a closed
// session gets. Nothing happens when a newer registration has already taken
// the spot. unclaim also takes back the spot id and names this registration
// newly bound: set it when the session is refused because its token is no
// longer valid, so a revoked host does not keep, or win back, bindings that
// were released.
func (ts *TunnelServer) dropRegistration(spotID string, gen uint64, unclaim bool) {
	spot := ts.registry.UnregisterIfCurrent(spotID, gen)
	if spot == nil {
		return
	}
	ts.mu.Lock()
	if set, ok := ts.proxies[spotID]; ok && set.gen <= gen {
		ts.closeProxiesLocked(spotID)
	}
	ts.mu.Unlock()
	if unclaim {
		if err := ts.registry.Unclaim(spot.newClaims); err != nil {
			log.Printf("[tunnel-server] could not take back the claim of refused spot %q: %v", spotID, err)
		}
	}
	if ts.OnDisconnect != nil {
		ts.OnDisconnect(spot)
	}
}

// validate checks a handshake read from a TLS tunnel session against the
// keying material exported from that session.
func (ts *TunnelServer) validate(conn net.Conn, hs *TunnelHandshake) error {
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return errors.New("tls tunnel session without tls state")
	}
	ekm, err := tunnelTokenEKM(tlsConn.ConnectionState())
	if err != nil {
		return err
	}
	return validateHandshakeV2(hs, ts.policy, ekm)
}

// loopbackPortsFor returns the subset of ports that should get a per-spot
// loopback proxy listener, excluding the sentinel's own ConnMux HTTPS port
// (httpsPort) and, if set, a promoted primary's PublicPort. Neither ever
// needs a per-spot listener: the ConnMux holds a wildcard bind on its port,
// so a per-spot listener there can never succeed, and HTTPS traffic to every
// backend (promoted primary or not) already reaches it via
// TunnelRegistry.DialTunnel() through the SNI router instead (#1710).
// httpsPort/publicPort of 0 disable the corresponding exclusion.
func loopbackPortsFor(ports []int, httpsPort, publicPort int) []int {
	filtered := make([]int, 0, len(ports))
	for _, p := range ports {
		if p == httpsPort || (publicPort != 0 && p == publicPort) {
			continue
		}
		filtered = append(filtered, p)
	}
	return filtered
}

// startProxies opens a local TCP listener on localIP:port for each port.
// Connections to these listeners are proxied through the yamux session.
// If binding to localIP fails (e.g., loopback alias not available on non-Linux),
// it falls back to 127.0.0.1.
// For the health port (8080), it also binds on APIBindAddr:externalPort
// (loopback by default), giving this tunnel backend's API a stable
// per-backend port on the sentinel.
func (ts *TunnelServer) startProxies(ctx context.Context, spotID string, gen uint64, localIP string, externalPort int, ports []int, session *yamux.Session) {
	ts.mu.Lock()
	defer ts.mu.Unlock()

	// Close any existing proxies for this spot — this registration supersedes
	// whatever was there.
	if existing, ok := ts.proxies[spotID]; ok && existing.gen > gen {
		// A newer registration already installed its listeners while we were
		// getting here; ours are the stale ones. Bail rather than clobber.
		log.Printf("[tunnel-server] not installing proxies for spot %q gen=%d — gen=%d is already current", spotID, gen, existing.gen)
		return
	}
	ts.closeProxiesLocked(spotID)

	var listeners []net.Listener
	for _, port := range ports {
		// Use a high-port offset for port 22 to avoid conflicting with sshpiper
		// which binds *:22. The offset port (e.g., 20022) is used in sshpiper
		// config so that tunnel SSH traffic goes: sshpiper -> 127.0.0.x:20022
		// -> yamux tunnel -> spot:22.
		listenPort := port
		if port == 22 {
			listenPort = 20022
		}
		addr := fmt.Sprintf("%s:%d", localIP, listenPort)
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			// Fall back to 127.0.0.1 if the loopback alias isn't available
			fallbackAddr := fmt.Sprintf("127.0.0.1:%d", listenPort)
			ln, err = net.Listen("tcp", fallbackAddr)
			if err != nil {
				log.Printf("[tunnel-server] failed to listen on %s (and fallback %s) for spot %q: %v", addr, fallbackAddr, spotID, err)
				continue
			}
			log.Printf("[tunnel-server] proxy listening on %s (fallback) → tunnel → spot %q (remote port %d)", fallbackAddr, spotID, port)
		} else {
			log.Printf("[tunnel-server] proxy listening on %s → tunnel → spot %q (remote port %d)", addr, spotID, port)
		}
		listeners = append(listeners, ln)
		ts.spawn(func() { ts.proxyLoop(ctx, ln, port, session, spotID) })

		// For the health/API port (8080), also bind the per-backend API port.
		if port == 8080 && externalPort > 0 {
			bindIP := ts.APIBindAddr
			if bindIP == "" {
				bindIP = DefaultTunnelAPIBindAddr
			}
			extAddr := net.JoinHostPort(bindIP, strconv.Itoa(externalPort))
			extLn, extErr := net.Listen("tcp", extAddr)
			if extErr != nil {
				log.Printf("[tunnel-server] failed to bind external port %s for spot %q: %v", extAddr, spotID, extErr)
			} else {
				log.Printf("[tunnel-server] external proxy listening on %s → tunnel → spot %q (per-backend API port)", extAddr, spotID)
				listeners = append(listeners, extLn)
				ts.spawn(func() { ts.proxyLoop(ctx, extLn, port, session, spotID) })
			}
		}
	}
	ts.proxies[spotID] = proxySet{gen: gen, listeners: listeners}
}

// proxyLoop accepts connections on the local listener and forwards them
// through the yamux session to the spot's corresponding port.
func (ts *TunnelServer) proxyLoop(ctx context.Context, ln net.Listener, port int, session *yamux.Session, spotID string) {
	for {
		localConn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
				// Listener closed (spot disconnected)
				return
			}
		}
		ts.spawn(func() { ts.proxyConnection(localConn, port, session, spotID) })
	}
}

// proxyConnection forwards a single connection through yamux to the spot.
// The protocol: the sentinel opens a yamux stream, sends a 2-byte port number,
// then does bidirectional copy.
func (ts *TunnelServer) proxyConnection(localConn net.Conn, port int, session *yamux.Session, spotID string) {
	defer func() { _ = localConn.Close() }()

	// Open a yamux stream to the spot
	stream, err := session.Open()
	if err != nil {
		log.Printf("[tunnel-server] failed to open yamux stream to spot %q for port %d: %v", spotID, port, err)
		return
	}
	defer func() { _ = stream.Close() }()

	// Send the target port as a 2-byte big-endian header
	portBytes := []byte{byte((port >> 8) & 0xff), byte(port & 0xff)}
	if _, err := stream.Write(portBytes); err != nil {
		log.Printf("[tunnel-server] failed to write port header to spot %q: %v", spotID, err)
		return
	}

	// Bidirectional copy — close write sides to propagate EOF properly
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(stream, localConn)
		if cs, ok := stream.(interface{ CloseWrite() error }); ok {
			_ = cs.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(localConn, stream)
		if tc, ok := localConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
}

// monitorSession watches for the yamux session to close and triggers cleanup.
// monitorSession waits for one registration's session to end and tears that
// registration down.
//
// gen is load-bearing. A reconnecting spot (the normal case after a backend
// reboot or spot preemption) re-registers under the same spotID, and
// TunnelRegistry.Register closes the PREVIOUS session to do it — which wakes
// this goroutine for the old session. Running the ordinary cleanup then would
// close the fresh listeners, drop the loopback alias, and strip the backend's
// users out of the sshpiper config, leaving a live tunnel that nothing routes
// over until someone restarts the sentinel by hand. That is #769.
//
// So every step here is conditional on this generation still being the current
// one, and the check happens under the same lock as the mutation it guards.
func (ts *TunnelServer) monitorSession(spotID string, gen uint64, session *yamux.Session) {
	// Wait for the session to close (this blocks until the underlying conn dies
	// or the session is explicitly closed)
	<-session.CloseChan()

	// Close proxy listeners — only the ones this generation installed.
	ts.mu.Lock()
	current, ok := ts.proxies[spotID]
	superseded := ok && current.gen != gen
	if !superseded {
		ts.closeProxiesLocked(spotID)
	}
	ts.mu.Unlock()

	if superseded {
		log.Printf("[tunnel-server] spot %q session gen=%d closed but gen=%d is already serving — leaving it alone (reconnect, not a disconnect)",
			spotID, gen, current.gen)
		return
	}

	// Unregister from registry (removes loopback alias) — again only if this
	// generation is still the registered one. A nil result means a newer
	// registration owns the spot and there is nothing to tear down.
	spot := ts.registry.UnregisterIfCurrent(spotID, gen)
	if spot == nil {
		log.Printf("[tunnel-server] spot %q session gen=%d closed but the registration was superseded — no cleanup", spotID, gen)
		return
	}

	log.Printf("[tunnel-server] spot %q session gen=%d closed, cleaning up", spotID, gen)

	// Notify manager
	if ts.OnDisconnect != nil {
		ts.OnDisconnect(spot)
	}
}

// isClosedErr returns true if the error indicates a closed connection/listener.
func isClosedErr(err error) bool {
	if err == nil {
		return false
	}
	return err == net.ErrClosed ||
		strings.Contains(err.Error(), "use of closed network connection") ||
		strings.Contains(err.Error(), "closed")
}

func (ts *TunnelServer) closeProxiesLocked(spotID string) {
	if set, ok := ts.proxies[spotID]; ok {
		for _, ln := range set.listeners {
			_ = ln.Close()
		}
		delete(ts.proxies, spotID)
	}
}
