package gateway

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/toolaccess"
	coreincus "github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"github.com/gorilla/websocket"
	incus "github.com/lxc/incus/v7/client"
	"github.com/lxc/incus/v7/shared/api"
)

// peerFetchHeader marks a request that a daemon sends to its peer (#4869): the
// peer answers it alone and does not send it on. The same header as on the other
// calls between peers (internal/server, which this package cannot import).
const peerFetchHeader = "Grpc-Metadata-X-Containarium-Peer-Fetch"

// isPeerFetch reports whether the request carries the peer-fetch marker.
func isPeerFetch(r *http.Request) bool {
	return len(r.Header.Values(peerFetchHeader)) > 0
}

// PeerTerminalProxy resolves the WebSocket URL for a container on a peer backend.
type PeerTerminalProxy interface {
	// PeerTerminalURL returns the WebSocket proxy URL for a container on a remote peer.
	// Returns ("", nil) if no peer has it. It does not look at the boxes of this
	// daemon, so a caller checks those first.
	PeerTerminalURL(username, authToken string) (string, error)
}

// PeerTerminalTLS is optionally implemented by a PeerTerminalProxy whose
// peers serve TLS. Its config (pinned pool CA, client leaf) is used to dial
// a wss:// peer URL (#3516). A nil config dials with the default.
type PeerTerminalTLS interface {
	PeerTerminalTLSConfig(peerURL string) *tls.Config
}

// TerminalHandler handles WebSocket terminal connections via Incus exec
type TerminalHandler struct {
	upgrader    websocket.Upgrader
	incusClient incus.InstanceServer
	peerProxy   PeerTerminalProxy

	// Seams for the as_run_user guard (#3275). nil = read the Incus instance
	// directly; tests replace them.
	recordedToolAccess func(containerName string) (string, error)
	runUserExists      func(containerName string) (bool, error)
}

// asRunUserParam is the query parameter that opens the terminal as the box's
// unprivileged run user instead of its login user (#3275).
const asRunUserParam = "as_run_user"

// terminalRefusal is a pre-upgrade refusal of an as_run_user request.
type terminalRefusal struct {
	status int
	msg    string
}

// resolveTerminalUser decides which OS user the terminal logs in as. Without
// asRunUser it is the box's login user, exactly as before. With it, the box must
// have a tool-access level recorded and the run user must already exist: the
// platform provisions that user on the first run, and a terminal that created
// it would be a second provisioning path. A read failure refuses rather than
// falling back to the login user, so a sign-in is never silently done as the
// wrong user.
func (th *TerminalHandler) resolveTerminalUser(containerName, username string, asRunUser bool) (string, *terminalRefusal) {
	if !asRunUser {
		return username, nil
	}
	levelFn, existsFn := th.recordedToolAccess, th.runUserExists
	if levelFn == nil {
		levelFn = th.readToolAccess
	}
	if existsFn == nil {
		existsFn = th.checkRunUserExists
	}
	level, err := levelFn(containerName)
	if err != nil {
		log.Printf("terminal %q: read tool-access level: %v", containerName, err)
		return "", &terminalRefusal{http.StatusServiceUnavailable, "could not read the box's tool-access level; try again"}
	}
	if toolaccess.FromConfig(level) == pb.BoxToolAccess_BOX_TOOL_ACCESS_UNSPECIFIED {
		return "", &terminalRefusal{http.StatusConflict, "as_run_user: this box has no tool-access level recorded, so platform runs do not use a run user"}
	}
	exists, err := existsFn(containerName)
	if err != nil {
		log.Printf("terminal %q: check run user: %v", containerName, err)
		return "", &terminalRefusal{http.StatusServiceUnavailable, "could not check for the run user; try again"}
	}
	if !exists {
		return "", &terminalRefusal{http.StatusConflict, "as_run_user: the run user does not exist yet; it is created by the box's first platform run"}
	}
	return toolaccess.RunUser, nil
}

func (th *TerminalHandler) readToolAccess(containerName string) (string, error) {
	inst, _, err := th.incusClient.GetInstance(containerName)
	if err != nil {
		return "", err
	}
	return inst.Config[coreincus.ToolAccessKey], nil
}

// checkRunUserExists asks the box, with a non-interactive `id -u`, whether the
// run user is there. A non-zero exit is "no"; any failure to run it is an error.
func (th *TerminalHandler) checkRunUserExists(containerName string) (bool, error) {
	op, err := th.incusClient.ExecInstance(containerName, api.InstanceExecPost{
		Command:   []string{"id", "-u", toolaccess.RunUser},
		WaitForWS: true,
	}, &incus.InstanceExecArgs{Stdin: nil, Stdout: io.Discard, Stderr: io.Discard, DataDone: make(chan bool)})
	if err != nil {
		return false, err
	}
	// A one-shot probe: bounded by the default operation deadline (#3470),
	// unlike the interactive session waits below, which last as long as the
	// user's connection.
	if err := coreincus.WaitOperation(context.Background(), "probe run user in "+containerName, op); err != nil {
		return false, err
	}
	ret, ok := op.Get().Metadata["return"].(float64)
	if !ok {
		return false, fmt.Errorf("exec reported no exit status")
	}
	return ret == 0, nil
}

// NewTerminalHandler creates a new terminal handler
func NewTerminalHandler() (*TerminalHandler, error) {
	// Connect to local Incus socket
	client, err := incus.ConnectIncusUnix("", nil)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to Incus: %w", err)
	}

	return &TerminalHandler{
		upgrader:    newTerminalUpgrader(),
		incusClient: client,
	}, nil
}

// Reasons a terminal upgrade is refused on origin grounds. They are
// written into the 403 body so the refusal is not mistaken for a tenant
// authorization failure from authorizeShellAccess.
const (
	originRequired   = "origin required"
	originNotAllowed = "origin not allowed"
)

// validatedBearerKey is the request-context key under which the terminal
// route wrapper records the source of a bearer it has validated.
type validatedBearerKey struct{}

// withValidatedBearer records that the request's bearer, found at src, has
// passed ValidateToken. Call it only after validation succeeded.
func withValidatedBearer(ctx context.Context, src auth.TokenSource) context.Context {
	return context.WithValue(ctx, validatedBearerKey{}, src)
}

// validatedBearerSource returns the source recorded by withValidatedBearer,
// or TokenSourceNone when no validated bearer was recorded.
func validatedBearerSource(ctx context.Context) auth.TokenSource {
	if src, ok := ctx.Value(validatedBearerKey{}).(auth.TokenSource); ok {
		return src
	}
	return auth.TokenSourceNone
}

// checkTerminalOrigin applies the terminal WebSocket origin rule.
//
// The check defends against cross-site WebSocket hijacking: a page on
// another site makes the victim's browser open a socket carrying ambient
// credentials. This endpoint takes no cookies; the bearer must be supplied
// explicitly (Sec-WebSocket-Protocol or Authorization), which a cross-site
// page can neither read nor attach. Browsers always send Origin on
// upgrades, so an absent Origin plus an explicit bearer is a non-browser
// client (a service, CLI or MCP server) and is allowed. The deprecated
// ?token= form does not count. Token validation and the tenant check still
// run in the route closure before the upgrade.
//
// The exemption follows a bearer the route wrapper VALIDATED and recorded
// with withValidatedBearer, not a bearer that is merely present on the
// request, so it cannot be unlocked by any path that reaches the upgrader
// without ValidateToken.
func checkTerminalOrigin(r *http.Request) (ok bool, reason string) {
	origin := r.Header.Get("Origin")
	if origin == "" {
		if src := validatedBearerSource(r.Context()); src == auth.TokenSourceSubprotocol || src == auth.TokenSourceAuthorizationHeader {
			return true, ""
		}
		return false, originRequired
	}
	for _, allowed := range getTerminalAllowedOrigins() {
		if origin == allowed {
			return true, ""
		}
	}
	return false, originNotAllowed
}

// newTerminalUpgrader builds the upgrader shared by the terminal routes.
func newTerminalUpgrader() websocket.Upgrader {
	return websocket.Upgrader{
		CheckOrigin: func(r *http.Request) bool {
			ok, reason := checkTerminalOrigin(r)
			if !ok {
				log.Printf("WebSocket connection rejected: %s (origin=%q)", reason, r.Header.Get("Origin"))
			}
			return ok
		},
		// Surface the origin reason instead of gorilla's generic body.
		Error: func(w http.ResponseWriter, r *http.Request, status int, reason error) {
			// A custom Error replaces gorilla's default responder, which is
			// what sets this header; keep it so refusals stay RFC 6455-shaped.
			w.Header().Set("Sec-Websocket-Version", "13")
			msg := reason.Error()
			if status == http.StatusForbidden {
				if _, why := checkTerminalOrigin(r); why != "" {
					msg = why
				}
			}
			http.Error(w, msg, status)
		},
		// Phase 1.5 — advertise the bearer subprotocol so gorilla picks it
		// up during negotiation and emits the right Sec-WebSocket-Protocol
		// response header. Picking only this name means an upgrade where
		// the client offered a different application subprotocol won't be
		// confused with auth.
		Subprotocols:    []string{auth.WSSubprotocolBearer},
		ReadBufferSize:  1024,
		WriteBufferSize: 1024,
	}
}

// getTerminalAllowedOrigins returns the list of allowed origins for WebSocket connections.
// Configurable via CONTAINARIUM_ALLOWED_ORIGINS environment variable (comma-separated).
// Defaults to localhost origins only for security.
func getTerminalAllowedOrigins() []string {
	envOrigins := os.Getenv("CONTAINARIUM_ALLOWED_ORIGINS")
	if envOrigins != "" {
		origins := strings.Split(envOrigins, ",")
		// Trim whitespace from each origin
		for i, origin := range origins {
			origins[i] = strings.TrimSpace(origin)
		}
		return origins
	}
	// Default to localhost only - secure by default
	return []string{
		"http://localhost:3000",
		"http://localhost:8080",
		"http://localhost",
	}
}

// TerminalMessage represents a message sent over WebSocket
type TerminalMessage struct {
	Type string `json:"type"` // "input", "output", "resize", "error"
	Data string `json:"data,omitempty"`
	Cols int    `json:"cols,omitempty"`
	Rows int    `json:"rows,omitempty"`
}

// SetPeerProxy sets the peer terminal proxy for multi-backend routing.
func (th *TerminalHandler) SetPeerProxy(proxy PeerTerminalProxy) {
	th.peerProxy = proxy
}

// localState reads the state of a box on this daemon. Without an Incus client
// there is no local box, which is the same not-found error Incus gives.
func (th *TerminalHandler) localState(containerName string) (*api.InstanceState, error) {
	if th.incusClient == nil {
		return nil, api.StatusErrorf(http.StatusNotFound, "no container runtime on this daemon")
	}
	state, _, err := th.incusClient.GetInstanceState(containerName)
	return state, err
}

// HandleTerminal handles WebSocket connections for container terminal
func (th *TerminalHandler) HandleTerminal(w http.ResponseWriter, r *http.Request) {
	// Extract username from URL path: /v1/containers/{username}/terminal
	path := r.URL.Path
	parts := strings.Split(path, "/")
	if len(parts) < 4 {
		http.Error(w, "Invalid path", http.StatusBadRequest)
		return
	}

	username := parts[3] // /v1/containers/{username}/terminal
	if username == "" {
		http.Error(w, "Username required", http.StatusBadRequest)
		return
	}

	containerName := username + "-container"

	asRunUser := false
	if v := r.URL.Query().Get(asRunUserParam); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			http.Error(w, asRunUserParam+" must be a boolean", http.StatusBadRequest)
			return
		}
		asRunUser = b
	}

	// A box on this daemon is served here, also when it is stopped or a peer
	// lists the same username. Only "no such box" sends the terminal to a peer:
	// any other error leaves open whether the box is here. A terminal that a
	// peer sent is not sent on (#4869).
	state, stateErr := th.localState(containerName)
	if th.peerProxy != nil && coreincus.IsNotFound(stateErr) && !isPeerFetch(r) {
		// Phase 1.5 — read the token from whichever form the
		// client used (subprotocol > Authorization > legacy
		// ?token=). The gateway wrapper has already validated
		// it; we just need to forward the bytes upstream.
		authToken, _ := auth.ExtractBearerForUpgrade(r)
		if peerURL, err := th.peerProxy.PeerTerminalURL(username, authToken); err == nil && peerURL != "" {
			if asRunUser {
				// The peer applies the guard against its own box.
				peerURL += "?" + asRunUserParam + "=true"
			}
			// Proxy WebSocket to peer
			log.Printf("Proxying terminal for %q to peer: %q", containerName, peerURL)
			th.proxyWebSocket(w, r, peerURL, authToken)
			return
		}
	}

	// Verify container exists and is running locally
	if stateErr != nil {
		http.Error(w, fmt.Sprintf("Container not found: %v", stateErr), http.StatusNotFound)
		return
	}

	if state.Status != "Running" {
		http.Error(w, fmt.Sprintf("Container is not running (status: %s)", state.Status), http.StatusBadRequest)
		return
	}

	// Decided before the upgrade so a refusal is a plain HTTP status.
	loginUser, refusal := th.resolveTerminalUser(containerName, username, asRunUser)
	if refusal != nil {
		http.Error(w, refusal.msg, refusal.status)
		return
	}

	// Upgrade HTTP connection to WebSocket
	conn, err := th.upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("WebSocket upgrade failed: %v", err)
		return
	}
	defer func() { _ = conn.Close() }()

	log.Printf("Terminal WebSocket connected for container %q (login user %q)", containerName, loginUser)

	// Start terminal session
	th.startTerminalSession(conn, containerName, loginUser)
}

// proxyWebSocket proxies a WebSocket connection to a peer backend's terminal endpoint.
//
// Phase 1.5 — forwards the bearer token via the
// Sec-WebSocket-Protocol header (subprotocol form) so the
// daemon→peer hop also stays out of URL-loggable form. The
// peer's ExtractBearerForUpgrade picks it up identically.
func (th *TerminalHandler) proxyWebSocket(w http.ResponseWriter, r *http.Request, peerURL, authToken string) {
	// Parse the peer URL and set up WebSocket dial
	u, err := url.Parse(peerURL)
	if err != nil {
		http.Error(w, fmt.Sprintf("Invalid peer URL: %v", err), http.StatusInternalServerError)
		return
	}

	// Strip any legacy ?token= an older callsite may have
	// already added — we don't want the token to land in both
	// places on the wire.
	q := u.Query()
	q.Del("token")
	u.RawQuery = q.Encode()

	// Forward the bearer via subprotocol. RFC 6455 wants a
	// comma-separated list; gorilla parses it back the same
	// way ExtractBearerForUpgrade does.
	peerHeaders := http.Header{}
	peerHeaders.Set("Sec-WebSocket-Protocol", auth.WSSubprotocolBearer+", "+authToken)
	peerHeaders.Set(peerFetchHeader, "1")

	// A wss:// peer is dialled with the pool's pinned CA (#3516).
	dialer := *websocket.DefaultDialer
	if u.Scheme == "wss" {
		if tp, ok := th.peerProxy.(PeerTerminalTLS); ok {
			dialer.TLSClientConfig = tp.PeerTerminalTLSConfig(u.String())
		}
	}
	peerConn, _, err := dialer.Dial(u.String(), peerHeaders)
	if err != nil {
		http.Error(w, fmt.Sprintf("Failed to connect to peer terminal: %v", err), http.StatusBadGateway)
		return
	}
	defer func() { _ = peerConn.Close() }()

	// Upgrade client connection
	clientConn, err := th.upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("WebSocket upgrade failed for proxy: %v", err)
		return
	}
	defer func() { _ = clientConn.Close() }()

	// Bidirectional proxy
	done := make(chan struct{})

	// Client → Peer
	go func() {
		defer func() { done <- struct{}{} }()
		for {
			msgType, msg, err := clientConn.ReadMessage()
			if err != nil {
				return
			}
			if err := peerConn.WriteMessage(msgType, msg); err != nil {
				return
			}
		}
	}()

	// Peer → Client
	go func() {
		defer func() { done <- struct{}{} }()
		for {
			msgType, msg, err := peerConn.ReadMessage()
			if err != nil {
				return
			}
			if err := clientConn.WriteMessage(msgType, msg); err != nil {
				return
			}
		}
	}()

	// Wait for either direction to close
	<-done
}

// startTerminalSession starts an interactive shell session in the container
func (th *TerminalHandler) startTerminalSession(conn *websocket.Conn, containerName string, username string) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Create pipes for stdin/stdout
	stdinReader, stdinWriter := io.Pipe()
	stdoutReader, stdoutWriter := io.Pipe()

	// Prepare exec request - run bash as the container user
	req := api.InstanceExecPost{
		Command:     []string{"su", "-", username}, // Login as the user
		WaitForWS:   true,
		Interactive: true,
		Width:       80,
		Height:      24,
	}

	// Execute command in container
	execArgs := incus.InstanceExecArgs{
		Stdin:    stdinReader,
		Stdout:   stdoutWriter,
		Stderr:   stdoutWriter,
		Control:  nil,
		DataDone: make(chan bool),
	}

	// Start exec operation
	op, err := th.incusClient.ExecInstance(containerName, req, &execArgs)
	if err != nil {
		log.Printf("Failed to start exec: %v", err)
		th.sendError(conn, fmt.Sprintf("Failed to start terminal: %v", err))
		return
	}

	// Create done channel
	done := make(chan struct{})
	var once sync.Once
	closeDone := func() {
		once.Do(func() {
			close(done)
			cancel()
		})
	}

	// Forward stdout to WebSocket
	go func() {
		buf := make([]byte, 4096)
		for {
			select {
			case <-ctx.Done():
				return
			default:
				n, err := stdoutReader.Read(buf)
				if err != nil {
					if err != io.EOF {
						log.Printf("Stdout read error: %v", err)
					}
					closeDone()
					return
				}
				if n > 0 {
					msg := TerminalMessage{
						Type: "output",
						Data: string(buf[:n]),
					}
					if err := conn.WriteJSON(msg); err != nil {
						log.Printf("WebSocket write error: %v", err)
						closeDone()
						return
					}
				}
			}
		}
	}()

	// Read from WebSocket and forward to stdin
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			default:
				var msg TerminalMessage
				if err := conn.ReadJSON(&msg); err != nil {
					if websocket.IsUnexpectedCloseError(err, websocket.CloseGoingAway, websocket.CloseNormalClosure) {
						log.Printf("WebSocket read error: %v", err)
					}
					closeDone()
					return
				}

				switch msg.Type {
				case "input":
					if _, err := stdinWriter.Write([]byte(msg.Data)); err != nil {
						log.Printf("Stdin write error: %v", err)
						closeDone()
						return
					}
				case "resize":
					// Note: Incus doesn't easily support window resize after exec starts
					// Would need to use the control channel
					log.Printf("Resize requested: %dx%d (not yet implemented)", msg.Cols, msg.Rows)
				}
			}
		}
	}()

	// Wait for operation to complete
	go func() {
		err := op.Wait()
		if err != nil {
			log.Printf("Exec operation error: %v", err)
		}
		closeDone()
	}()

	// Wait for session to end
	<-done

	// Cleanup
	_ = stdinWriter.Close()
	_ = stdoutWriter.Close()

	log.Printf("Terminal session ended for container %q", containerName)
}

// sendError sends an error message over WebSocket
func (th *TerminalHandler) sendError(conn *websocket.Conn, message string) {
	msg := TerminalMessage{
		Type: "error",
		Data: message,
	}
	_ = conn.WriteJSON(msg)
}
