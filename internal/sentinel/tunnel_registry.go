package sentinel

import (
	"errors"
	"fmt"
	"hash/fnv"
	"log"
	"net"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/footprintai/containarium/internal/safecast"
	"github.com/hashicorp/yamux"
)

// ExternalPortBase is the starting port for external tunnel proxy listeners.
// Each tunnel backend gets ExternalPortBase + index (e.g., 18001, 18002, ...).
const ExternalPortBase = 18000

// TunnelTransport names how a tunnel session reaches the sentinel.
type TunnelTransport string

const (
	// TunnelTransportTLS is a session carried over TLS with the sentinel's
	// tunnel identity.
	TunnelTransportTLS TunnelTransport = "tls"
)

// TunnelSpot represents a connected remote spot instance.
type TunnelSpot struct {
	ID           string
	Session      *yamux.Session
	LocalIP      string // assigned loopback alias, e.g. "127.0.0.2"
	ExternalPort int    // externally reachable port for API access (e.g., 18001)
	Ports        []int  // ports this spot serves
	Pool         Pool   // optional pool tag for grouping peers; empty = unpooled
	Connected    time.Time
	// Transport records how this session reached the sentinel.
	Transport TunnelTransport

	// Primary self-registration via handshake (slice 6). Non-empty
	// PublicHostname promotes this tunnel into a primary registry entry on
	// connect; cleared on disconnect.
	PublicHostname    string
	PublicAliases     []string
	PublicBaseDomains []string
	PublicPort        int

	// Generation distinguishes successive registrations of the SAME spotID.
	// A spot that reconnects (the normal case after a backend reboot or spot
	// preemption) replaces its own entry, and the goroutines watching the
	// PREVIOUS session are still alive and about to wake up. Without a way to
	// tell "my registration" from "the one that replaced me", that stale
	// watcher tears down the fresh one — see UnregisterIfCurrent (#769).
	Generation uint64

	// owner and tokenID identify the token that authenticated this session.
	// owner stops another token holder taking over the spot id; tokenID and
	// owner let a revoked token end the session it opened.
	owner   string
	tokenID string
	// newClaims is what this registration newly bound in the claim store, so
	// a registration that is then refused can take it back.
	newClaims TunnelClaimReceipt
}

// The indirection seams over the `ip addr` calls. Configuring a loopback
// alias needs CAP_NET_ADMIN, which a unit test does not have and should not
// need in order to exercise registration bookkeeping — the same reason
// isAlreadyExistsErr was split out below. Production always uses the real
// functions and never writes these after init.
//
// Held in atomics rather than as plain vars because tests DO write them, and
// the tunnel server's session-monitor goroutines outlive the test that
// started them. A test restoring the seam in its cleanup then races a
// goroutine reading it — caught by -race once these tests became runnable
// without root (#1280). Production is unaffected either way; this makes the
// swap safe rather than making the read correct.
var (
	addLoopbackAliasFn    atomic.Pointer[func(string) error]
	removeLoopbackAliasFn atomic.Pointer[func(string)]
)

func init() {
	add := addLoopbackAlias
	remove := removeLoopbackAlias
	addLoopbackAliasFn.Store(&add)
	removeLoopbackAliasFn.Store(&remove)
}

// addAlias / removeAlias call whichever implementation is currently installed.
func addAlias(ip string) error { return (*addLoopbackAliasFn.Load())(ip) }
func removeAlias(ip string)    { (*removeLoopbackAliasFn.Load())(ip) }

// TunnelRegistry tracks connected tunnel clients and assigns loopback aliases.
type TunnelRegistry struct {
	mu      sync.RWMutex
	spots   map[string]*TunnelSpot
	usedIPs map[byte]string // octet -> spotID
	// nextGen hands out registration generations. Monotonic across all
	// spots; only comparisons within one spotID are meaningful.
	nextGen uint64
	// cleartextRefused counts cleartext sessions the tunnel server turned
	// away. Written from accept goroutines, read by /metrics and /status.
	cleartextRefused atomic.Uint64
	// claims records which owner holds each spot id and public name. It
	// outlives sessions; see TunnelClaimStore.
	claims *TunnelClaimStore
}

// SessionStats returns the registered sessions split by transport plus the
// number of cleartext sessions refused so far.
func (r *TunnelRegistry) SessionStats() TunnelSessionStats {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var s TunnelSessionStats
	for _, spot := range r.spots {
		if spot.Transport == TunnelTransportTLS {
			s.TLS++
		}
	}
	s.CleartextRefused = r.cleartextRefused.Load()
	return s
}

// noteCleartextRefused counts one refused cleartext session.
func (r *TunnelRegistry) noteCleartextRefused() {
	r.cleartextRefused.Add(1)
}

// NewTunnelRegistry creates a new TunnelRegistry.
func NewTunnelRegistry() *TunnelRegistry {
	return &TunnelRegistry{
		spots:   make(map[string]*TunnelSpot),
		usedIPs: make(map[byte]string),
		claims:  NewTunnelClaimStore(),
	}
}

// SetClaimStore replaces the registry's in-memory claim store with store,
// normally the persisted one. Call it before the tunnel server accepts
// sessions.
func (r *TunnelRegistry) SetClaimStore(store *TunnelClaimStore) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if store != nil {
		r.claims = store
	}
}

// Register adds a new spot to the registry, assigns a loopback alias,
// and configures it on the system. Returns the assigned loopback IP.
// Pool, PublicHostname, PublicAliases, PublicPort are read off the
// handshake; PublicHostname being set means the sentinel will promote
// this tunnel into a primary registry entry on connect. transport records
// how the session reached the sentinel.
func (r *TunnelRegistry) Register(hs *TunnelHandshake, session *yamux.Session, transport TunnelTransport) (string, uint64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	spotID := hs.SpotID

	// A spot id and its public names belong to the token owner that first
	// claimed them, and stay with it across disconnects and restarts (see
	// TunnelClaimStore). The claim is checked and recorded here, under the
	// registry lock, so no session is registered on a claim that lost.
	if old, ok := r.spots[spotID]; ok && old.owner != "" && old.owner != hs.owner {
		return "", 0, fmt.Errorf("spot_id %q is held by another owner", spotID)
	}
	// Public names are bound only for a handshake that will be promoted to a
	// primary (the same condition as Manager.OnTunnelConnect). Any other
	// session routes none of them, and a binding is permanent.
	var names, bases []string
	if hs.promotesPrimary() {
		names = append([]string{hs.PublicHostname}, hs.PublicAliases...)
		bases = hs.PublicBaseDomains
	}
	aliases, baseDomains := hs.PublicAliases, hs.PublicBaseDomains
	newClaims, err := r.claims.ClaimNew(hs.owner, spotID, names, bases)
	if errors.Is(err, ErrTunnelClaimLimit) && len(names) > 0 {
		// A host at its limit keeps serving what it holds: the session is
		// registered with the names already bound to it and without the new
		// ones, which stay unbound and unrouted. Only a hostname it does not
		// hold (or a spot id past the limit) still refuses the session.
		heldNames, heldBases := r.claims.Held(hs.owner, names, bases)
		if len(heldNames) == 0 || heldNames[0] != hs.PublicHostname {
			return "", 0, err
		}
		limitErr := err
		if newClaims, err = r.claims.ClaimNew(hs.owner, spotID, heldNames, heldBases); err == nil {
			log.Printf("[tunnel-registry] spot %q: %v; serving the %d name(s) and %d base domain(s) it already holds, without the new ones", spotID, limitErr, len(heldNames), len(heldBases))
			aliases, baseDomains = heldNames[1:], heldBases
		}
	}
	if err != nil {
		return "", 0, err
	}
	// From here on a failure must take back what was just bound.
	fail := func(err error) (string, uint64, error) {
		if uerr := r.claims.Unclaim(newClaims); uerr != nil {
			log.Printf("[tunnel-registry] could not take back the claim of a failed registration of %q: %v", spotID, uerr)
		}
		return "", 0, err
	}

	// If this spotID is already registered, reuse its loopback IP
	// This prevents sshpiper config from going stale during reconnects
	var localIP string
	var octet byte
	if old, ok := r.spots[spotID]; ok {
		log.Printf("[tunnel-registry] spot %q reconnecting, reusing IP %s", spotID, old.LocalIP)
		if old.Session != nil {
			_ = old.Session.Close()
		}
		localIP = old.LocalIP
		for o, id := range r.usedIPs {
			if id == spotID {
				octet = o
				break
			}
		}
		delete(r.spots, spotID)

		// Re-assert the loopback alias on reconnect (#1139).
		//
		// Reusing the IP is not the same as the IP still being on `lo`. The
		// registry's map can outlive the alias — a host network
		// reconfiguration, an `ip addr flush`, or anything else that clears
		// loopback addresses leaves the entry here pointing at an address
		// the kernel no longer has. Forwarding then targets an IP that does
		// not exist, and nothing re-adds it, because this branch previously
		// only ever reused the recorded address. That is the shape operators
		// recover from by restarting the sentinel by hand.
		//
		// Cheap insurance: addLoopbackAlias is already idempotent — it
		// treats "already exists" as reuse — so the normal path costs one
		// `ip addr add` that immediately reports the alias is present.
		if err := addAlias(localIP); err != nil {
			return fail(fmt.Errorf("re-assert loopback alias %s on reconnect: %w", localIP, err))
		}
	} else {
		var err error
		octet, err = r.allocateOctet(spotID)
		if err != nil {
			return fail(err)
		}
		localIP = fmt.Sprintf("127.0.0.%d", octet)
		if err := addAlias(localIP); err != nil {
			delete(r.usedIPs, octet)
			return fail(fmt.Errorf("add loopback alias %s: %w", localIP, err))
		}
	}

	externalPort := ExternalPortBase + int(octet)

	r.nextGen++
	gen := r.nextGen

	spot := &TunnelSpot{
		ID:                spotID,
		Session:           session,
		LocalIP:           localIP,
		ExternalPort:      externalPort,
		Ports:             hs.Ports,
		Pool:              hs.Pool,
		PublicHostname:    hs.PublicHostname,
		PublicAliases:     aliases,
		PublicBaseDomains: baseDomains,
		PublicPort:        hs.PublicPort,
		Connected:         time.Now(),
		Transport:         transport,
		Generation:        gen,
		owner:             hs.owner,
		tokenID:           hs.tokenID,
		newClaims:         newClaims,
	}
	r.spots[spotID] = spot

	log.Printf("[tunnel-registry] registered spot %q at %s gen=%d transport=%s (ports: %v, pool: %q, primary_host: %q)", spotID, localIP, gen, transport, hs.Ports, hs.Pool, hs.PublicHostname)
	return localIP, gen, nil
}

// UnclaimSpot takes back what the registration of spot newly bound in the
// claim store (TunnelClaimStore.Unclaim), for a registration that is refused
// after it was made. It keeps what a live session still relies on: the spot
// id when a newer registration of the same spot is in the registry, and any
// name another registered primary of the same owner declares. Such a session
// found the binding already held, so it is in no receipt of its own. Register
// claims and inserts under this same lock, so a session is seen here either
// with its claim and its entry, or with neither.
func (r *TunnelRegistry) UnclaimSpot(spot *TunnelSpot) error {
	if spot == nil || spot.newClaims.Empty() {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	rc := spot.newClaims
	inUse := map[string]bool{}
	for _, s := range r.spots {
		if s.ID == spot.ID && s.Generation == spot.Generation {
			continue // the registration being taken back
		}
		if s.ID == rc.spotID {
			rc.spotID = ""
		}
		if s.owner != rc.owner || s.PublicHostname == "" || s.PublicPort == 0 {
			continue
		}
		for _, n := range normalizeClaimNames(append([]string{s.PublicHostname}, s.PublicAliases...)) {
			inUse["n:"+n] = true
		}
		for _, b := range normalizeClaimNames(s.PublicBaseDomains) {
			inUse["b:"+b] = true
		}
	}
	keep := func(kind string, names []string) []string {
		var out []string
		for _, n := range names {
			if !inUse[kind+n] {
				out = append(out, n)
			}
		}
		return out
	}
	rc.exact, rc.base = keep("n:", rc.exact), keep("b:", rc.base)
	return r.claims.Unclaim(rc)
}

// UnregisterIfCurrent removes the spot ONLY when the registered entry is still
// generation gen, and reports the spot it removed (nil when it removed
// nothing).
//
// This is the fix for #769's "stale forwarding after a backend reboot". When a
// spot reconnects, Register closes the previous yamux session and installs a
// fresh entry under the same spotID. That close wakes the goroutine monitoring
// the OLD session, which then runs its ordinary disconnect cleanup — closing
// proxy listeners, dropping the loopback alias, removing the backend's users
// from the sshpiper config — except the thing it tears down is now the LIVE
// registration that replaced it. The tunnel is up, and nothing routes over it
// until the sentinel is restarted by hand.
//
// The generation check makes the compare-and-remove atomic under the registry
// lock, so a superseded watcher can observe that it no longer owns the entry
// and leave it alone.
func (r *TunnelRegistry) UnregisterIfCurrent(spotID string, gen uint64) *TunnelSpot {
	r.mu.Lock()
	defer r.mu.Unlock()

	spot, ok := r.spots[spotID]
	if !ok {
		return nil
	}
	if spot.Generation != gen {
		log.Printf("[tunnel-registry] ignoring cleanup for superseded spot %q gen=%d (current gen=%d)", spotID, gen, spot.Generation)
		return nil
	}
	r.unregisterLocked(spotID)
	return spot
}

// RevokeToken ends the live sessions a revoked credential opened: every
// session opened with a token whose id is in tokenIDs, and, when ownerHost is
// set, every session owned by that host id. It returns how many sessions it
// closed. Closing the session makes the server's monitor unregister the spot
// and its routes.
func (r *TunnelRegistry) RevokeToken(tokenIDs []string, ownerHost string) int {
	revoked := make(map[string]bool, len(tokenIDs))
	for _, id := range tokenIDs {
		if id != "" {
			revoked[id] = true
		}
	}
	r.mu.RLock()
	var sessions []*yamux.Session
	for _, s := range r.spots {
		if revoked[s.tokenID] || (ownerHost != "" && s.owner == hostOwner(ownerHost)) {
			if s.Session != nil {
				sessions = append(sessions, s.Session)
			}
		}
	}
	r.mu.RUnlock()
	for _, sess := range sessions {
		_ = sess.Close()
	}
	return len(sessions)
}

// UnregisterAll iterates every registered spot and unregisters it.
// Used on sentinel shutdown so the loopback aliases (127.0.0.x)
// don't persist into the next start. Without this, restarting the
// sentinel can leave the previous run's aliases blocking fresh
// allocations — operators had to `ip addr del` them by hand
// (#337 §"Related observations").
//
// Safe to call concurrently with Register; takes the registry lock.
// Each Unregister closes the yamux session and removes the alias.
func (r *TunnelRegistry) UnregisterAll() {
	r.mu.Lock()
	ids := make([]string, 0, len(r.spots))
	for id := range r.spots {
		ids = append(ids, id)
	}
	r.mu.Unlock()
	for _, id := range ids {
		r.Unregister(id)
	}
}

// Unregister removes a spot from the registry and cleans up its loopback alias.
func (r *TunnelRegistry) Unregister(spotID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.unregisterLocked(spotID)
}

// unregisterLocked is the shared body of Unregister / UnregisterIfCurrent.
// Caller holds r.mu.
func (r *TunnelRegistry) unregisterLocked(spotID string) {
	spot, ok := r.spots[spotID]
	if !ok {
		return
	}

	if spot.Session != nil {
		_ = spot.Session.Close()
	}
	removeAlias(spot.LocalIP)
	delete(r.spots, spotID)

	for octet, id := range r.usedIPs {
		if id == spotID {
			delete(r.usedIPs, octet)
			break
		}
	}

	log.Printf("[tunnel-registry] unregistered spot %q gen=%d (was at %s)", spotID, spot.Generation, spot.LocalIP)
}

// DialTunnel opens a yamux stream to the spot's local service on the given
// port. Used by the SNI router to forward inbound TLS bytes to a
// tunnel-promoted primary's :443 without going through a loopback proxy
// listener (which would conflict with the sentinel's own ConnMux on 443).
//
// The returned net.Conn is a yamux stream — bidirectional, closing it
// closes the stream cleanly.
func (r *TunnelRegistry) DialTunnel(spotID string, port int) (net.Conn, error) {
	r.mu.RLock()
	spot, ok := r.spots[spotID]
	r.mu.RUnlock()
	if !ok || spot == nil || spot.Session == nil {
		return nil, fmt.Errorf("spot %q not registered (or already closed)", spotID)
	}
	stream, err := spot.Session.Open()
	if err != nil {
		return nil, fmt.Errorf("yamux open for spot %q: %w", spotID, err)
	}
	// Wire protocol: 2-byte big-endian port number, then bidirectional copy.
	// Same handshake the existing proxyConnection() uses on the loopback path.
	portBytes := []byte{byte((port >> 8) & 0xff), byte(port & 0xff)}
	if _, err := stream.Write(portBytes); err != nil {
		_ = stream.Close()
		return nil, fmt.Errorf("write port header to spot %q: %w", spotID, err)
	}
	return stream, nil
}

// Get returns the TunnelSpot for the given spotID, or nil.
func (r *TunnelRegistry) Get(spotID string) *TunnelSpot {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.spots[spotID]
}

// GetFirst returns the first (and typically only) connected spot.
func (r *TunnelRegistry) GetFirst() *TunnelSpot {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, spot := range r.spots {
		return spot
	}
	return nil
}

// Connected returns true if at least one spot is connected.
func (r *TunnelRegistry) Connected() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.spots) > 0
}

// Count returns the number of connected spots.
func (r *TunnelRegistry) Count() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.spots)
}

// Spots returns a snapshot of all connected spots.
func (r *TunnelRegistry) Spots() []*TunnelSpot {
	r.mu.RLock()
	defer r.mu.RUnlock()
	result := make([]*TunnelSpot, 0, len(r.spots))
	for _, spot := range r.spots {
		result = append(result, spot)
	}
	return result
}

// allocateOctet picks the 127.0.0.X octet for spotID. The slot is
// derived deterministically from a hash of spotID so a backend that
// disconnects and reconnects (e.g., after a network blip, sshpiper
// reload, or sentinel restart) lands on the same loopback alias
// across the lifetime of the registry — keysync's sshpiper config
// stays valid through churn, and "ss -tlnp" output matches the
// config without operator confusion (#342).
//
// When the preferred slot is occupied by a *different* spotID, we
// linear-probe forward to the next free slot. This keeps the
// existing capacity (127.0.0.2..127.0.0.254 = 253 slots) and only
// drifts under genuine contention. Two backends with the same hash
// land in adjacent slots; the first one keeps the preferred slot,
// the second pays one extra probe.
func (r *TunnelRegistry) allocateOctet(spotID string) (byte, error) {
	preferred := preferredOctet(spotID)
	for i := byte(0); i < 253; i++ {
		// step through the 2..254 range starting from `preferred`,
		// wrapping if we run off the top.
		candidate := preferred + i
		if candidate < 2 || candidate > 254 {
			candidate = safecast.U8(2 + (int(preferred)+int(i)-2)%253)
		}
		if _, used := r.usedIPs[candidate]; !used {
			r.usedIPs[candidate] = spotID
			return candidate, nil
		}
	}
	return 0, fmt.Errorf("no available loopback addresses (all 127.0.0.2-254 in use)")
}

// preferredOctet maps a spotID to a deterministic octet in [2, 254].
// FNV-1a is a non-cryptographic hash — collision resistance is
// irrelevant here because we linear-probe on collision. We just want
// a uniform spread so independent spotIDs don't pile up at slot 2.
func preferredOctet(spotID string) byte {
	h := fnv.New32a()
	_, _ = h.Write([]byte(spotID))
	return byte(2 + (h.Sum32() % 253))
}

// addLoopbackAlias adds an IP alias to the loopback interface. Idempotent:
// if the alias is already present, that's treated as success rather than
// an error.
//
// This matters because allocateOctet's slot for a given spotID is a pure
// function of spotID (#342) but the registry's usedIPs bookkeeping is
// purely in-memory — it has no cross-restart memory. If the sentinel
// process ever exits without running UnregisterAll (a crash, an OOM kill,
// `kill -9`, anything that skips the graceful-shutdown path — the same
// failure class #337 already flagged for restarts), the OS-level alias
// for a still-connected spot survives the process death. On the next
// startup, usedIPs starts empty, so allocateOctet freely reassigns that
// spot's (deterministic, unchanged) preferred octet — and `ip addr add`
// then fails with "RTNETLINK answers: File exists" because the address is
// still there. Before this fix, that error aborted Register() and the
// spot's tunnel client would retry, hash to the exact same octet, and
// hit the exact same "already exists" error — forever, with no operator
// visibility beyond an opaque "exit status 2" on the client side (found
// live: a BYOC peer's tunnel silently wedged this way for a full week).
// Since the goal of addLoopbackAlias is just "make sure this alias
// exists," an already-present alias already satisfies that — so treat it
// as success instead of a fatal error.
func addLoopbackAlias(ip string) error {
	if runtime.GOOS != "linux" {
		log.Printf("[tunnel-registry] loopback alias %s: skipping on %s", ip, runtime.GOOS)
		return nil
	}
	out, err := runIP(loopbackAliasArgs("add", ip))
	if err != nil {
		if isAlreadyExistsErr(out) {
			log.Printf("[tunnel-registry] loopback alias %s already present (stale from a prior crash?) — reusing", ip)
			return nil
		}
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// loopbackAliasArgs builds the `ip` invocation for adding or removing a
// loopback alias.
//
// Split out so the command is checkable without privileges. The end-to-end
// tunnel tests used to exercise this call by side effect, but only ever
// established that it did not error — and on Linux they pass without the
// alias at all, since 127.0.0.0/8 already routes to loopback. So a malformed
// invocation here (a dropped /32, the wrong device) would show up on macOS,
// or on a reconnect against a stale alias, and nowhere in the test suite.
func loopbackAliasArgs(op, ip string) []string {
	return []string{"ip", "addr", op, ip + "/32", "dev", "lo"}
}

// runIPCmd executes an `ip` invocation. Indirected so a test can assert which
// invocation each caller issues — without it, a remove path that issued `add`
// would leak an alias per disconnect and no test would notice, because the
// callers are only reached through a seam the tests already substitute.
var runIPCmd atomic.Pointer[func([]string) ([]byte, error)]

func init() {
	run := func(args []string) ([]byte, error) {
		return exec.Command(args[0], args[1:]...).CombinedOutput() // #nosec G204 -- args come from loopbackAliasArgs; the address is "127.0.0.<octet>", built internally by allocateOctet, never user input
	}
	runIPCmd.Store(&run)
}

// runIP calls whichever implementation is currently installed.
func runIP(args []string) ([]byte, error) { return (*runIPCmd.Load())(args) }

// isAlreadyExistsErr reports whether `ip addr add`'s output indicates the
// alias already exists rather than some other, genuinely fatal failure (bad
// address, missing interface, permission denied, ...). Split out from
// addLoopbackAlias so the detection logic is unit-testable without
// shelling out to `ip` or needing CAP_NET_ADMIN.
//
// Matches TWO distinct message formats for the identical condition, since
// different iproute2 builds phrase it differently:
//   - "RTNETLINK answers: File exists" (older/raw-netlink-style iproute2)
//   - "Error: ipv4: Address already assigned." (newer libnl-style iproute2)
//
// Live-confirmed gap: the original fix (#927) only matched "File exists",
// so a sentinel running the newer message format still hit the exact fatal
// error #927 set out to eliminate — found live when a BYOC host's tunnel
// registration kept failing with "Error: ipv4: Address already assigned."
// on every reconnect attempt, indistinguishable from a genuine fatal error
// on the client side beyond an opaque "exit status 2".
func isAlreadyExistsErr(cmdOutput []byte) bool {
	out := string(cmdOutput)
	return strings.Contains(out, "File exists") || strings.Contains(out, "Address already assigned")
}

// removeLoopbackAlias removes an IP alias from the loopback interface.
func removeLoopbackAlias(ip string) {
	if runtime.GOOS != "linux" {
		return
	}
	if _, err := runIP(loopbackAliasArgs("del", ip)); err != nil {
		log.Printf("[tunnel-registry] failed to remove loopback alias %s: %v", ip, err)
	}
}
