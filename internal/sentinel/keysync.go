package sentinel

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"maps"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/footprintai/containarium/internal/gateway"
	"github.com/footprintai/containarium/internal/sshtrust"
)

const (
	sshpiperConfigDir   = "/etc/sshpiper"
	sshpiperConfigFile  = "/etc/sshpiper/config.yaml"
	sshpiperUsersDir    = "/etc/sshpiper/users"
	sshpiperUpstreamKey = "/etc/sshpiper/upstream_key"
	// Operator-provisioned backend host pins; never learned from keysync HTTP.
	sshpiperKnownHosts = "/etc/sshpiper/known_hosts"

	// sshpiperTrustedUserCAKeys is where an operator installs the SSH
	// certificate-authority public key(s) that sshpiper should trust. When this
	// file exists and is non-empty, every generated pipe additionally accepts
	// CA-signed user certificates (sshpiper's trusted_user_ca_keys) — the
	// sentinel's sshpiperd is the ONE place a container-SSH user's key is
	// verified, so this is where certificate trust has to live. Absent = the
	// pre-existing authorized_keys-only behaviour, unchanged.
	sshpiperTrustedUserCAKeys = "/etc/sshpiper/trusted_user_ca_keys"
)

// backendKeys holds the users fetched from a single backend.
type backendKeys struct {
	backendID string
	backendIP string
	users     []gateway.UserKeys
	// sshPort is the SSH ingress the backend advertised in its
	// /authorized-keys response (KeysResponse.SSHPort). 0 = legacy
	// convention (22 direct / 20022 tunnel-loopback) — see routeTargetPort.
	sshPort  int
	lastSync time.Time
	lastErr  error
	// priority is the backend's trust rank (lower = more trusted: GCP 0,
	// tunnel 10), set from the manager's inventory. A backend whose priority
	// was never set ranks below every backend that has one.
	priority    int
	prioritySet bool
}

// userRoute is one resolved user→backend mapping that becomes a single sshpiper
// pipe. Package-level (not local to Apply) so renderSSHPiperConfig and its test
// can name it.
type userRoute struct {
	username       string
	authorizedKeys string
	backendID      string
	backendIP      string
	sshPort        int // backend-advertised; 0 = legacy convention
}

// KeyStore syncs SSH authorized keys from one or more backends and generates
// sshpiper YAML configuration with per-user routing to the correct backend.
type KeyStore struct {
	mu            sync.RWMutex
	backends      map[string]*backendKeys // keyed by backend ID
	configChanged bool

	// caTrustContent/caTrustVersion cache the SSH CA trust bundle relayed
	// from whichever backend's /authorized-keys response last carried one
	// (cloud#1928: this sentinel has no cloud credential of its own, so it
	// picks the bundle up from a backend it already polls). "" version =
	// nothing cached yet — Apply leaves an existing (e.g. operator-dropped)
	// trusted_user_ca_keys file untouched in that case.
	caTrustContent string
	caTrustVersion string
	// caTrustSource is the backend that supplied caTrustContent. A bundle is
	// only ever replaced by that backend (or the one named by
	// caSourceEnv), and removing it revokes the bundle (see acceptCABundleLocked,
	// RemoveBackend). caTrustRevoke asks the next Apply to delete the file
	// this sentinel wrote for it.
	caTrustSource string
	caTrustRevoke bool
	// caTrustIssued is the cloud's issue time of the applied signed bundle:
	// the replay floor. Zero in legacy mode.
	caTrustIssued time.Time
	// caRejected counts refused signed bundles by reason (sshtrust.Err*).
	caRejected map[string]int
	// signersLoader returns the pinned verification keys; nil result = legacy
	// mode. Replaceable in tests.
	signersLoader func() (sshtrust.Signers, error)
	// floorPath persists caTrustIssued across restarts (a restart must not
	// reopen the replay window). Empty = sshpiperTrustedUserCAKeys + ".floor".
	floorPath string

	// transport carries the /authorized-keys calls (#3515); nil means
	// plain http with a warning.
	transport *BackendTransport

	// claims records which backend holds each login (see loginOwnerLocked).
	// It is loaded once from claimsPath and rewritten when it changes, so a
	// restart does not reopen the choice between backends of equal trust.
	claims       map[string]string
	claimsLoaded bool
	// claimsPath overrides sshpiperLoginClaimsFile (tests).
	claimsPath string
}

// SetTransport sets the sentinel→backend transport for key sync (#3515).
func (ks *KeyStore) SetTransport(t *BackendTransport) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.transport = t
}

// backendBaseURL resolves backendID's gateway base URL and the transport to
// call it with.
func (ks *KeyStore) backendBaseURL(backendID, backendIP string, httpPort int) (*BackendTransport, string, error) {
	ks.mu.RLock()
	tr := orDefaultTransport(ks.transport)
	ks.mu.RUnlock()
	base, err := tr.BaseURL(backendID, backendIP, httpPort)
	return tr, base, err
}

// NewKeyStore creates a new KeyStore.
func NewKeyStore() *KeyStore {
	return &KeyStore{
		backends: make(map[string]*backendKeys),
	}
}

// Sync fetches authorized keys from a backend's /authorized-keys endpoint.
// Each backend's users are tracked separately for per-user routing.
func (ks *KeyStore) Sync(backendID, backendIP string, httpPort int) error {
	tr, base, err := ks.backendBaseURL(backendID, backendIP, httpPort)
	if err != nil {
		ks.mu.Lock()
		ks.ensureBackendLocked(backendID, backendIP).lastErr = err
		ks.mu.Unlock()
		return fmt.Errorf("key sync: %w", err)
	}
	url := base + "/authorized-keys"

	client := tr.Client(10 * time.Second)
	req, err := newSignedRequest(http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("key sync: build request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		ks.mu.Lock()
		ks.ensureBackendLocked(backendID, backendIP).lastErr = err
		ks.mu.Unlock()
		return fmt.Errorf("key sync GET %s: %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		err := fmt.Errorf("key sync: unexpected status %d from %s", resp.StatusCode, url)
		ks.mu.Lock()
		ks.ensureBackendLocked(backendID, backendIP).lastErr = err
		ks.mu.Unlock()
		return err
	}

	var keysResp gateway.KeysResponse
	if err := json.NewDecoder(resp.Body).Decode(&keysResp); err != nil {
		ks.mu.Lock()
		ks.ensureBackendLocked(backendID, backendIP).lastErr = err
		ks.mu.Unlock()
		return fmt.Errorf("key sync: decode response: %w", err)
	}

	ks.mu.Lock()
	bk := ks.ensureBackendLocked(backendID, backendIP)
	bk.users = filterValidUsers(keysResp.Keys)
	bk.sshPort = keysResp.SSHPort
	bk.lastSync = time.Now()
	bk.lastErr = nil
	// Relay the SSH CA trust bundle (cloud#1928). Refuse an empty one: a
	// backend that hasn't completed its own first cloud heartbeat yet
	// reports nothing, and caching that over a good bundle would make Apply
	// remove trust from every certificate-auth login. A version match is
	// also a no-op — cheapest path, and keeps caTrustContent from being
	// reassigned (same string) on every poll.
	if keysResp.TrustedUserCAKeys != "" && keysResp.SSHTrustVersion != ks.caTrustVersion {
		ks.considerCABundleLocked(backendID, &keysResp)
	}
	ks.mu.Unlock()

	return nil
}

// BackendForLogin returns the id of the backend sshpiper routes login to,
// using exactly Apply's rule (the first backend, sorted by id, that lists
// the user wins). The SSH session shipper (#2415) uses it to send each
// record to the audit chain of the backend the session actually reached.
// ok is false when no synced backend lists the login.
func (ks *KeyStore) BackendForLogin(login string) (backendID string, ok bool) {
	if login == "" {
		return "", false
	}
	ks.loadClaims()
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	var listers []string
	for id, bk := range ks.backends {
		for _, u := range bk.users {
			if u.Username == login {
				listers = append(listers, id)
				break
			}
		}
	}
	if owner := ks.ownerOf(login, listers); owner != "" {
		return owner, true
	}
	return "", false
}

// sshpiperLoginClaimsFile remembers which backend holds each login, so a
// restart does not hand a login to a different backend of equal trust. A var
// so tests can point it at a temp dir.
var sshpiperLoginClaimsFile = sshpiperConfigDir + "/login_claims.json"

// SetBackendPriority records a backend's trust rank (lower = more trusted;
// the manager's Backend.Priority). Call it before the backend's keys are first
// applied; a backend without one ranks below every backend that has one.
func (ks *KeyStore) SetBackendPriority(backendID string, priority int) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	if bk, ok := ks.backends[backendID]; ok {
		bk.priority, bk.prioritySet = priority, true
		return
	}
	ks.backends[backendID] = &backendKeys{backendID: backendID, priority: priority, prioritySet: true}
}

// rank orders backends by trust: lower is more trusted.
func (ks *KeyStore) rank(backendID string) int {
	if bk, ok := ks.backends[backendID]; ok && bk.prioritySet {
		return bk.priority
	}
	return math.MaxInt
}

// ownerOf names the one backend that serves login among the backends that
// list it ("" when none does). Caller holds ks.mu.
//
// A backend decides for itself which logins it lists, and the sentinel cannot
// tell a real owner from a backend that lists someone else's name, so the
// choice must not hand a login to whichever backend happens to sort first:
//
//  1. A more trusted backend (lower priority number) always wins over a less
//     trusted one, so a tunnel/BYOC backend can never take a login that a
//     GCP backend lists.
//  2. Among equally trusted backends, the backend that already holds the login
//     keeps it for as long as it still lists it. A login a backend stops
//     listing (the box moved or was deleted) is free for the next lister.
//  3. Otherwise the lowest backend id, so the choice is deterministic.
func (ks *KeyStore) ownerOf(login string, listers []string) string {
	best := ""
	for _, id := range listers {
		if best == "" || ks.rank(id) < ks.rank(best) || (ks.rank(id) == ks.rank(best) && id < best) {
			best = id
		}
	}
	if best == "" {
		return ""
	}
	if held := ks.claims[login]; held != "" && held != best && slices.Contains(listers, held) && ks.rank(held) <= ks.rank(best) {
		return held
	}
	return best
}

// loadClaims reads the persisted claims once. A missing file is empty claims;
// an unreadable one is logged and treated as empty, which falls back to the
// trust order and then the lowest id.
func (ks *KeyStore) loadClaims() {
	ks.mu.RLock()
	done := ks.claimsLoaded
	ks.mu.RUnlock()
	if done {
		return
	}
	ks.mu.Lock()
	defer ks.mu.Unlock()
	if ks.claimsLoaded {
		return
	}
	ks.claimsLoaded = true
	ks.claims = map[string]string{}
	raw, err := os.ReadFile(ks.claimsFile()) // #nosec G304 -- fixed path under /etc/sshpiper (or a test temp dir)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("[keysync] login claims unreadable, starting empty: %v", err)
		}
		return
	}
	var loaded map[string]string
	if err := json.Unmarshal(raw, &loaded); err != nil {
		log.Printf("[keysync] login claims corrupt, starting empty: %v", err)
		return
	}
	for login, id := range loaded {
		if validSyncedUsername(login) && id != "" {
			ks.claims[login] = id
		}
	}
}

func (ks *KeyStore) claimsFile() string {
	if ks.claimsPath != "" {
		return ks.claimsPath
	}
	return sshpiperLoginClaimsFile
}

// recordClaims makes the claims exactly the logins now routed and their
// backends, so a login nobody lists is released, and persists them when they
// changed. A persist failure is logged: routing is already decided in memory.
func (ks *KeyStore) recordClaims(routes []userRoute) {
	next := make(map[string]string, len(routes))
	for _, r := range routes {
		next[r.username] = r.backendID
	}
	ks.mu.Lock()
	if maps.Equal(ks.claims, next) {
		ks.mu.Unlock()
		return
	}
	ks.claims = next
	path := ks.claimsFile()
	raw, err := json.Marshal(next)
	ks.mu.Unlock()
	if err != nil {
		log.Printf("[keysync] login claims: encode: %v", err)
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { // #nosec G301 -- same directory as the sshpiper config
		log.Printf("[keysync] login claims: %v", err)
		return
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		log.Printf("[keysync] login claims: write: %v", err)
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		log.Printf("[keysync] login claims: rename: %v", err)
	}
}

// SyncLegacy is the backward-compatible Sync that uses a default backend ID.
// Used in single-backend mode.
func (ks *KeyStore) SyncLegacy(backendIP string, httpPort int) error {
	return ks.Sync("default", backendIP, httpPort)
}

// RemoveBackend removes all user data for a backend.
func (ks *KeyStore) RemoveBackend(backendID string) {
	ks.mu.Lock()
	delete(ks.backends, backendID)
	if ks.caTrustSource == backendID {
		// The backend that vouched for the CA is gone: its CA must not stay
		// trusted. Key-based logins are unaffected; certificate logins resume
		// when a backend supplies a bundle again.
		log.Printf("[keysync] backend %q supplied the ssh ca trust bundle and was removed; revoking it", backendID)
		ks.caTrustContent, ks.caTrustVersion, ks.caTrustSource = "", "", ""
		ks.caTrustRevoke = true
	}
	ks.mu.Unlock()
}

// sshTrustSignersFile holds the verification keys this sentinel was
// provisioned with. Its presence is what turns enforcement on; nothing a
// backend sends can.
var sshTrustSignersFile = "/etc/sshpiper/ssh_trust_signers"

// considerCABundleLocked applies the relayed bundle if it may be applied.
// Caller holds ks.mu.
//
// Enforce mode (signers file present): the bundle must carry the cloud's
// signature, and which backend relayed it is irrelevant. Legacy mode (no
// file): the pinned-source rule in acceptCABundleLocked.
func (ks *KeyStore) considerCABundleLocked(backendID string, resp *gateway.KeysResponse) {
	load := ks.signersLoader
	if load == nil {
		load = func() (sshtrust.Signers, error) { return sshtrust.LoadSigners(sshTrustSignersFile) }
	}
	signers, err := load()
	if err != nil {
		// A broken signers file must never degrade to legacy trust.
		log.Printf("[keysync] ssh trust signers unusable, refusing relayed ca bundle from backend %q: %v", backendID, err)
		ks.countCARejectedLocked("signers_unusable")
		return
	}
	if signers != nil {
		b := sshtrust.Bundle{Version: resp.SSHTrustVersion, File: resp.TrustedUserCAKeys, KeyID: resp.SSHTrustKeyID}
		b.Signature, _ = base64.StdEncoding.DecodeString(resp.SSHTrustSignature)
		b.IssuedAt, _ = time.Parse(time.RFC3339, resp.SSHTrustIssuedAt)
		if ks.caTrustIssued.IsZero() {
			ks.caTrustIssued = readCAFloor(ks.caFloorPath())
		}
		if err := signers.Verify(b, ks.caTrustIssued, time.Now()); err != nil {
			log.Printf("[keysync] refusing ssh ca trust bundle relayed by backend %q: %v (key id %q)", backendID, err, resp.SSHTrustKeyID)
			ks.countCARejectedLocked(err.Error())
			return
		}
		ks.caTrustContent, ks.caTrustVersion = resp.TrustedUserCAKeys, resp.SSHTrustVersion
		ks.caTrustIssued = b.IssuedAt
		if err := writeCAFloor(ks.caFloorPath(), b.IssuedAt); err != nil {
			log.Printf("[keysync] ssh ca trust: persist replay floor: %v", err)
		}
		ks.caTrustSource, ks.caTrustRevoke = "", false // the cloud vouches, not the courier
		return
	}
	log.Printf("[keysync] WARNING ssh ca trust is in legacy unsigned mode: a relayed bundle is trusted without proof it came from the cloud (provision %s)", sshTrustSignersFile)
	if ok, reason := ks.acceptCABundleLocked(backendID); ok {
		ks.caTrustContent, ks.caTrustVersion = resp.TrustedUserCAKeys, resp.SSHTrustVersion
		ks.caTrustSource, ks.caTrustRevoke = backendID, false
	} else {
		log.Printf("[keysync] ignoring ssh ca trust bundle from backend %q: %s", backendID, reason)
	}
}

func (ks *KeyStore) caFloorPath() string {
	if ks.floorPath != "" {
		return ks.floorPath
	}
	return sshpiperTrustedUserCAKeys + ".floor"
}

// readCAFloor returns the persisted issue time of the last applied signed
// bundle, or the zero time when there is none or it is unreadable.
func readCAFloor(path string) time.Time {
	raw, err := os.ReadFile(path) // #nosec G304 -- fixed path under /etc/sshpiper (or a test temp dir)
	if err != nil {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(string(raw)))
	if err != nil {
		return time.Time{}
	}
	return t
}

func writeCAFloor(path string, t time.Time) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { // #nosec G301 -- same directory as the CA file
		return err
	}
	return os.WriteFile(path, []byte(t.UTC().Format(time.RFC3339)+"\n"), 0o600)
}

func (ks *KeyStore) countCARejectedLocked(reason string) {
	if ks.caRejected == nil {
		ks.caRejected = map[string]int{}
	}
	ks.caRejected[reason]++
}

// CATrustRejected returns how many relayed CA bundles were refused, by reason.
func (ks *KeyStore) CATrustRejected() map[string]int {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	out := make(map[string]int, len(ks.caRejected))
	for k, v := range ks.caRejected {
		out[k] = v
	}
	return out
}

// caSourceEnv names the one backend allowed to supply the SSH CA trust
// bundle. Unset: the first backend to supply one is pinned until it is
// removed (a later backend can no longer overwrite it).
const caSourceEnv = "CONTAINARIUM_SENTINEL_SSH_CA_SOURCE"

// acceptCABundleLocked decides whether backendID may set or replace the
// relayed CA trust bundle. Caller holds ks.mu.
func (ks *KeyStore) acceptCABundleLocked(backendID string) (bool, string) {
	if want := strings.TrimSpace(os.Getenv(caSourceEnv)); want != "" {
		if backendID != want {
			return false, fmt.Sprintf("only backend %q may supply it (%s)", want, caSourceEnv)
		}
		return true, ""
	}
	if ks.caTrustSource != "" && ks.caTrustSource != backendID {
		if _, live := ks.backends[ks.caTrustSource]; live {
			return false, fmt.Sprintf("already supplied by backend %q; set %s to choose the source explicitly", ks.caTrustSource, caSourceEnv)
		}
	}
	return true, ""
}

// resolveRoutes returns one route per login, sorted by username, each to the
// backend ownerOf picks. Backend ids are walked in sorted order so the
// generated config is byte-stable and the rewrite can be skipped when nothing
// changed.
func (ks *KeyStore) resolveRoutes() []userRoute {
	ks.loadClaims()
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	backendIDs := make([]string, 0, len(ks.backends))
	for id := range ks.backends {
		backendIDs = append(backendIDs, id)
	}
	sort.Strings(backendIDs)
	listers := make(map[string][]string)
	for _, id := range backendIDs {
		for _, u := range ks.backends[id].users {
			if !validSyncedUsername(u.Username) {
				log.Printf("[keysync] ignoring invalid username %q from backend %q", u.Username, id)
				continue
			}
			listers[u.Username] = append(listers[u.Username], id)
		}
	}
	seen := make(map[string]bool)
	var routes []userRoute
	for _, id := range backendIDs {
		bk := ks.backends[id]
		for _, u := range bk.users {
			if !validSyncedUsername(u.Username) || seen[u.Username] {
				continue
			}
			if owner := ks.ownerOf(u.Username, listers[u.Username]); owner != id {
				// Another backend holds this login.
				continue
			}
			seen[u.Username] = true
			routes = append(routes, userRoute{
				username:       u.Username,
				authorizedKeys: u.AuthorizedKeys,
				backendID:      id,
				backendIP:      bk.backendIP,
				sshPort:        bk.sshPort,
			})
		}
	}
	sort.Slice(routes, func(i, j int) bool {
		return routes[i].username < routes[j].username
	})
	return routes
}

// Apply writes the sshpiper YAML config with per-user routing.
// Each user is routed to the one backend that holds the login (see ownerOf):
// the most trusted backend that lists it, and among equally trusted backends
// the one that already held it.
func (ks *KeyStore) Apply() error {
	routes := ks.resolveRoutes()

	if len(routes) == 0 {
		return fmt.Errorf("no users to configure")
	}
	ks.recordClaims(routes)

	// Ensure directories exist
	if err := os.MkdirAll(sshpiperUsersDir, 0755); err != nil { // #nosec G301 -- sshpiper needs world-readable dirs for authorized_keys lookup
		return fmt.Errorf("failed to create sshpiper users dir: %w", err)
	}

	// Write per-user authorized_keys
	liveUsers := make(map[string]bool, len(routes))
	for _, r := range routes {
		liveUsers[r.username] = true
		userDir := filepath.Join(sshpiperUsersDir, r.username)
		if err := os.MkdirAll(userDir, 0755); err != nil { // #nosec G301 -- sshpiper requires world-readable user dirs
			log.Printf("[keysync] failed to create dir for %q: %v", r.username, err)
			continue
		}
		akPath := filepath.Join(userDir, "authorized_keys")
		// Strip blank lines and comment lines before writing — sshpiper's
		// authorized_keys parser may stop at a blank line, causing key match failures.
		cleanedKeys := cleanAuthorizedKeys(r.authorizedKeys)
		if err := os.WriteFile(akPath, []byte(cleanedKeys+"\n"), 0600); err != nil {
			log.Printf("[keysync] failed to write authorized_keys for %q: %v", r.username, err)
			continue
		}
	}

	// Prune sshpiper user dirs for containers that no longer exist (#835).
	// The sentinel accumulates one dir per historical container; without this
	// step the directory grows without bound and keysync's O(dirs) work
	// widens the first-connect race window.
	pruned := 0
	if entries, err := os.ReadDir(sshpiperUsersDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() || liveUsers[e.Name()] {
				continue
			}
			stale := filepath.Join(sshpiperUsersDir, e.Name())
			if rmErr := os.RemoveAll(stale); rmErr != nil {
				log.Printf("[keysync] failed to prune stale sshpiper dir %q: %v", stale, rmErr)
			} else {
				pruned++
			}
		}
	}
	if pruned > 0 {
		log.Printf("[keysync] pruned %d stale sshpiper user dirs", pruned)
	}

	// Apply the relayed SSH CA trust bundle (cloud#1928), if any, BEFORE
	// rendering below — sshpiperCAKeysPath() gates purely on the file's
	// on-disk presence/size, so a first-ever cached bundle must land before
	// this same Apply() pass renders, not one cycle later. Best-effort: a
	// write failure here must not block the users/routes config update that
	// follows, which is why this ONLY logs rather than returning an error.
	if err := ks.revokeCATrustIfRequested(); err != nil {
		log.Printf("[keysync] ssh ca trust revoke failed: %v", err)
	}
	if err := ks.applyCATrustBundle(); err != nil {
		log.Printf("[keysync] ssh ca trust bundle apply failed: %v", err)
	}

	// Generate sshpiper YAML config with per-user backend routing.
	newContent := renderSSHPiperConfig(routes, sshpiperCAKeysPath())

	// Compare with existing config
	oldContent, _ := os.ReadFile(sshpiperConfigFile)
	if bytes.Equal(oldContent, newContent) {
		ks.mu.Lock()
		ks.configChanged = false
		ks.mu.Unlock()
		return nil
	}

	if err := os.WriteFile(sshpiperConfigFile, newContent, 0600); err != nil {
		return fmt.Errorf("failed to write sshpiper config: %w", err)
	}

	ks.mu.Lock()
	ks.configChanged = true
	ks.mu.Unlock()

	log.Printf("[keysync] sshpiper config updated: %d users across %d backends", len(routes), ks.backendCount())
	return nil
}

// PushSentinelKey sends the sentinel's upstream public key to a backend.
func (ks *KeyStore) PushSentinelKey(backendID, backendIP string, httpPort int) error {
	pubKeyPath := sshpiperUpstreamKey + ".pub"
	pubKey, err := os.ReadFile(pubKeyPath)
	if err != nil {
		return fmt.Errorf("failed to read sentinel upstream public key %s: %w", pubKeyPath, err)
	}

	tr, base, err := ks.backendBaseURL(backendID, backendIP, httpPort)
	if err != nil {
		return fmt.Errorf("push sentinel key: %w", err)
	}
	url := base + "/authorized-keys/sentinel"
	body, _ := json.Marshal(gateway.SentinelKeyRequest{PublicKey: strings.TrimSpace(string(pubKey))})

	client := tr.Client(10 * time.Second)
	req, err := newSignedRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("push sentinel key: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("push sentinel key POST %s: %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("push sentinel key: unexpected status %d", resp.StatusCode)
	}

	log.Printf("[keysync] sentinel upstream key pushed to backend %s", backendIP)
	return nil
}

// RunSyncLoop periodically syncs keys from a specific backend.
// Blocks until ctx is cancelled.
// A failed attempt is retried on the fast-retry schedule before falling
// back to the interval (#953), so a blip costs seconds of stale sshpiper
// routing rather than a full interval.
func (ks *KeyStore) RunSyncLoop(ctx context.Context, backendID, backendIP string, httpPort int, interval time.Duration) {
	log.Printf("[keysync] starting sync loop for backend %q (%s:%d, interval=%s)", backendID, backendIP, httpPort, interval)

	runSyncLoop(ctx, "keysync", interval, syncRetryDelays(interval), func() error {
		return ks.syncAndApply(backendID, backendIP, httpPort)
	})

	log.Printf("[keysync] sync loop stopped for backend %q", backendID)
}

// RunSyncLoopLegacy is backward-compatible: uses "default" as backend ID.
func (ks *KeyStore) RunSyncLoopLegacy(ctx context.Context, backendIP string, httpPort int, interval time.Duration) {
	ks.RunSyncLoop(ctx, "default", backendIP, httpPort, interval)
}

// syncAndApply pulls a backend's keys and rewrites the sshpiper config.
//
// The returned error reports whether this cycle fully succeeded, so the
// periodic loop can fast-retry a transient failure (#953). It deliberately
// does NOT retry internally: the event-driven resync endpoint calls this
// synchronously from an HTTP handler, and a retry burst there would block
// the response for minutes.
func (ks *KeyStore) syncAndApply(backendID, backendIP string, httpPort int) error {
	if err := ks.Sync(backendID, backendIP, httpPort); err != nil {
		log.Printf("[keysync] sync failed for %q: %v", backendID, err)
		if strings.Contains(err.Error(), "unexpected status 401") {
			log.Printf("[keysync] backend %q rejected the signed /authorized-keys request with 401 — "+
				"this backend's CONTAINARIUM_SENTINEL_AUTH_SECRET doesn't match this sentinel's (or is unset). "+
				"Until fixed, this backend never gets an sshpiper pipe entry and SSH to its containers silently "+
				"fails with 'no matching pipe' (#687). Fix: set matching CONTAINARIUM_SENTINEL_AUTH_SECRET on both ends "+
				"(BYOC hosts: `pool join --sentinel-auth-secret ...`).", backendID)
		}
		return err
	}

	ks.mu.RLock()
	count := 0
	if bk, ok := ks.backends[backendID]; ok {
		count = len(bk.users)
	}
	ks.mu.RUnlock()
	log.Printf("[keysync] sync OK for %q: %d users", backendID, count)

	// A failed push is worth retrying but must not abort the cycle: the
	// pull already succeeded, and applying it is what keeps SSH working.
	// Reported at the end so the loop still sees the cycle as incomplete.
	pushErr := ks.PushSentinelKey(backendID, backendIP, httpPort)
	if pushErr != nil {
		log.Printf("[keysync] push sentinel key failed for %q: %v", backendID, pushErr)
	}

	if err := ks.Apply(); err != nil {
		log.Printf("[keysync] apply failed: %v", err)
		return err
	}

	ks.mu.RLock()
	changed := ks.configChanged
	ks.mu.RUnlock()

	// No sshpiper restart on a routing change. The sshpiperd `yaml` plugin
	// re-reads /etc/sshpiper/config.yaml on every incoming connection (its
	// listPipe → loadConfig path does an os.ReadFile per connect), so a fresh
	// config is picked up by new connections automatically while in-flight
	// sessions stay live. The previous `systemctl restart sshpiper` tore down
	// every live SSH session on each container create/delete (issue #301).
	if changed {
		log.Printf("[keysync] sshpiper routing table updated; new connections pick it up on next connect (no restart)")
	}
	return pushErr
}

func (ks *KeyStore) ensureBackendLocked(backendID, backendIP string) *backendKeys {
	bk, ok := ks.backends[backendID]
	if !ok {
		bk = &backendKeys{backendID: backendID, backendIP: backendIP}
		ks.backends[backendID] = bk
	}
	bk.backendIP = backendIP
	return bk
}

// cleanAuthorizedKeys strips blank lines and comment lines from an authorized_keys
// string. sshpiper's parser may stop at a blank line, causing key match failures
// when the client's key appears after one.
func cleanAuthorizedKeys(raw string) string {
	var lines []string
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

// isTunnelLoopback returns true if the IP is a tunnel loopback alias (127.0.0.x, x >= 10).
// These addresses are assigned by the TunnelRegistry for tunnel-connected backends.
func isTunnelLoopback(ip string) bool {
	return strings.HasPrefix(ip, "127.0.0.") && len(ip) > 8 && ip != "127.0.0.1"
}

// routeTargetPort resolves the port the sentinel forwards a user's SSH to.
//
// advertised is the backend's KeysResponse.SSHPort:
//   - 0 (pre-advertisement daemons, and the LXC runtime): the legacy
//     convention — 22 for direct backends, 20022 through a tunnel loopback
//     (the TunnelServer remaps an advertised port 22 to a 20022 listener to
//     stay clear of sshpiper's own *:22).
//   - 22 on a tunnel loopback: same 20022 remap — the backend means "my
//     sshd", and the tunnel listener for it is on 20022.
//   - anything else: used as-is. Tunnel listeners for non-22 ports keep
//     their advertised number, so a K8s node's gateway ingress (e.g. 32022)
//     is the same port on the loopback alias as on the node directly.
func routeTargetPort(backendIP string, advertised int) int {
	tunnel := isTunnelLoopback(backendIP)
	switch {
	case advertised == 0 && tunnel:
		return 20022
	case advertised == 0:
		return 22
	case advertised == 22 && tunnel:
		return 20022
	default:
		return advertised
	}
}

// sshpiperCAKeysPath returns the trusted-user-CA-keys path to embed in the
// generated config, or "" when no CA trust anchor is installed. Gated on the
// file existing and being non-empty so the daemon's behaviour is unchanged
// until something installs the CA public key there — an operator by hand,
// or (as of cloud#1928) this daemon's own applyCATrustBundle, relaying what
// a cloud-enrolled backend cached. Either way certificate auth turns on
// without a code change or flag flip, and removing the file turns it back
// off.
func sshpiperCAKeysPath() string {
	if fi, err := os.Stat(sshpiperTrustedUserCAKeys); err == nil && !fi.IsDir() && fi.Size() > 0 {
		return sshpiperTrustedUserCAKeys
	}
	return ""
}

// applyCATrustBundle writes the relayed SSH CA trust bundle (cloud#1928) to
// sshpiperTrustedUserCAKeys when it differs from what's already there,
// atomically (temp file + rename in the same directory) so sshpiperd never
// observes a partial file mid-write. No-op when nothing has been cached yet
// (ks.caTrustVersion == "") — an operator's manually-dropped file, or
// whatever was applied before this daemon last restarted, is left exactly
// as-is rather than removed; this only ever ADDS or REPLACES trust, never
// clears it, matching the "refuse an empty bundle" rule in Sync.
func (ks *KeyStore) applyCATrustBundle() error {
	ks.mu.RLock()
	content, version := ks.caTrustContent, ks.caTrustVersion
	ks.mu.RUnlock()
	return writeCATrustBundleFile(sshpiperTrustedUserCAKeys, content, version)
}

// revokeCATrustIfRequested deletes the CA trust file this sentinel wrote when
// the backend that supplied it was removed. An operator-installed file (no
// managed marker) is never deleted.
func (ks *KeyStore) revokeCATrustIfRequested() error {
	ks.mu.RLock()
	revoke := ks.caTrustRevoke
	ks.mu.RUnlock()
	if !revoke {
		return nil
	}
	if err := removeManagedCATrustFile(sshpiperTrustedUserCAKeys); err != nil {
		return err
	}
	ks.mu.Lock()
	ks.caTrustRevoke = false
	ks.mu.Unlock()
	return nil
}

// managedMarker sits next to the CA file once this sentinel has written it.
func managedMarker(path string) string { return path + ".managed" }

func removeManagedCATrustFile(path string) error {
	if _, err := os.Stat(managedMarker(path)); err != nil {
		return nil // not ours: leave it alone
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("ssh ca trust: remove %s: %w", path, err)
	}
	_ = os.Remove(managedMarker(path))
	log.Printf("[keysync] ssh ca trust bundle revoked: %s removed", path)
	return nil
}

// writeCATrustBundleFile does the actual atomic write for applyCATrustBundle,
// taking the target path as a parameter so it's directly testable against a
// temp file instead of the real /etc/sshpiper (which a test can't write to).
// No-op when version is "" (nothing cached yet). Skips the write entirely
// when path's current content already matches — the common case on every
// poll once converged.
func writeCATrustBundleFile(path, content, version string) error {
	if version == "" {
		return nil
	}
	// #nosec G304 -- path is always the hardcoded sshpiperTrustedUserCAKeys
	// const (applyCATrustBundle) or a t.TempDir() path in tests; taking it
	// as a parameter (rather than a literal) is what makes this function
	// testable at all — see the doc comment above.
	if existing, err := os.ReadFile(path); err == nil && string(existing) == content {
		return nil // already applied; skip the write + rename
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil { // #nosec G301 -- sshd needs to read this directory
		return fmt.Errorf("ssh ca trust: mkdir %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".trusted_user_ca_keys.*")
	if err != nil {
		return fmt.Errorf("ssh ca trust: create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	writeErr := func() error {
		if _, err := tmp.WriteString(content); err != nil {
			return fmt.Errorf("write: %w", err)
		}
		if err := tmp.Chmod(0644); err != nil { // #nosec G302 -- sshd (root) must be able to read this file
			return fmt.Errorf("chmod: %w", err)
		}
		return tmp.Close()
	}()
	if writeErr != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("ssh ca trust: %w", writeErr)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("ssh ca trust: rename into place: %w", err)
	}
	if err := os.WriteFile(managedMarker(path), []byte(version+"\n"), 0600); err != nil {
		log.Printf("[keysync] ssh ca trust: write managed marker: %v", err)
	}
	log.Printf("[keysync] ssh ca trust bundle applied: version=%q", version)
	return nil
}

// renderSSHPiperConfig builds the sshpiper YAML for the given routes. When
// caKeysPath is non-empty, each pipe also trusts CA-signed user certificates
// (sshpiper's trusted_user_ca_keys) IN ADDITION TO the per-user authorized_keys
// — an additive migration: existing key-based SSH keeps working while
// certificate auth is accepted at the sentinel, the only place a container-SSH
// user's key is verified. Pure and deterministic so the output is unit-tested
// directly and stays byte-stable for the skip-if-unchanged compare in Apply.
func renderSSHPiperConfig(routes []userRoute, caKeysPath string) []byte {
	var buf bytes.Buffer
	buf.WriteString("version: \"1.0\"\npipes:\n")
	for _, r := range routes {
		sshPort := routeTargetPort(r.backendIP, r.sshPort)
		akPath := filepath.Join(sshpiperUsersDir, r.username, "authorized_keys")
		fmt.Fprintf(&buf, "  - from:\n")
		fmt.Fprintf(&buf, "      - username: %q\n", r.username)
		fmt.Fprintf(&buf, "        authorized_keys:\n")
		fmt.Fprintf(&buf, "          - %s\n", akPath)
		if caKeysPath != "" {
			fmt.Fprintf(&buf, "        trusted_user_ca_keys:\n")
			fmt.Fprintf(&buf, "          - %s\n", caKeysPath)
		}
		fmt.Fprintf(&buf, "    to:\n")
		fmt.Fprintf(&buf, "      host: %s:%d\n", r.backendIP, sshPort)
		fmt.Fprintf(&buf, "      username: %q\n", r.username)
		fmt.Fprintf(&buf, "      known_hosts: %s\n", sshpiperKnownHosts)
		fmt.Fprintf(&buf, "      private_key: %s\n", sshpiperUpstreamKey)
	}
	return buf.Bytes()
}

func (ks *KeyStore) backendCount() int {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	return len(ks.backends)
}

// --- Exported state getters ---

// SyncedCount returns the total number of users across all backends.
func (ks *KeyStore) SyncedCount() int {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	count := 0
	for _, bk := range ks.backends {
		count += len(bk.users)
	}
	return count
}

// LastSync returns the most recent sync time across all backends.
func (ks *KeyStore) LastSync() time.Time {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	var latest time.Time
	for _, bk := range ks.backends {
		if bk.lastSync.After(latest) {
			latest = bk.lastSync
		}
	}
	return latest
}

// LastSyncErr returns the first error from any backend, or nil.
func (ks *KeyStore) LastSyncErr() error {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	for _, bk := range ks.backends {
		if bk.lastErr != nil {
			return bk.lastErr
		}
	}
	return nil
}

// syncedUsernameRE bounds what a backend may name a login. The name becomes a
// directory under /etc/sshpiper/users and a YAML value, so it must never carry
// a path separator, a leading dot, whitespace or control characters.
var syncedUsernameRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@+-]{0,127}$`)

func validSyncedUsername(name string) bool { return syncedUsernameRE.MatchString(name) }

// filterValidUsers drops entries whose username fails validSyncedUsername.
func filterValidUsers(in []gateway.UserKeys) []gateway.UserKeys {
	out := make([]gateway.UserKeys, 0, len(in))
	for _, u := range in {
		if validSyncedUsername(u.Username) {
			out = append(out, u)
		}
	}
	return out
}
