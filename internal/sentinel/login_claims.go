package sentinel

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

// Which backend serves a login (#4584).
//
// A backend decides for itself which logins it lists, and the sentinel cannot
// tell a real owner from a backend that lists someone else's name. So a login
// is bound to one backend, its holder, and the binding is a stored claim:
//
//  1. Trust first. A backend that is more trusted (lower priority number: GCP
//     0, tunnel 10) than the holder takes the login as soon as it lists it.
//  2. Among equally trusted backends the first one to list a login holds it.
//     The claim is persisted, so it survives a sentinel restart, and it does
//     not depend on the holder being connected: while the holder is
//     disconnected, or has not synced since it connected, no backend of equal
//     or lower trust is given the login. Nobody serves it until the holder is
//     back.
//  3. A claim is released only when its holder completes a sync that no
//     longer lists the login (the box moved or was deleted), or when an
//     operator releases it (ReleaseLoginClaims). The next backend to list the
//     login then holds it; when several already do, the lowest id.
//
// The cost of rule 2 is availability: a holder that is gone for good keeps its
// logins unserved until an operator releases them.

// sshpiperLoginClaimsFile is where the claims are kept. A var so the package's
// tests can turn persistence off; empty means memory only.
var sshpiperLoginClaimsFile = sshpiperConfigDir + "/login_claims.json"

// loginClaimsFileVersion is the on-disk format version.
const loginClaimsFileVersion = 1

// loginClaim is one login's holder.
type loginClaim struct {
	Backend string `json:"backend"`
	// Priority is the holder's trust rank when it was last known. It is what
	// lets the sentinel compare a holder that is not connected with a backend
	// that is. Nil when the holder never had a rank.
	Priority *int `json:"priority,omitempty"`
}

// loginClaimsFile is the on-disk document.
type loginClaimsFile struct {
	Version int                   `json:"version"`
	Claims  map[string]loginClaim `json:"claims"`
}

// LoginClaimState says whether a claimed login is being served.
type LoginClaimState string

const (
	// LoginClaimServing: the holder lists the login and serves it.
	LoginClaimServing LoginClaimState = "serving"
	// LoginClaimHolderUnreachable: the holder is disconnected or has not
	// synced since it connected. Nobody serves the login.
	LoginClaimHolderUnreachable LoginClaimState = "holder_unreachable"
)

// LoginClaimInfo is one claim as reported to an operator.
type LoginClaimInfo struct {
	Login     string          `json:"login"`
	BackendID string          `json:"backend_id"`
	State     LoginClaimState `json:"state"`
	// Contenders are the other backends that list the login now and are not
	// served it.
	Contenders []string `json:"contenders,omitempty"`
}

// LoginClaimStats counts claim events since the sentinel started.
type LoginClaimStats struct {
	// Contested counts the times a login was found listed by a backend other
	// than its holder (once per change of the set of backends).
	Contested int `json:"contested"`
	// HolderChanges counts the times a login passed from one backend to
	// another.
	HolderChanges int `json:"holder_changes"`
	// WriteFailures counts failed writes of the claims file.
	WriteFailures int `json:"write_failures"`
}

// LoginClaimSnapshot is the claims and their condition.
type LoginClaimSnapshot struct {
	Claims []LoginClaimInfo `json:"claims"`
	// Unsaved is true while the claims in memory are newer than the file
	// (the last write failed; it is retried on every key sync).
	Unsaved bool `json:"unsaved"`
	// LoadError is set when the claims file could not be used at start.
	LoadError string          `json:"load_error,omitempty"`
	Stats     LoginClaimStats `json:"stats"`
}

func (ks *KeyStore) claimsFile() string {
	if ks.claimsPath != "" {
		return ks.claimsPath
	}
	return sshpiperLoginClaimsFile
}

// rankLocked orders connected backends by trust: lower is more trusted. A
// backend whose priority was never set ranks below every backend that has one.
func (ks *KeyStore) rankLocked(backendID string) int {
	if bk, ok := ks.backends[backendID]; ok && bk.prioritySet {
		return bk.priority
	}
	return math.MaxInt
}

// heldRankLocked is the trust rank of a claim's holder: its current rank when
// it is connected, else the rank stored with the claim.
func (ks *KeyStore) heldRankLocked(c loginClaim) int {
	if bk, ok := ks.backends[c.Backend]; ok && bk.prioritySet {
		return bk.priority
	}
	if c.Priority != nil {
		return *c.Priority
	}
	return math.MaxInt
}

// bestListerLocked is the most trusted lister, and among equals the lowest id.
func (ks *KeyStore) bestListerLocked(listers []string) string {
	best := ""
	for _, id := range listers {
		if best == "" || ks.rankLocked(id) < ks.rankLocked(best) || (ks.rankLocked(id) == ks.rankLocked(best) && id < best) {
			best = id
		}
	}
	return best
}

// decideLocked applies the rules at the top of this file to one login.
// listers are the backends that list it now. serving is the backend that
// serves it ("" when nobody does) and holder the backend that holds the claim
// after this decision ("" when there is none). It only reads; settleClaimsLocked
// stores the outcome. Caller holds ks.mu.
func (ks *KeyStore) decideLocked(login string, listers []string) (serving, holder string) {
	best := ks.bestListerLocked(listers)
	c, held := ks.claims[login]
	if held {
		// Released: the holder has synced since it connected and does not
		// list the login. A holder that is absent or has not synced keeps it.
		if bk, ok := ks.backends[c.Backend]; ok && bk.synced && !slices.Contains(listers, c.Backend) {
			held = false
		}
	}
	if !held {
		return best, best
	}
	if best != "" && ks.rankLocked(best) < ks.heldRankLocked(c) {
		return best, best
	}
	if slices.Contains(listers, c.Backend) {
		return c.Backend, c.Backend
	}
	return "", c.Backend
}

// listersLocked maps each valid login to the backends that list it, ids
// sorted. Caller holds ks.mu.
func (ks *KeyStore) listersLocked() map[string][]string {
	ids := make([]string, 0, len(ks.backends))
	for id := range ks.backends {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make(map[string][]string)
	for _, id := range ids {
		for _, u := range ks.backends[id].users {
			if !validSyncedUsername(u.Username) {
				continue
			}
			if l := out[u.Username]; len(l) == 0 || l[len(l)-1] != id {
				out[u.Username] = append(l, id)
			}
		}
	}
	return out
}

// settleClaimsLocked brings the claims up to date with what the backends list
// now, and logs every login that is contested or changes holder. Caller holds
// ks.mu for writing and has loaded the claims.
func (ks *KeyStore) settleClaimsLocked(listers map[string][]string) {
	logins := make([]string, 0, len(listers)+len(ks.claims))
	for login := range listers {
		logins = append(logins, login)
	}
	for login := range ks.claims {
		if _, ok := listers[login]; !ok {
			logins = append(logins, login)
		}
	}
	sort.Strings(logins)

	for _, login := range logins {
		ls := listers[login]
		prev, had := ks.claims[login]
		serving, holder := ks.decideLocked(login, ls)

		switch {
		case holder == "":
			// Only reachable with a claim whose holder synced without the
			// login while nobody else lists it.
			delete(ks.claims, login)
			ks.claimsDirty = true
			log.Printf("[keysync] login %q released: backend %q synced and no longer lists it", login, prev.Backend)
		case !had:
			ks.claims[login] = ks.newClaimLocked(holder)
			ks.claimsDirty = true
		case holder != prev.Backend:
			why := "the previous holder synced and no longer lists it"
			if slices.Contains(ls, prev.Backend) || !ks.syncedLocked(prev.Backend) {
				why = "the new holder is more trusted"
			}
			ks.claims[login] = ks.newClaimLocked(holder)
			ks.claimsDirty = true
			ks.claimStats.HolderChanges++
			log.Printf("[keysync] login %q changed holder: backend %q -> backend %q (%s)", login, prev.Backend, holder, why)
		default:
			// Same holder: keep its stored rank current.
			if now := ks.newClaimLocked(holder); !sameClaim(prev, now) && now.Priority != nil {
				ks.claims[login] = now
				ks.claimsDirty = true
			}
		}

		// Contested: a backend other than the holder lists the login. Logged
		// once per change of who is involved, not on every sync.
		var others []string
		for _, id := range ls {
			if id != holder {
				others = append(others, id)
			}
		}
		if holder == "" || len(others) == 0 {
			delete(ks.contested, login)
			continue
		}
		sig := holder + "|" + serving + "|" + strings.Join(others, ",")
		if ks.contested[login] == sig {
			continue
		}
		if ks.contested == nil {
			ks.contested = map[string]string{}
		}
		ks.contested[login] = sig
		ks.claimStats.Contested++
		if serving == "" {
			log.Printf("[keysync] login %q is contested: held by backend %q, which is not reachable, and also listed by %q; nobody serves it until the holder is back or an operator releases the claim", login, holder, others)
		} else {
			log.Printf("[keysync] login %q is contested: held and served by backend %q, also listed by %q, which are not served it", login, holder, others)
		}
	}
}

func (ks *KeyStore) syncedLocked(backendID string) bool {
	bk, ok := ks.backends[backendID]
	return ok && bk.synced
}

func (ks *KeyStore) newClaimLocked(backendID string) loginClaim {
	c := loginClaim{Backend: backendID}
	if bk, ok := ks.backends[backendID]; ok && bk.prioritySet {
		p := bk.priority
		c.Priority = &p
	}
	return c
}

func sameClaim(a, b loginClaim) bool {
	if a.Backend != b.Backend || (a.Priority == nil) != (b.Priority == nil) {
		return false
	}
	return a.Priority == nil || *a.Priority == *b.Priority
}

// loadClaims reads the persisted claims once per process.
//
// A missing file is an empty set: the first start, where the first backend to
// list a login becomes its holder. A file that cannot be read or parsed is
// never treated as fatal and never locks logins out: the copy written beside
// it on the last successful save (.bak) is used instead, and when that is
// unusable too the sentinel starts from an empty set, as on a first start. The
// unusable file is kept as .corrupt for the operator, and LoadError reports
// what happened.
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
	ks.claims = map[string]loginClaim{}
	path := ks.claimsFile()
	if path == "" {
		return
	}
	claims, err := readLoginClaims(path)
	if err == nil {
		ks.claims = claims
		return
	}
	if errors.Is(err, os.ErrNotExist) {
		log.Printf("[keysync] no login claims at %s yet: the first backend to list a login will hold it", path)
		return
	}
	// Keep the bad file out of the way of the next save, for the operator.
	if rerr := os.Rename(path, path+".corrupt"); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
		log.Printf("[keysync] login claims: could not set the unusable file aside: %v", rerr)
	}
	ks.claimsDirty = true
	if backup, berr := readLoginClaims(path + ".bak"); berr == nil {
		ks.claims = backup
		ks.claimsLoadErr = fmt.Sprintf("claims file unusable (%v); restored %d claim(s) from the last saved copy", err, len(backup))
		log.Printf("[keysync] WARNING login claims at %s are unusable (%v): restored %d claim(s) from %s.bak; the unusable file is kept as %s.corrupt", path, err, len(backup), path, path)
		return
	}
	ks.claimsLoadErr = fmt.Sprintf("claims file unusable (%v) and no usable saved copy; started with no claims", err)
	log.Printf("[keysync] WARNING login claims at %s are unusable (%v) and there is no usable %s.bak: starting with NO claims, so the first backend to list each login will hold it. The unusable file is kept as %s.corrupt", path, err, path, path)
}

// readLoginClaims parses a claims file, dropping entries that could not have
// been written by this code.
func readLoginClaims(path string) (map[string]loginClaim, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- fixed path under /etc/sshpiper (or a test temp dir)
	if err != nil {
		return nil, err
	}
	var doc loginClaimsFile
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}
	if doc.Version != loginClaimsFileVersion {
		return nil, fmt.Errorf("unsupported version %d", doc.Version)
	}
	out := make(map[string]loginClaim, len(doc.Claims))
	for login, c := range doc.Claims {
		if validSyncedUsername(login) && c.Backend != "" {
			out[login] = c
		}
	}
	return out, nil
}

// persistClaims writes the claims when they changed since the last successful
// write. A failure leaves them marked unsaved, so the next Apply (every key
// sync of every backend) retries. Caller holds ks.applyMu, which is what keeps
// two writers from interleaving.
func (ks *KeyStore) persistClaims() {
	ks.mu.Lock()
	path := ks.claimsFile()
	if !ks.claimsDirty || path == "" {
		ks.claimsDirty = false
		ks.mu.Unlock()
		return
	}
	raw, err := json.Marshal(loginClaimsFile{Version: loginClaimsFileVersion, Claims: ks.claims})
	ks.mu.Unlock()
	if err == nil {
		if err = writeFileDurably(path, raw); err == nil {
			// The copy a later start falls back on when path is unusable.
			err = writeFileDurably(path+".bak", raw)
		}
	}
	ks.mu.Lock()
	defer ks.mu.Unlock()
	if err != nil {
		ks.claimStats.WriteFailures++
		log.Printf("[keysync] login claims: save failed, will retry on the next key sync: %v", err)
		return
	}
	// ks.applyMu is held, so nothing changed the claims since raw was built.
	ks.claimsDirty = false
}

// writeFileDurably replaces path with data so that a reader, or a crash at any
// point, sees either the old content or the new: a uniquely named owner-only
// temp file in the same directory, fsync, rename, fsync of the directory.
func writeFileDurably(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 -- same directory as the sshpiper config
		return err
	}
	f, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*") // mode 0600
	if err != nil {
		return err
	}
	tmp := f.Name()
	fail := func(err error) error {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if _, err := f.Write(data); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	d, err := os.Open(dir) // #nosec G304 -- the claims file's own directory
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}

// ReleaseLoginClaims removes claims so that the next backend to list each
// login holds it. It is the operator's way out when a holder is gone for good.
// backendID selects every claim that backend holds, login one login; with
// both set, that login only if that backend holds it. At least one is
// required.
//
// Released logins are settled at once from what the backends list now, and
// the result is saved. The sshpiper routes are rewritten by the next key sync.
func (ks *KeyStore) ReleaseLoginClaims(backendID, login string) (int, error) {
	if backendID == "" && login == "" {
		return 0, errors.New("backend id or login is required")
	}
	ks.loadClaims()
	ks.applyMu.Lock()
	defer ks.applyMu.Unlock()
	ks.mu.Lock()
	released := 0
	for l, c := range ks.claims {
		if (backendID != "" && c.Backend != backendID) || (login != "" && l != login) {
			continue
		}
		delete(ks.claims, l)
		delete(ks.contested, l)
		released++
		log.Printf("[keysync] login %q released from backend %q by an operator", l, c.Backend)
	}
	if released > 0 {
		ks.claimsDirty = true
		ks.settleClaimsLocked(ks.listersLocked())
	}
	ks.mu.Unlock()
	ks.persistClaims()
	return released, nil
}

// LoginClaims reports the claims, optionally only those backendID holds.
func (ks *KeyStore) LoginClaims(backendID string) LoginClaimSnapshot {
	ks.loadClaims()
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	listers := ks.listersLocked()
	snap := LoginClaimSnapshot{
		Claims:    []LoginClaimInfo{},
		Unsaved:   ks.claimsDirty,
		LoadError: ks.claimsLoadErr,
		Stats:     ks.claimStats,
	}
	for login, c := range ks.claims {
		if backendID != "" && c.Backend != backendID {
			continue
		}
		info := LoginClaimInfo{Login: login, BackendID: c.Backend, State: LoginClaimHolderUnreachable}
		for _, id := range listers[login] {
			if id == c.Backend {
				info.State = LoginClaimServing
			} else {
				info.Contenders = append(info.Contenders, id)
			}
		}
		snap.Claims = append(snap.Claims, info)
	}
	sort.Slice(snap.Claims, func(i, j int) bool { return snap.Claims[i].Login < snap.Claims[j].Login })
	return snap
}

// renderLoginClaimMetrics is the Prometheus exposition of the claim counters.
func renderLoginClaimMetrics(s LoginClaimStats, unsaved bool) string {
	u := 0
	if unsaved {
		u = 1
	}
	return fmt.Sprintf("# HELP sentinel_ssh_login_contested_total Times a login was found listed by a backend other than its holder.\n# TYPE sentinel_ssh_login_contested_total counter\nsentinel_ssh_login_contested_total %d\n"+
		"# HELP sentinel_ssh_login_holder_changes_total Times a login passed from one backend to another.\n# TYPE sentinel_ssh_login_holder_changes_total counter\nsentinel_ssh_login_holder_changes_total %d\n"+
		"# HELP sentinel_ssh_login_claims_write_failures_total Failed writes of the login claims file.\n# TYPE sentinel_ssh_login_claims_write_failures_total counter\nsentinel_ssh_login_claims_write_failures_total %d\n"+
		"# HELP sentinel_ssh_login_claims_unsaved 1 while the login claims in memory are newer than the file.\n# TYPE sentinel_ssh_login_claims_unsaved gauge\nsentinel_ssh_login_claims_unsaved %d\n",
		s.Contested, s.HolderChanges, s.WriteFailures, u)
}
