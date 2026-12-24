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
	"time"

	"github.com/footprintai/containarium/internal/gateway"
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
//  3. A claim is released only when its holder has completed
//     loginClaimReleaseSyncs consecutive successful syncs that do not list
//     the login, the first and the last at least loginClaimReleaseAge apart
//     (the box moved or was deleted), or when an operator releases it
//     (ReleaseLoginClaims). One answer without the login is not enough: a
//     backend can answer 200 without a login it still serves. Listing the
//     login again cancels the count; a failed sync neither counts nor
//     cancels. The count is kept in memory, so a sentinel restart starts it
//     again and can only delay a release. Until the release nobody serves
//     the login. After it the next backend to list the login holds it; when
//     several already do, the lowest id.
//  4. When a more trusted backend takes a login, the backend it took it from
//     is remembered and gets the login back when the more trusted one
//     releases it.
//
// A start without any stored claim (the first start with this code, or both
// claim files unusable) has nothing to tell which of two equally trusted
// backends served a login before. For loginClaimSettleWindow after such a
// start the claims are provisional: among equally trusted backends the lowest
// id that lists a login holds it, whichever connected first, which is the rule
// that was in force before claims existed. Nothing is saved until the window
// ends; then the claims are fixed and saved.
//
// The cost of rule 2 is availability: a holder that is gone for good keeps its
// logins unserved until an operator releases them.

const (
	// loginClaimReleaseSyncs and loginClaimReleaseAge bound a release (rule
	// 3). Three syncs: a backend's inventory can miss a box for one answer,
	// or two in a row around a daemon restart, without the box being gone.
	// Five minutes: key syncs are 2 minutes apart by default, but a backend
	// can also trigger syncs itself, seconds apart, so the count alone does
	// not bound time. With the defaults a box move completes five to eight
	// minutes after the old backend first answers without the box: its third
	// sync comes four minutes after the first, and the release is decided on
	// the first key sync of any backend after the five minutes.
	loginClaimReleaseSyncs = 3
	loginClaimReleaseAge   = 5 * time.Minute

	// loginClaimSettleWindow is how long claims stay provisional after a
	// start without any. Ten minutes is five default key-sync intervals: it
	// covers a tunnel backend's reconnect and the fast-retry burst of a
	// first sync that failed, with margin. A backend that first syncs later
	// than that is treated as any later lister.
	loginClaimSettleWindow = 10 * time.Minute
)

// claimOmission counts a holder's consecutive successful syncs without a
// login it holds.
type claimOmission struct {
	backend string
	syncs   int
	since   time.Time
}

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
	// Previous is the less trusted backend this holder took the login from
	// (rule 4). It gets the login back when this holder releases it.
	Previous *loginClaimRef `json:"previous,omitempty"`
}

// loginClaimRef names a backend and the rank it had.
type loginClaimRef struct {
	Backend  string `json:"backend"`
	Priority *int   `json:"priority,omitempty"`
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
	// LoginClaimReleasePending: the holder is connected and its last sync did
	// not list the login. Nobody serves it; the claim is released once the
	// holder has omitted it often and long enough (rule 3).
	LoginClaimReleasePending LoginClaimState = "release_pending"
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
	LoadError string `json:"load_error,omitempty"`
	// Settling is true during the settling window of a start without claims:
	// the claims are provisional and not saved yet.
	Settling bool            `json:"settling"`
	Stats    LoginClaimStats `json:"stats"`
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

// clockLocked is the store's clock.
func (ks *KeyStore) clockLocked() time.Time {
	if ks.now != nil {
		return ks.now()
	}
	return time.Now()
}

// settlingLocked reports whether the settling window of a start without
// claims is still open.
func (ks *KeyStore) settlingLocked() bool {
	return !ks.settleUntil.IsZero() && ks.clockLocked().Before(ks.settleUntil)
}

// noteSyncLocked records a successful sync of bk: its users, and for every
// login bk holds whether this answer listed it (rule 3). Caller holds ks.mu
// for writing and has loaded the claims.
func (ks *KeyStore) noteSyncLocked(bk *backendKeys, users []gateway.UserKeys) {
	bk.users = users
	bk.synced = true
	listed := make(map[string]bool, len(users))
	for _, u := range users {
		listed[u.Username] = true
	}
	for login, c := range ks.claims {
		if c.Backend != bk.backendID {
			continue
		}
		if listed[login] {
			delete(ks.omitted, login)
			continue
		}
		o := ks.omitted[login]
		if o.backend != bk.backendID {
			o = claimOmission{backend: bk.backendID, since: ks.clockLocked()}
		}
		o.syncs++
		if ks.omitted == nil {
			ks.omitted = map[string]claimOmission{}
		}
		ks.omitted[login] = o
	}
}

// releasedLocked reports whether c's holder has given the login up (rule 3).
// A holder that is absent or has not synced never has.
func (ks *KeyStore) releasedLocked(login string, c loginClaim) bool {
	o, ok := ks.omitted[login]
	if !ok || o.backend != c.Backend || !ks.syncedLocked(c.Backend) {
		return false
	}
	return o.syncs >= loginClaimReleaseSyncs && ks.clockLocked().Sub(o.since) >= loginClaimReleaseAge
}

// decideLocked applies the rules at the top of this file to one login.
// listers are the backends that list it now. serving is the backend that
// serves it ("" when nobody does); claim is the claim after this decision and
// held whether there is one. It only reads; settleClaimsLocked stores the
// outcome. Caller holds ks.mu.
func (ks *KeyStore) decideLocked(login string, listers []string) (serving string, claim loginClaim, held bool) {
	best := ks.bestListerLocked(listers)
	c, held := ks.claims[login]
	if held && ks.provisional[login] && ks.settlingLocked() {
		// Provisional: decided again from who lists the login now.
		held = false
	}
	if held && !slices.Contains(listers, c.Backend) && ks.releasedLocked(login, c) {
		if c.Previous != nil {
			c = loginClaim{Backend: c.Previous.Backend, Priority: c.Previous.Priority}
		} else {
			held = false
		}
	}
	if !held {
		if best == "" {
			return "", loginClaim{}, false
		}
		return best, ks.newClaimLocked(best), true
	}
	if best != "" && ks.rankLocked(best) < ks.heldRankLocked(c) {
		taken := ks.newClaimLocked(best)
		taken.Previous = &loginClaimRef{Backend: c.Backend, Priority: c.Priority}
		if live := ks.newClaimLocked(c.Backend); live.Priority != nil {
			taken.Previous.Priority = live.Priority
		}
		return best, taken, true
	}
	if live := ks.newClaimLocked(c.Backend); live.Priority != nil {
		c.Priority = live.Priority // keep the stored rank current
	}
	if slices.Contains(listers, c.Backend) {
		return c.Backend, c, true
	}
	return "", c, true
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

	settling := ks.settlingLocked()
	if !settling && !ks.settleUntil.IsZero() {
		// The settling window has ended: what is held now is fixed.
		ks.settleUntil = time.Time{}
		ks.provisional = nil
		ks.claimsDirty = true
		log.Printf("[keysync] login claims settled after a start without any: %d login(s) are now bound to their backend", len(ks.claims))
	}

	for _, login := range logins {
		ls := listers[login]
		prev, had := ks.claims[login]
		serving, next, held := ks.decideLocked(login, ls)
		holder := next.Backend

		switch {
		case !held:
			// The holder gave the login up and nobody else lists it, or a
			// provisional claim lost its only lister.
			delete(ks.claims, login)
			delete(ks.omitted, login)
			delete(ks.provisional, login)
			ks.claimsDirty = true
			if !settling {
				log.Printf("[keysync] login %q released: backend %q no longer lists it", login, prev.Backend)
			}
		case !had:
			ks.claims[login] = next
			ks.claimsDirty = true
			ks.markProvisionalLocked(login, settling)
		case holder != prev.Backend:
			why := "the previous holder no longer lists it"
			switch {
			case settling && ks.provisional[login]:
				why = "claims are still settling after a start without any; lowest id among equals"
			case next.Previous != nil && next.Previous.Backend == prev.Backend:
				why = "the new holder is more trusted"
			case prev.Previous != nil && prev.Previous.Backend == holder:
				why = "the more trusted holder no longer lists it; back to the backend it was taken from"
			}
			ks.claims[login] = next
			delete(ks.omitted, login)
			ks.claimsDirty = true
			ks.markProvisionalLocked(login, settling)
			ks.claimStats.HolderChanges++
			log.Printf("[keysync] login %q changed holder: backend %q -> backend %q (%s)", login, prev.Backend, holder, why)
		case !sameClaim(prev, next):
			ks.claims[login] = next
			ks.claimsDirty = true
		}
		if !held {
			delete(ks.contested, login)
			continue
		}

		// Contested: a backend other than the holder lists the login. Logged
		// once per change of who is involved, not on every sync.
		var others []string
		for _, id := range ls {
			if id != holder {
				others = append(others, id)
			}
		}
		if len(others) == 0 {
			delete(ks.contested, login)
			continue
		}
		pending := serving == "" && ks.syncedLocked(holder)
		sig := fmt.Sprintf("%s|%s|%v|%s", holder, serving, pending, strings.Join(others, ","))
		if ks.contested[login] == sig {
			continue
		}
		if ks.contested == nil {
			ks.contested = map[string]string{}
		}
		ks.contested[login] = sig
		ks.claimStats.Contested++
		switch {
		case serving != "":
			log.Printf("[keysync] login %q is contested: held and served by backend %q, also listed by %q, which are not served it", login, holder, others)
		case pending:
			log.Printf("[keysync] login %q is contested: held by backend %q, whose last sync did not list it, and listed by %q; nobody serves it until the holder lists it again or has omitted it on %d syncs over %s", login, holder, others, loginClaimReleaseSyncs, loginClaimReleaseAge)
		default:
			log.Printf("[keysync] login %q is contested: held by backend %q, which is not reachable, and also listed by %q; nobody serves it until the holder is back or an operator releases the claim", login, holder, others)
		}
	}
}

// markProvisionalLocked marks a claim made during the settling window.
func (ks *KeyStore) markProvisionalLocked(login string, settling bool) {
	if !settling {
		delete(ks.provisional, login)
		return
	}
	if ks.provisional == nil {
		ks.provisional = map[string]bool{}
	}
	ks.provisional[login] = true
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
	if (a.Previous == nil) != (b.Previous == nil) {
		return false
	}
	if a.Previous != nil && !sameRef(*a.Previous, *b.Previous) {
		return false
	}
	return sameRef(loginClaimRef{a.Backend, a.Priority}, loginClaimRef{b.Backend, b.Priority})
}

func sameRef(a, b loginClaimRef) bool {
	if a.Backend != b.Backend || (a.Priority == nil) != (b.Priority == nil) {
		return false
	}
	return a.Priority == nil || *a.Priority == *b.Priority
}

// loadClaims reads the persisted claims once per process.
//
// A missing file is an empty set: the first start. A file that cannot be read
// or parsed is never treated as fatal and never locks logins out: the copy
// written beside it on the last successful save (.bak) is used instead, and
// when that is unusable too the sentinel starts from an empty set. The
// unusable file is kept as .corrupt for the operator, and LoadError reports
// what happened. A start that ends up with no claim at all opens the settling
// window (see the top of this file).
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
	defer func() {
		if len(ks.claims) == 0 && ks.settleWindow > 0 {
			ks.settleUntil = ks.clockLocked().Add(ks.settleWindow)
			log.Printf("[keysync] no login claims to start from: for %s the lowest id among equally trusted backends that list a login holds it; after that the claims are fixed", ks.settleWindow)
		}
	}()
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
		log.Printf("[keysync] no login claims at %s yet", path)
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
	log.Printf("[keysync] WARNING login claims at %s are unusable (%v) and there is no usable %s.bak: starting with NO claims, as on a first start. The unusable file is kept as %s.corrupt", path, err, path, path)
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
	if ks.settlingLocked() && path != "" {
		// Provisional claims are not saved: a restart inside the window must
		// settle again, not find them fixed.
		ks.mu.Unlock()
		return
	}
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
// Released logins are settled at once from what the backends list now, the
// result is saved and the sshpiper routes are rewritten in the same step, so
// the routes and BackendForLogin keep agreeing. routesErr is a failure to
// write the routes; the release itself stands.
func (ks *KeyStore) ReleaseLoginClaims(backendID, login string) (released int, routesErr, err error) {
	if backendID == "" && login == "" {
		return 0, nil, errors.New("backend id or login is required")
	}
	ks.loadClaims()
	ks.applyMu.Lock()
	defer ks.applyMu.Unlock()
	ks.mu.Lock()
	for l, c := range ks.claims {
		if (backendID != "" && c.Backend != backendID) || (login != "" && l != login) {
			continue
		}
		delete(ks.claims, l)
		delete(ks.contested, l)
		delete(ks.omitted, l)
		delete(ks.provisional, l)
		released++
		log.Printf("[keysync] login %q released from backend %q by an operator", l, c.Backend)
	}
	if released > 0 {
		ks.claimsDirty = true
	}
	ks.mu.Unlock()
	if released == 0 {
		return 0, nil, nil
	}
	if aerr := ks.applyLocked(); aerr != nil && !errors.Is(aerr, errNoUsers) {
		routesErr = aerr
	}
	return released, routesErr, nil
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
		Settling:  ks.settlingLocked(),
		Stats:     ks.claimStats,
	}
	for login, c := range ks.claims {
		if backendID != "" && c.Backend != backendID {
			continue
		}
		info := LoginClaimInfo{Login: login, BackendID: c.Backend, State: LoginClaimHolderUnreachable}
		if ks.syncedLocked(c.Backend) {
			info.State = LoginClaimReleasePending
		}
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
