package sentinel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/gateway"
)

// mustNotRoute fails if login is routed anywhere.
func mustNotRoute(t *testing.T, ks *KeyStore, routes map[string]string, login string) {
	t.Helper()
	if got, ok := routes[login]; ok {
		t.Errorf("%s is routed to %q, want no route", login, got)
	}
	if got, ok := ks.BackendForLogin(login); ok {
		t.Errorf("BackendForLogin(%s) = %q, want none", login, got)
	}
}

// After a restart the backends sync one by one. An equally trusted backend
// that syncs before the stored holder must not take the holder's login.
func TestLoginClaim_RestartWithAnotherBackendSyncingFirst(t *testing.T) {
	claims := filepath.Join(t.TempDir(), "claims.json")
	ks := ownerStore(t, claims)
	seed(ks, "b-holder", 10, "alice")
	mustRoute(t, ks, apply(ks), "alice", "b-holder")
	seed(ks, "a-other", 10, "alice", "bob")
	mustRoute(t, ks, apply(ks), "alice", "b-holder")

	restarted := ownerStore(t, claims)
	seed(restarted, "a-other", 10, "alice", "bob") // the holder has not synced yet
	routes := apply(restarted)
	mustNotRoute(t, restarted, routes, "alice")
	mustRoute(t, restarted, routes, "bob", "a-other")

	seed(restarted, "b-holder", 10, "alice")
	mustRoute(t, restarted, apply(restarted), "alice", "b-holder")
}

// A tunnel drop removes the holder from the key store. The login stays the
// holder's: nobody of equal trust serves it meanwhile, and the holder serves
// it again when it is back.
func TestLoginClaim_HolderKeepsLoginAcrossADisconnect(t *testing.T) {
	ks := ownerStore(t, filepath.Join(t.TempDir(), "claims.json"))
	seed(ks, "b-holder", 10, "alice")
	apply(ks)
	seed(ks, "a-other", 10, "alice", "bob")
	mustRoute(t, ks, apply(ks), "alice", "b-holder")

	ks.RemoveBackend("b-holder")
	mustNotRoute(t, ks, apply(ks), "alice")

	seed(ks, "b-holder", 10, "alice")
	mustRoute(t, ks, apply(ks), "alice", "b-holder")
}

// A holder that reconnected but has not completed a sync yet keeps its login,
// and so does one whose sync fails.
func TestLoginClaim_HolderThatHasNotSyncedYetKeepsLogin(t *testing.T) {
	claims := filepath.Join(t.TempDir(), "claims.json")
	ks := ownerStore(t, claims)
	seed(ks, "b-holder", 10, "alice")
	apply(ks)

	restarted := ownerStore(t, claims)
	restarted.SetBackendPriority("b-holder", 10) // connected, first sync still running
	seed(restarted, "a-other", 10, "alice")
	mustNotRoute(t, restarted, apply(restarted), "alice")

	// A failed sync creates or keeps the entry without marking it synced.
	restarted.mu.Lock()
	restarted.ensureBackendLocked("b-holder", "10.0.0.9").lastErr = errors.New("connection refused")
	restarted.mu.Unlock()
	mustNotRoute(t, restarted, apply(restarted), "alice")
}

// The holder's trust rank is stored with the claim, so a holder that is not
// connected is still compared correctly: an equal backend does not take the
// login, a more trusted one does.
func TestLoginClaim_AbsentHolderIsRankedByItsStoredPriority(t *testing.T) {
	claims := filepath.Join(t.TempDir(), "claims.json")
	ks := ownerStore(t, claims)
	seed(ks, "tunnel-b", 10, "alice")
	apply(ks)

	restarted := ownerStore(t, claims)
	seed(restarted, "tunnel-a", 10, "alice")
	mustNotRoute(t, restarted, apply(restarted), "alice")
	seed(restarted, "gcp", 0, "alice")
	mustRoute(t, restarted, apply(restarted), "alice", "gcp")
}

// One successful sync that omits a login does not hand it to a contender, and
// listing it again cancels the count.
func TestLoginClaim_OneOmissionDoesNotRelease(t *testing.T) {
	ks := ownerStore(t, filepath.Join(t.TempDir(), "claims.json"))
	seed(ks, "b-holder", 10, "alice")
	apply(ks)
	seed(ks, "a-other", 10, "alice")
	apply(ks)
	seed(ks, "b-holder", 10) // one answer without alice
	mustNotRoute(t, ks, apply(ks), "alice")
	if c := ks.LoginClaims("").Claims[0]; c.State != LoginClaimReleasePending {
		t.Errorf("state = %q, want %q", c.State, LoginClaimReleasePending)
	}
	advance(ks, time.Hour)
	seed(ks, "b-holder", 10, "alice") // listed again: the count starts over
	mustRoute(t, ks, apply(ks), "alice", "b-holder")
	seed(ks, "b-holder", 10)
	seed(ks, "b-holder", 10)
	advance(ks, time.Hour)
	mustNotRoute(t, ks, apply(ks), "alice") // two omissions since, however long ago
}

// A release needs loginClaimReleaseSyncs consecutive successful syncs without
// the login AND loginClaimReleaseAge between the first and the decision. A
// failed sync neither counts nor cancels. A box move then completes.
func TestLoginClaim_ReleaseThreshold(t *testing.T) {
	ks := ownerStore(t, filepath.Join(t.TempDir(), "claims.json"))
	seed(ks, "b-old", 10, "alice")
	apply(ks)
	seed(ks, "c-new", 10, "alice") // the box now exists on both
	mustRoute(t, ks, apply(ks), "alice", "b-old")

	// Enough syncs, seconds apart (a backend can trigger syncs itself).
	for i := 0; i < loginClaimReleaseSyncs+2; i++ {
		seed(ks, "b-old", 10)
		advance(ks, time.Second)
	}
	mustNotRoute(t, ks, apply(ks), "alice")

	// A failed sync in between changes nothing.
	ks.mu.Lock()
	ks.ensureBackendLocked("b-old", "10.0.0.b-old").lastErr = errors.New("connection refused")
	ks.mu.Unlock()
	mustNotRoute(t, ks, apply(ks), "alice")

	// Long enough as well: released, the move completes.
	advance(ks, loginClaimReleaseAge)
	mustRoute(t, ks, apply(ks), "alice", "c-new")

	// Long enough but too few syncs does not release either.
	seed(ks, "c-new", 10)
	seed(ks, "b-old", 10, "alice")
	advance(ks, 24*time.Hour)
	mustNotRoute(t, ks, apply(ks), "alice")

	// Released with no other lister: the claim is dropped, not kept.
	seed(ks, "b-old", 10)
	omitUntilReleased(ks, "c-new", 10)
	apply(ks)
	if n := len(ks.LoginClaims("").Claims); n != 0 {
		t.Errorf("%d claim(s) left after every backend stopped listing the login, want 0", n)
	}
}

// The pending count is not stored: a restart starts it again, so a restart can
// delay a release and never bring it forward.
func TestLoginClaim_RestartResetsThePendingRelease(t *testing.T) {
	claims := filepath.Join(t.TempDir(), "claims.json")
	ks := ownerStore(t, claims)
	seed(ks, "b-holder", 10, "alice")
	apply(ks)
	seed(ks, "b-holder", 10)
	seed(ks, "b-holder", 10)
	advance(ks, time.Hour)
	apply(ks)

	restarted := ownerStore(t, claims)
	seed(restarted, "a-other", 10, "alice")
	seed(restarted, "b-holder", 10) // the third omission overall, the first since the restart
	advance(restarted, time.Hour)
	mustNotRoute(t, restarted, apply(restarted), "alice")
	seed(restarted, "b-holder", 10)
	seed(restarted, "b-holder", 10)
	mustRoute(t, restarted, apply(restarted), "alice", "a-other")
}

// A disconnect cancels the count too: the holder's syncs before it do not add
// to those after it.
func TestLoginClaim_DisconnectResetsThePendingRelease(t *testing.T) {
	ks := ownerStore(t, filepath.Join(t.TempDir(), "claims.json"))
	seed(ks, "b-holder", 10, "alice")
	apply(ks)
	seed(ks, "a-other", 10, "alice")
	seed(ks, "b-holder", 10)
	seed(ks, "b-holder", 10)
	advance(ks, time.Hour)
	ks.RemoveBackend("b-holder")
	seed(ks, "b-holder", 10)
	mustNotRoute(t, ks, apply(ks), "alice")
}

// On a start without any claim, ties between equally trusted backends go to
// the lowest id for the settling window, whichever backend synced first, and
// nothing is saved until the window ends. After it the claims are fixed.
func TestLoginClaim_SettlingWindowOnAStartWithoutClaims(t *testing.T) {
	claims := filepath.Join(t.TempDir(), "claims.json")
	ks := ownerStore(t, claims)
	ks.settleWindow = NewKeyStore().settleWindow // the production window
	if ks.settleWindow != loginClaimSettleWindow || loginClaimSettleWindow <= 0 {
		t.Fatalf("a new key store has a settling window of %s, want %s", ks.settleWindow, loginClaimSettleWindow)
	}
	seed(ks, "tunnel-z", 10, "alice", "zed")
	mustRoute(t, ks, apply(ks), "alice", "tunnel-z") // the first to sync serves meanwhile
	if !ks.LoginClaims("").Settling {
		t.Error("snapshot does not report the settling window")
	}
	advance(ks, loginClaimSettleWindow-time.Second)
	seed(ks, "tunnel-a", 10, "alice")
	routes := apply(ks)
	mustRoute(t, ks, routes, "alice", "tunnel-a") // lowest id, as before claims existed
	mustRoute(t, ks, routes, "zed", "tunnel-z")
	if _, err := os.Stat(claims); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("claims were saved inside the settling window (stat: %v)", err)
	}

	advance(ks, time.Second)
	apply(ks)
	if got, err := readLoginClaims(claims); err != nil || got["alice"].Backend != "tunnel-a" || got["zed"].Backend != "tunnel-z" {
		t.Errorf("claims after the window = %v, %v", got, err)
	}
	if ks.LoginClaims("").Settling {
		t.Error("still settling after the window")
	}
	seed(ks, "tunnel-0", 10, "alice") // a lower id after the window is a later lister
	mustRoute(t, ks, apply(ks), "alice", "tunnel-a")
}

// A start that finds claims has no settling window: they are fixed at once.
func TestLoginClaim_NoSettlingWindowWhenClaimsExist(t *testing.T) {
	claims := filepath.Join(t.TempDir(), "claims.json")
	ks := ownerStore(t, claims)
	seed(ks, "tunnel-z", 10, "alice")
	apply(ks)

	restarted := ownerStore(t, claims)
	restarted.settleWindow = loginClaimSettleWindow
	seed(restarted, "tunnel-a", 10, "alice", "bob")
	routes := apply(restarted)
	mustNotRoute(t, restarted, routes, "alice")
	mustRoute(t, restarted, routes, "bob", "tunnel-a")
	if restarted.LoginClaims("").Settling {
		t.Error("settling although claims were loaded")
	}
}

// When a more trusted backend takes a login and later gives it up, the backend
// it was taken from gets it back, not the lowest id that lists it.
func TestLoginClaim_BackToThePreviousHolderAfterATakeover(t *testing.T) {
	claims := filepath.Join(t.TempDir(), "claims.json")
	ks := ownerStore(t, claims)
	seed(ks, "tunnel-holder", 10, "alice")
	apply(ks)
	seed(ks, "tunnel-a", 10, "alice")
	seed(ks, "gcp", 0, "alice")
	mustRoute(t, ks, apply(ks), "alice", "gcp")

	restarted := ownerStore(t, claims) // the previous holder is stored
	seed(restarted, "tunnel-holder", 10, "alice")
	seed(restarted, "tunnel-a", 10, "alice")
	omitUntilReleased(restarted, "gcp", 0)
	mustRoute(t, restarted, apply(restarted), "alice", "tunnel-holder")
}

// BackendForLogin reads the stored claims itself: after a restart it answers
// with the holder before any Apply has run.
func TestLoginClaim_BackendForLoginLoadsTheClaims(t *testing.T) {
	claims := filepath.Join(t.TempDir(), "claims.json")
	ks := ownerStore(t, claims)
	seed(ks, "b-holder", 10, "alice")
	apply(ks)

	restarted := ownerStore(t, claims)
	restarted.mu.Lock()
	for _, id := range []string{"a-other", "b-holder"} {
		restarted.backends[id] = &backendKeys{backendID: id, priority: 10, prioritySet: true, synced: true,
			users: []gateway.UserKeys{{Username: "alice"}}}
	}
	restarted.mu.Unlock()
	if got, ok := restarted.BackendForLogin("alice"); !ok || got != "b-holder" {
		t.Errorf("BackendForLogin(alice) before any Apply = %q, %v, want the stored holder b-holder", got, ok)
	}
}

// recordRoutes replaces the writing of the sshpiper files and returns what the
// last write was given, as login -> backend.
func recordRoutes(ks *KeyStore) func() map[string]string {
	var mu sync.Mutex
	last := map[string]string{}
	ks.mu.Lock()
	ks.writeRoutes = func(routes []userRoute) error {
		mu.Lock()
		defer mu.Unlock()
		last = map[string]string{}
		for _, r := range routes {
			last[r.username] = r.backendID
		}
		return nil
	}
	ks.mu.Unlock()
	return func() map[string]string {
		mu.Lock()
		defer mu.Unlock()
		return last
	}
}

// The first equally trusted backend to list a login holds it, also when the
// login did not exist anywhere before.
func TestLoginClaim_FirstListerHolds(t *testing.T) {
	ks := ownerStore(t, filepath.Join(t.TempDir(), "claims.json"))
	seed(ks, "z-first", 10, "alice")
	mustRoute(t, ks, apply(ks), "alice", "z-first")
	seed(ks, "a-second", 10, "alice")
	mustRoute(t, ks, apply(ks), "alice", "z-first")
}

// An operator releases the claims of a holder that is gone for good; the next
// lister then holds the login, at once and across a restart.
func TestLoginClaim_OperatorRelease(t *testing.T) {
	claims := filepath.Join(t.TempDir(), "claims.json")
	ks := ownerStore(t, claims)
	seed(ks, "b-gone", 10, "alice", "carol")
	apply(ks)
	seed(ks, "a-other", 10, "alice")
	apply(ks)
	written := recordRoutes(ks)
	if err := ks.Apply(); err != nil { // the real Apply, up to the file writes
		t.Fatal(err)
	}
	if got := written(); len(got) != 2 || got["alice"] != "b-gone" || got["carol"] != "b-gone" {
		t.Fatalf("routes written by Apply = %v, want alice and carol on b-gone", got)
	}

	if _, _, err := ks.ReleaseLoginClaims("", ""); err == nil {
		t.Error("a release naming neither a backend nor a login must be refused")
	}
	if n, _, _ := ks.ReleaseLoginClaims("a-other", "alice"); n != 0 {
		t.Errorf("released %d claim(s) of a backend that does not hold the login, want 0", n)
	}
	// The holder is still connected and a lower id lists the login: the
	// release moves it, and the routes must move in the same step.
	n, routesErr, err := ks.ReleaseLoginClaims("b-gone", "")
	if err != nil || routesErr != nil || n != 2 {
		t.Fatalf("ReleaseLoginClaims(b-gone) = %d, %v, %v, want 2, nil, nil", n, routesErr, err)
	}
	if got, ok := ks.BackendForLogin("alice"); !ok || got != "a-other" {
		t.Errorf("after the release BackendForLogin(alice) = %q, %v, want a-other", got, ok)
	}
	if got := written(); got["alice"] != "a-other" || got["carol"] != "b-gone" {
		t.Errorf("routes right after the release = %v, want alice on a-other (as BackendForLogin says) and carol on b-gone", got)
	}
	ks.RemoveBackend("b-gone")
	mustRoute(t, ks, apply(ks), "alice", "a-other")

	restarted := ownerStore(t, claims)
	snap := restarted.LoginClaims("")
	if len(snap.Claims) != 2 || snap.Claims[0].Login != "alice" || snap.Claims[0].BackendID != "a-other" || snap.Claims[1].BackendID != "b-gone" {
		t.Errorf("claims after restart = %+v, want alice held by a-other and carol by b-gone", snap.Claims)
	}
}

// The snapshot tells a served login from one whose holder is unreachable and
// names the backends that are refused it.
func TestLoginClaim_SnapshotStates(t *testing.T) {
	ks := ownerStore(t, filepath.Join(t.TempDir(), "claims.json"))
	seed(ks, "b-holder", 10, "alice", "bob")
	apply(ks)
	seed(ks, "a-other", 10, "alice")
	apply(ks)
	got := ks.LoginClaims("")
	want := []LoginClaimInfo{
		{Login: "alice", BackendID: "b-holder", State: LoginClaimServing, Contenders: []string{"a-other"}},
		{Login: "bob", BackendID: "b-holder", State: LoginClaimServing},
	}
	if !reflect.DeepEqual(got.Claims, want) {
		t.Errorf("claims = %+v, want %+v", got.Claims, want)
	}
	ks.RemoveBackend("b-holder")
	apply(ks)
	for _, c := range ks.LoginClaims("b-holder").Claims {
		if c.State != LoginClaimHolderUnreachable {
			t.Errorf("%s state = %q, want %q", c.Login, c.State, LoginClaimHolderUnreachable)
		}
	}
	if n := len(ks.LoginClaims("a-other").Claims); n != 0 {
		t.Errorf("filter by a backend that holds nothing returned %d claim(s)", n)
	}
}

// The claims file is owner-only, versioned, has a saved copy beside it and
// leaves no temp file behind.
func TestLoginClaim_FileShape(t *testing.T) {
	dir := t.TempDir()
	claims := filepath.Join(dir, "claims.json")
	ks := ownerStore(t, claims)
	seed(ks, "b-one", 10, "alice", "bob")
	apply(ks)
	omitUntilReleased(ks, "b-one", 10, "alice")
	apply(ks)
	for _, p := range []string{claims, claims + ".bak"} {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if got := string(raw); got != `{"version":1,"claims":{"alice":{"backend":"b-one","priority":10}}}` {
			t.Errorf("%s = %s", filepath.Base(p), got)
		}
		if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %v, want 0600", filepath.Base(p), fi.Mode().Perm())
		}
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 2 {
		t.Errorf("claims dir holds %d entries, want the file and its saved copy only", len(entries))
	}
}

// An unusable claims file falls back on the saved copy, so the holder is kept.
func TestLoginClaim_CorruptFileRestoresFromSavedCopy(t *testing.T) {
	claims := filepath.Join(t.TempDir(), "claims.json")
	ks := ownerStore(t, claims)
	seed(ks, "b-holder", 10, "alice")
	apply(ks)
	for _, bad := range []string{"{not json", `{"version":99,"claims":{}}`, ""} {
		if err := os.WriteFile(claims, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		restarted := ownerStore(t, claims)
		seed(restarted, "a-other", 10, "alice")
		mustNotRoute(t, restarted, apply(restarted), "alice")
		seed(restarted, "b-holder", 10, "alice")
		mustRoute(t, restarted, apply(restarted), "alice", "b-holder")
		if restarted.LoginClaims("").LoadError == "" {
			t.Errorf("content %q: LoadError is empty, want the reason", bad)
		}
		if raw, _ := os.ReadFile(claims + ".corrupt"); string(raw) != bad {
			t.Errorf("content %q: the unusable file was not kept as .corrupt (got %q)", bad, raw)
		}
		// The next save rewrote a good file.
		if _, err := readLoginClaims(claims); err != nil {
			t.Errorf("content %q: claims file still unusable after a save: %v", bad, err)
		}
	}
}

// With the file and its saved copy both unusable the sentinel starts with no
// claims, as on a first start. No login is locked out.
func TestLoginClaim_CorruptFileAndCopyStartEmptyAndStillRoute(t *testing.T) {
	claims := filepath.Join(t.TempDir(), "claims.json")
	for _, p := range []string{claims, claims + ".bak"} {
		if err := os.WriteFile(p, []byte("{not json"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ks := ownerStore(t, claims)
	seed(ks, "b-one", 10, "alice", "bob")
	seed(ks, "a-two", 10, "alice")
	routes := apply(ks)
	mustRoute(t, ks, routes, "alice", "a-two")
	mustRoute(t, ks, routes, "bob", "b-one")
	if ks.LoginClaims("").LoadError == "" {
		t.Error("LoadError is empty, want the reason")
	}
}

// A failed save is retried by the next Apply even when no claim changed.
func TestLoginClaim_FailedSaveIsRetried(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ks := ownerStore(t, filepath.Join(blocker, "claims.json")) // cannot be created
	seed(ks, "b-one", 10, "alice")
	mustRoute(t, ks, apply(ks), "alice", "b-one") // routing does not wait for the file
	if snap := ks.LoginClaims(""); !snap.Unsaved || snap.Stats.WriteFailures != 1 {
		t.Fatalf("after a failed save: unsaved=%v failures=%d, want true, 1", snap.Unsaved, snap.Stats.WriteFailures)
	}
	good := filepath.Join(dir, "claims.json")
	ks.mu.Lock()
	ks.claimsPath = good
	ks.mu.Unlock()
	apply(ks) // nothing about the claims changed
	if got, err := readLoginClaims(good); err != nil || got["alice"].Backend != "b-one" {
		t.Errorf("claims after the retry = %v, %v, want alice held by b-one", got, err)
	}
	if ks.LoginClaims("").Unsaved {
		t.Error("still marked unsaved after a successful save")
	}
}

// Apply itself saves pending claims before it gives up on an empty route
// table, and holds the lock that serializes claim writers.
func TestLoginClaim_ApplySavesClaimsAndSerializes(t *testing.T) {
	claims := filepath.Join(t.TempDir(), "claims.json")
	ks := ownerStore(t, claims)
	seed(ks, "b-holder", 10, "alice")
	apply(ks)
	if err := os.Remove(claims); err != nil {
		t.Fatal(err)
	}
	ks.RemoveBackend("b-holder") // nothing is routed now
	ks.mu.Lock()
	ks.claimsDirty = true
	ks.mu.Unlock()

	ks.applyMu.Lock()
	done := make(chan error, 1)
	go func() { done <- ks.Apply() }()
	select {
	case err := <-done:
		t.Fatalf("Apply returned (%v) while another claim writer held the lock", err)
	case <-time.After(100 * time.Millisecond):
	}
	ks.applyMu.Unlock()
	if err := <-done; err == nil || !strings.Contains(err.Error(), "no users") {
		t.Fatalf("Apply = %v, want the no-users error (it must not reach the sshpiper files)", err)
	}
	if got, err := readLoginClaims(claims); err != nil || got["alice"].Backend != "b-holder" {
		t.Errorf("claims file after Apply = %v, %v, want alice still held by b-holder", got, err)
	}
}

// Concurrent applies and releases leave a file that parses and matches memory.
func TestLoginClaim_ConcurrentWritersLeaveAConsistentFile(t *testing.T) {
	dir := t.TempDir()
	claims := filepath.Join(dir, "claims.json")
	ks := ownerStore(t, claims)
	recordRoutes(ks)
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			id := fmt.Sprintf("b-%d", w)
			for i := 0; i < 25; i++ {
				seed(ks, id, 10, fmt.Sprintf("user-%d-%d", w, i), "shared")
				apply(ks)
				if i%5 == 0 {
					_, _, _ = ks.ReleaseLoginClaims(id, "")
				}
			}
		}(w)
	}
	wg.Wait()
	apply(ks)
	onDisk, err := readLoginClaims(claims)
	if err != nil {
		t.Fatalf("claims file unusable after concurrent writers: %v", err)
	}
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	if len(onDisk) != len(ks.claims) {
		t.Fatalf("file has %d claims, memory %d", len(onDisk), len(ks.claims))
	}
	for login, c := range ks.claims {
		if !sameClaim(onDisk[login], c) {
			t.Errorf("%s: file %+v, memory %+v", login, onDisk[login], c)
		}
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 2 {
		t.Errorf("claims dir holds %d entries, want 2 (no temp file left)", len(entries))
	}
}

// A contested login and a change of holder each leave a log line naming the
// backends, and a contested login is not logged again on every sync.
func TestLoginClaim_ContestedAndHolderChangeAreLogged(t *testing.T) {
	out := captureSyncLog(t).String
	ks := ownerStore(t, filepath.Join(t.TempDir(), "claims.json"))
	seed(ks, "b-holder", 10, "alice")
	apply(ks)
	if strings.Contains(out(), "contested") || strings.Contains(out(), "changed holder") {
		t.Fatalf("an uncontested login was logged:\n%s", out())
	}
	seed(ks, "a-other", 10, "alice")
	apply(ks)
	apply(ks)
	apply(ks)
	if n := strings.Count(out(), `login "alice" is contested: held and served by backend "b-holder", also listed by ["a-other"]`); n != 1 {
		t.Errorf("contested line logged %d times, want once:\n%s", n, out())
	}

	ks.RemoveBackend("b-holder")
	apply(ks)
	if !strings.Contains(out(), `login "alice" is contested: held by backend "b-holder", which is not reachable, and also listed by ["a-other"]`) {
		t.Errorf("no line for a contested login whose holder is unreachable:\n%s", out())
	}

	seed(ks, "b-holder", 10) // one sync without alice: pending, not released
	apply(ks)
	if !strings.Contains(out(), `login "alice" is contested: held by backend "b-holder", whose last sync did not list it, and listed by ["a-other"]`) {
		t.Errorf("no line for a contested login whose release is pending:\n%s", out())
	}
	if strings.Contains(out(), "changed holder") {
		t.Fatalf("holder changed after one omission:\n%s", out())
	}
	omitUntilReleased(ks, "b-holder", 10)
	apply(ks)
	if !strings.Contains(out(), `login "alice" changed holder: backend "b-holder" -> backend "a-other" (the previous holder no longer lists it)`) {
		t.Errorf("no line for the change of holder:\n%s", out())
	}
	seed(ks, "gcp", 0, "alice")
	apply(ks)
	if !strings.Contains(out(), `login "alice" changed holder: backend "a-other" -> backend "gcp" (the new holder is more trusted)`) {
		t.Errorf("no line for the takeover by a more trusted backend:\n%s", out())
	}
	if s := ks.LoginClaims("").Stats; s.HolderChanges != 2 || s.Contested < 3 {
		t.Errorf("stats = %+v, want 2 holder changes and at least 2 contested", s)
	}
}

// The manager gives every backend's trust rank to the key store before its
// sync loop starts. Without it every backend is unranked and trust decides
// nothing.
func TestLoginClaim_ManagerPassesBackendPriority(t *testing.T) {
	m := NewManager(Config{HealthPort: 1}, &fakeRecoveryProvider{})
	m.keyStore.claimsPath = filepath.Join(t.TempDir(), "claims.json")
	for _, b := range []*Backend{
		{ID: "gcp", IP: "127.0.0.1", Priority: 0},
		{ID: "tunnel-x", IP: "127.0.0.1", Priority: 10},
	} {
		ctx, cancel := context.WithCancel(context.Background())
		m.startSyncLoops(ctx, b)
		cancel()
		m.keyStore.mu.RLock()
		got := m.keyStore.rankLocked(b.ID)
		m.keyStore.mu.RUnlock()
		if got != b.Priority {
			t.Errorf("key store rank of %q = %d, want the backend's priority %d", b.ID, got, b.Priority)
		}
	}
}

const loginClaimsAdminSecret = "login-claims-admin-secret-0123456789abcdef"

func loginClaimsCall(m *Manager, method, query string, body any, secret string) *httptest.ResponseRecorder {
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(method, "/sentinel/login-claims"+query, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	if secret != "" {
		auth.SignSentinelRequest(req, []byte(secret))
	}
	rec := httptest.NewRecorder()
	buildBinaryServerMux("/nonexistent/containarium", m).ServeHTTP(rec, req)
	return rec
}

// The binary server serves /sentinel/login-claims to the admin secret only,
// and a release through it reaches the manager's key store.
func TestLoginClaim_AdminEndpoint(t *testing.T) {
	const daemonSecret = "login-claims-daemon-secret-0123456789abcdef"
	m := NewManager(Config{}, &fakeRecoveryProvider{})
	m.SetAdminSecret([]byte(loginClaimsAdminSecret))
	m.SetHMACSecret([]byte(daemonSecret))
	claims := filepath.Join(t.TempDir(), "claims.json")
	m.keyStore.claimsPath = claims
	m.keyStore.settleWindow = 0
	written := recordRoutes(m.keyStore)
	seed(m.keyStore, "tunnel-gone", 10, "alice", "bob")
	apply(m.keyStore)
	seed(m.keyStore, "tunnel-other", 10, "alice")
	m.keyStore.RemoveBackend("tunnel-gone")
	apply(m.keyStore)

	for _, secret := range []string{"", daemonSecret} {
		for _, method := range []string{http.MethodGet, http.MethodDelete} {
			rec := loginClaimsCall(m, method, "", LoginClaimReleaseRequest{BackendID: "tunnel-gone"}, secret)
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("%s with secret %q = %d, want 401", method, secret, rec.Code)
			}
		}
	}
	if _, ok := m.keyStore.BackendForLogin("alice"); ok {
		t.Fatal("an unauthorized release changed the claims")
	}

	rec := loginClaimsCall(m, http.MethodGet, "?backend_id=tunnel-gone", nil, loginClaimsAdminSecret)
	var snap LoginClaimSnapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &snap); rec.Code != http.StatusOK || err != nil || len(snap.Claims) != 2 {
		t.Fatalf("list = %d %s (%v), want 200 and 2 claims", rec.Code, rec.Body.String(), err)
	}
	if c := snap.Claims[0]; c.Login != "alice" || c.State != LoginClaimHolderUnreachable || !reflect.DeepEqual(c.Contenders, []string{"tunnel-other"}) {
		t.Errorf("first claim = %+v", c)
	}

	if rec := loginClaimsCall(m, http.MethodDelete, "", LoginClaimReleaseRequest{}, loginClaimsAdminSecret); rec.Code != http.StatusBadRequest {
		t.Errorf("release with an empty body = %d, want 400", rec.Code)
	}
	rec = loginClaimsCall(m, http.MethodDelete, "", LoginClaimReleaseRequest{BackendID: "tunnel-gone"}, loginClaimsAdminSecret)
	var resp LoginClaimReleaseResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); rec.Code != http.StatusOK || err != nil || resp.Released != 2 {
		t.Fatalf("release = %d %s (%v), want 200 and 2 released", rec.Code, rec.Body.String(), err)
	}
	if got, ok := m.keyStore.BackendForLogin("alice"); !ok || got != "tunnel-other" {
		t.Errorf("after the release BackendForLogin(alice) = %q, %v, want tunnel-other", got, ok)
	}
	if got, err := readLoginClaims(claims); err != nil || len(got) != 1 || got["alice"].Backend != "tunnel-other" {
		t.Errorf("claims file after the release = %v, %v", got, err)
	}
	if got := written(); len(got) != 1 || got["alice"] != "tunnel-other" {
		t.Errorf("routes written by the release = %v, want alice on tunnel-other", got)
	}
	if rec := loginClaimsCall(m, http.MethodPost, "", nil, loginClaimsAdminSecret); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST = %d, want 405", rec.Code)
	}
}

// /metrics carries the claim counters of the manager's key store.
func TestLoginClaim_Metrics(t *testing.T) {
	m := NewManager(Config{}, &fakeRecoveryProvider{})
	m.keyStore.claimsPath = filepath.Join(t.TempDir(), "claims.json")
	m.keyStore.settleWindow = 0
	seed(m.keyStore, "b-holder", 10, "alice")
	apply(m.keyStore)
	seed(m.keyStore, "a-other", 10, "alice")
	apply(m.keyStore)
	rec := httptest.NewRecorder()
	m.MetricsHandler()(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, want := range []string{
		"sentinel_ssh_login_contested_total 1\n",
		"sentinel_ssh_login_holder_changes_total 0\n",
		"sentinel_ssh_login_claims_write_failures_total 0\n",
		"sentinel_ssh_login_claims_unsaved 0\n",
	} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("/metrics lacks %q", want)
		}
	}
}

// TestMain turns claim persistence off for every key store a test in this
// package builds without a path of its own, so no test reads or writes the
// real claims file under /etc.
func TestMain(m *testing.M) {
	sshpiperLoginClaimsFile = ""
	os.Exit(m.Run())
}

func TestLoginClaim_TestsDoNotUseTheRealClaimsFile(t *testing.T) {
	if got := NewKeyStore().claimsFile(); got != "" {
		t.Errorf("a key store built in a test would use %q", got)
	}
	if got := NewManager(Config{}, &fakeRecoveryProvider{}).keyStore.claimsFile(); got != "" {
		t.Errorf("a manager built in a test would use %q", got)
	}
}

// Through the real Sync: a failed sync never releases the holder's claim, a
// successful one that no longer lists the login does.
func TestLoginClaim_RealSyncReleasesAndFailedSyncDoesNot(t *testing.T) {
	alice := gateway.UserKeys{Username: "alice", AuthorizedKeys: "ssh-ed25519 AAAA a@b"}
	holder := newBackendKeyServer(t, alice)
	ip, port := holder.hostPort(t)
	claims := filepath.Join(t.TempDir(), "claims.json")

	ks := ownerStore(t, claims)
	ks.SetBackendPriority("b-holder", 10)
	if err := ks.Sync("b-holder", ip, port); err != nil {
		t.Fatal(err)
	}
	mustRoute(t, ks, apply(ks), "alice", "b-holder")

	restarted := ownerStore(t, claims)
	restarted.SetBackendPriority("b-holder", 10)
	seed(restarted, "a-other", 10, "alice")
	mustNotRoute(t, restarted, apply(restarted), "alice")

	down := newBackendKeyServer(t)
	downIP, downPort := down.hostPort(t)
	down.srv.Close()
	if err := restarted.Sync("b-holder", downIP, downPort); err == nil {
		t.Fatal("sync against a closed backend succeeded")
	}
	mustNotRoute(t, restarted, apply(restarted), "alice")

	holder.setKeys() // the box moved away from the holder
	for i := 0; i < loginClaimReleaseSyncs; i++ {
		mustNotRoute(t, restarted, apply(restarted), "alice")
		if err := restarted.Sync("b-holder", ip, port); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			// One real answer without the login, then with it, then without
			// again: the count starts over each time it is listed.
			mustNotRoute(t, restarted, apply(restarted), "alice")
			holder.setKeys(alice)
			if err := restarted.Sync("b-holder", ip, port); err != nil {
				t.Fatal(err)
			}
			mustRoute(t, restarted, apply(restarted), "alice", "b-holder")
			holder.setKeys()
			if err := restarted.Sync("b-holder", ip, port); err != nil {
				t.Fatal(err)
			}
			advance(restarted, loginClaimReleaseAge)
		}
	}
	mustRoute(t, restarted, apply(restarted), "alice", "a-other")
}
