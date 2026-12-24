package sentinel

import (
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/gateway"
)

// testClocks holds the fake clock of each store ownerStore built.
var testClocks sync.Map // *KeyStore -> *time.Time

// ownerStore is a KeyStore with claims persisted at the given path, a fake
// clock (see advance) and no settling window, so a claim is fixed at once.
func ownerStore(t *testing.T, claims string) *KeyStore {
	t.Helper()
	ks := NewKeyStore()
	ks.claimsPath = claims
	ks.settleWindow = 0
	at := time.Unix(1_800_000_000, 0)
	testClocks.Store(ks, &at)
	ks.now = func() time.Time { return at }
	t.Cleanup(func() { testClocks.Delete(ks) })
	return ks
}

// advance moves a store's fake clock.
func advance(ks *KeyStore, d time.Duration) {
	at, _ := testClocks.Load(ks)
	ks.mu.Lock()
	defer ks.mu.Unlock()
	p := at.(*time.Time)
	*p = p.Add(d)
}

// seed stands for a successful sync: it sets a backend's trust rank (prio < 0
// leaves it unset) and the logins it lists.
func seed(ks *KeyStore, id string, prio int, logins ...string) {
	ks.loadClaims()
	ks.mu.Lock()
	defer ks.mu.Unlock()
	bk := ks.ensureBackendLocked(id, "10.0.0."+id)
	bk.priority, bk.prioritySet = 0, false
	if prio >= 0 {
		bk.priority, bk.prioritySet = prio, true
	}
	var users []gateway.UserKeys
	for _, l := range logins {
		users = append(users, gateway.UserKeys{Username: l, AuthorizedKeys: "ssh-ed25519 AAAA " + id})
	}
	ks.noteSyncLocked(bk, users)
}

// omitUntilReleased is the holder syncing without a login often and long
// enough to release it: logins are what it still lists.
func omitUntilReleased(ks *KeyStore, id string, prio int, logins ...string) {
	for i := 0; i < loginClaimReleaseSyncs; i++ {
		seed(ks, id, prio, logins...)
		if i == 0 {
			advance(ks, loginClaimReleaseAge)
		}
	}
}

// apply runs what Apply does before it writes the sshpiper files: under the
// same lock, settle and resolve, then save the claims.
func apply(ks *KeyStore) map[string]string {
	ks.applyMu.Lock()
	defer ks.applyMu.Unlock()
	routes := ks.resolveRoutes()
	ks.persistClaims()
	out := map[string]string{}
	for _, r := range routes {
		out[r.username] = r.backendID
	}
	return out
}

// mustRoute fails unless login is routed to want by Apply's rule and by
// BackendForLogin, which must never disagree.
func mustRoute(t *testing.T, ks *KeyStore, routes map[string]string, login, want string) {
	t.Helper()
	if got := routes[login]; got != want {
		t.Errorf("%s is routed to %q, want %q", login, got, want)
	}
	if got, ok := ks.BackendForLogin(login); !ok || got != want {
		t.Errorf("BackendForLogin(%s) = %q, %v, want %q", login, got, ok, want)
	}
}

// A backend that sorts first, or lists a login another backend lists, cannot
// take it from a more trusted backend.
func TestLoginOwner_MoreTrustedBackendWinsRegardlessOfID(t *testing.T) {
	ks := ownerStore(t, filepath.Join(t.TempDir(), "claims.json"))
	seed(ks, "aaa-byoc", 10, "alice", "mallory")
	seed(ks, "zzz-gcp", 0, "alice")
	routes := apply(ks)
	mustRoute(t, ks, routes, "alice", "zzz-gcp")
	mustRoute(t, ks, routes, "mallory", "aaa-byoc")
}

// Among equally trusted backends the one that holds a login keeps it when
// another starts listing it, including across a restart.
func TestLoginOwner_HolderKeepsLoginAgainstALaterLister(t *testing.T) {
	claims := filepath.Join(t.TempDir(), "claims.json")
	ks := ownerStore(t, claims)
	seed(ks, "b-victim", 10, "alice")
	mustRoute(t, ks, apply(ks), "alice", "b-victim")

	// A backend that sorts earlier now lists the same login.
	seed(ks, "a-attacker", 10, "alice")
	mustRoute(t, ks, apply(ks), "alice", "b-victim")

	// A restart loses memory but not the claim.
	restarted := ownerStore(t, claims)
	seed(restarted, "b-victim", 10, "alice")
	seed(restarted, "a-attacker", 10, "alice")
	mustRoute(t, restarted, apply(restarted), "alice", "b-victim")
}

// When two equally trusted backends already list a login nobody holds, the
// lowest id takes it.
func TestLoginOwner_NoClaimFallsBackToLowestID(t *testing.T) {
	ks := ownerStore(t, filepath.Join(t.TempDir(), "claims.json"))
	seed(ks, "b-victim", 10, "alice")
	seed(ks, "a-attacker", 10, "alice")
	mustRoute(t, ks, apply(ks), "alice", "a-attacker")
}

// A login a backend stops listing (box moved or deleted) is free again, and the
// new holder keeps it when the first backend lists it again.
func TestLoginOwner_ReleasedWhenHolderStopsListing(t *testing.T) {
	ks := ownerStore(t, filepath.Join(t.TempDir(), "claims.json"))
	seed(ks, "b-old", 10, "alice")
	mustRoute(t, ks, apply(ks), "alice", "b-old")

	seed(ks, "c-new", 10, "alice")
	omitUntilReleased(ks, "b-old", 10) // the box moved away
	mustRoute(t, ks, apply(ks), "alice", "c-new")

	seed(ks, "b-old", 10, "alice")
	mustRoute(t, ks, apply(ks), "alice", "c-new")
}

// Stickiness never beats trust: a more trusted backend takes a login from a
// less trusted holder.
func TestLoginOwner_TrustBeatsAnExistingClaim(t *testing.T) {
	ks := ownerStore(t, filepath.Join(t.TempDir(), "claims.json"))
	seed(ks, "tunnel", 10, "alice")
	mustRoute(t, ks, apply(ks), "alice", "tunnel")
	seed(ks, "gcp", 0, "alice")
	mustRoute(t, ks, apply(ks), "alice", "gcp")
}

// A backend whose priority was never set ranks below every backend that has
// one, even when its id sorts first.
func TestLoginOwner_UnsetPriorityRanksLast(t *testing.T) {
	ks := ownerStore(t, filepath.Join(t.TempDir(), "claims.json"))
	seed(ks, "aaa-unranked", -1, "alice")
	seed(ks, "zzz-tunnel", 10, "alice")
	mustRoute(t, ks, apply(ks), "alice", "zzz-tunnel")
}

// Every login still yields exactly one route even when several backends list
// it, and a backend listing the same login twice does not duplicate it.
func TestLoginOwner_OneRoutePerLogin(t *testing.T) {
	ks := ownerStore(t, filepath.Join(t.TempDir(), "claims.json"))
	seed(ks, "a", 10, "alice", "alice", "bob")
	seed(ks, "b", 10, "alice", "bob", "carol")
	routes := ks.resolveRoutes()
	seen := map[string]int{}
	for _, r := range routes {
		seen[r.username]++
	}
	for _, login := range []string{"alice", "bob", "carol"} {
		if seen[login] != 1 {
			t.Errorf("%s has %d routes, want 1", login, seen[login])
		}
	}
}
