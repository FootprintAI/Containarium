package sentinel

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// DefaultTunnelClaimStorePath is where the sentinel keeps which owner holds
// which spot id and public name, so a binding outlives the session that made
// it and a sentinel restart.
const DefaultTunnelClaimStorePath = "/etc/containarium/tunnel-claims.json"

// EnvTunnelClaimsMode selects how a new claim that overlaps another owner's
// base domain is handled: "enforce" (the default) refuses it, "learn" accepts
// and records it. See TunnelClaimMode.
const EnvTunnelClaimsMode = "CONTAINARIUM_TUNNEL_CLAIMS_MODE"

// TunnelClaimMode is how the claim store treats a new claim that overlaps a
// name another owner holds.
type TunnelClaimMode int

const (
	// TunnelClaimEnforce refuses every conflicting claim.
	TunnelClaimEnforce TunnelClaimMode = iota
	// TunnelClaimLearn records a new claim that only overlaps another owner's
	// names (a name under their base domain, or a base domain over their
	// name). It is for the one start in which an existing deployment with
	// such a layout is recorded. A name or spot id that another owner holds
	// outright is refused in this mode too.
	TunnelClaimLearn
)

// TunnelClaimModeFromEnv reads EnvTunnelClaimsMode; anything but "learn" is
// enforce.
func TunnelClaimModeFromEnv() TunnelClaimMode {
	if strings.EqualFold(strings.TrimSpace(os.Getenv(EnvTunnelClaimsMode)), "learn") {
		return TunnelClaimLearn
	}
	return TunnelClaimEnforce
}

// ErrTunnelClaimConflict marks a claim refused because another owner holds
// the spot id or a name.
var ErrTunnelClaimConflict = errors.New("tunnel claim conflict")

// ErrTunnelClaimInvalidName marks a claim refused because one of its public
// names is not a plain DNS name the sentinel could ever route.
var ErrTunnelClaimInvalidName = errors.New("tunnel claim names an invalid public name")

// ErrTunnelClaimLimit marks a claim refused because its owner already holds
// the most spot ids or names one owner may claim for itself.
var ErrTunnelClaimLimit = errors.New("tunnel claim limit reached")

// The most spot ids, and the most names (hostnames, aliases and base domains
// together), the owner of a per-host token ("host:<host-id>") can bind by
// claiming. Bindings are permanent, so without a bound one host's token could
// grow the state file without end.
//
// The limits apply to nobody else. A token without a host id is the
// operator's own shared token: every spot that uses it is the same owner, and
// that owner's count is every spot id the fleet has ever used. A pool that
// registers over HTTP is trusted with its pool name already. An operator's
// Bind is not limited either. And a limit never costs a host what it holds:
// see TunnelRegistry.Register.
const (
	MaxTunnelClaimSpotsPerOwner = 64
	MaxTunnelClaimNamesPerOwner = 1024
)

// claimLimited reports whether the per-owner limits apply to owner.
func claimLimited(owner string) bool { return strings.HasPrefix(owner, "host:") }

// isPoolClaimOwner reports whether owner is a pool that registers over HTTP.
func isPoolClaimOwner(owner string) bool { return strings.HasPrefix(owner, "pool:") }

// ErrTunnelClaimStoreReadOnly marks a change refused because the store could
// not be read at start, or could not be written.
var ErrTunnelClaimStoreReadOnly = errors.New("tunnel claim store is read-only")

// tunnelClaimState is the persisted shape.
type tunnelClaimState struct {
	Version int `json:"version"`
	// Spots maps a spot id to the owner that holds it.
	Spots map[string]string `json:"spots"`
	// Exact maps a hostname or alias to its owner; Base maps a base domain
	// (every name under it) to its owner. Names are lower case without a
	// trailing dot.
	Exact map[string]string `json:"exact"`
	Base  map[string]string `json:"base"`
	// BaseShared lists the further pools that hold a base domain together
	// with the pool in Base. Only pools that register over HTTP share a base
	// domain; a tunnel owner's base domain has one holder.
	BaseShared map[string][]string `json:"base_shared,omitempty"`
}

func newTunnelClaimState() tunnelClaimState {
	return tunnelClaimState{Version: 1, Spots: map[string]string{}, Exact: map[string]string{}, Base: map[string]string{}, BaseShared: map[string][]string{}}
}

// TunnelClaimSnapshot is what an operator reads back from the store.
type TunnelClaimSnapshot struct {
	Mode       string              `json:"mode"`
	ReadOnly   bool                `json:"read_only"`
	Error      string              `json:"error,omitempty"`
	Spots      map[string]string   `json:"spots"`
	Exact      map[string]string   `json:"exact"`
	Base       map[string]string   `json:"base"`
	BaseShared map[string][]string `json:"base_shared,omitempty"`
}

// TunnelClaimStore records which owner holds each spot id and public name.
// One sentinel process owns the file: two processes writing the same path
// overwrite each other's bindings. An owner is a token owner (tokenOwner) for a tunnel session, or
// "pool:<pool>" for a primary registered over HTTP. A binding is made by the
// first claim and then stays until an operator releases it: it does not end
// with the session, and it is written to disk before the claim is accepted.
type TunnelClaimStore struct {
	mu       sync.Mutex
	path     string // "" keeps the store in memory only
	mode     TunnelClaimMode
	state    tunnelClaimState
	readOnly bool
	loadErr  string
}

// NewTunnelClaimStore returns an empty in-memory store.
func NewTunnelClaimStore() *TunnelClaimStore {
	return &TunnelClaimStore{state: newTunnelClaimState()}
}

func tunnelClaimBackupPath(path string) string { return path + ".bak" }

func readTunnelClaimFile(path string) (tunnelClaimState, error) {
	// Decoded into a zero value, so content that sets no version (JSON null
	// included) is refused below and not taken for an empty store.
	var st tunnelClaimState
	b, err := os.ReadFile(path) // #nosec G304 -- fixed, operator-controlled path
	if err != nil {
		return newTunnelClaimState(), err
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return newTunnelClaimState(), fmt.Errorf("parse %s: %w", path, err)
	}
	if st.Version != 1 {
		return newTunnelClaimState(), fmt.Errorf("%s: unsupported version %d", path, st.Version)
	}
	if st.Spots == nil {
		st.Spots = map[string]string{}
	}
	if st.Exact == nil {
		st.Exact = map[string]string{}
	}
	if st.Base == nil {
		st.Base = map[string]string{}
	}
	if st.BaseShared == nil {
		st.BaseShared = map[string][]string{}
	}
	return st, nil
}

// LoadTunnelClaimStore opens the store at path. It always returns a usable
// store:
//
//   - no file: an empty store (a first start, or an upgrade). Each spot id
//     and name is then bound to the first owner that claims it.
//   - the file is missing but its backup is there (a crash between the two
//     renames of a save): the backup is the current state.
//   - the file cannot be read or parsed: the store is read-only. It holds the
//     backup's bindings when the backup is readable, otherwise none. Owners
//     keep what the loaded state says they hold; every new binding is
//     refused, and the file is left untouched for the operator.
func LoadTunnelClaimStore(path string, mode TunnelClaimMode) *TunnelClaimStore {
	s := &TunnelClaimStore{path: path, mode: mode, state: newTunnelClaimState()}
	st, err := readTunnelClaimFile(path)
	if err == nil {
		s.state = st
		return s
	}
	bak, bakErr := readTunnelClaimFile(tunnelClaimBackupPath(path))
	if os.IsNotExist(err) {
		if bakErr == nil {
			s.state = bak
		} else if !os.IsNotExist(bakErr) {
			s.readOnly, s.loadErr = true, bakErr.Error()
		}
		return s
	}
	s.readOnly, s.loadErr = true, err.Error()
	if bakErr == nil {
		s.state = bak
	}
	return s
}

// ReadOnly reports whether the store refuses new bindings, and why.
func (s *TunnelClaimStore) ReadOnly() (bool, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.readOnly, s.loadErr
}

// normalizeClaimName lower-cases a public name and drops a trailing dot.
func normalizeClaimName(n string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n)), ".")
}

func normalizeClaimNames(names []string) []string {
	var out []string
	for _, n := range names {
		if n = normalizeClaimName(n); n != "" {
			out = append(out, n)
		}
	}
	return out
}

// underDomain reports whether name is base or a name below it.
func underDomain(name, base string) bool {
	return name == base || strings.HasSuffix(name, "."+base)
}

// TunnelClaimReceipt lists what one claim newly bound, so a claim whose
// session or registration is then refused can be taken back (Unclaim) without
// touching what its owner held before.
type TunnelClaimReceipt struct {
	owner  string
	spotID string // "" when the spot id was already bound, or none was claimed
	exact  []string
	base   []string
	shared []string // base domains this pool newly holds together with other pools
}

// Empty reports whether the claim bound nothing new.
func (rc TunnelClaimReceipt) Empty() bool {
	return rc.spotID == "" && len(rc.exact) == 0 && len(rc.base) == 0 && len(rc.shared) == 0
}

// validateClaimNames refuses names the sentinel could never route: fewer than
// two labels (a one-label base domain would hold every name under it), a
// wildcard, a port, or characters outside a DNS name. It is the rule the
// certificate scope applies to the same names (validateScopeName). names are
// already normalized.
func validateClaimNames(kind string, names []string) error {
	for _, n := range names {
		if err := validateScopeName(n); err != nil {
			return fmt.Errorf("%w: %s %q: %v", ErrTunnelClaimInvalidName, kind, n, err)
		}
	}
	return nil
}

// Claim binds spotID and the given names to owner, or reports why it cannot.
// See ClaimNew, which also reports what was newly bound.
func (s *TunnelClaimStore) Claim(owner, spotID string, names, bases []string) error {
	_, err := s.ClaimNew(owner, spotID, names, bases)
	return err
}

// ClaimNew binds spotID and the given names to owner, or reports why it
// cannot. names are hostnames and aliases, bases are base domains. What owner
// already holds is accepted as is. A new binding is refused when a name is
// not a plain DNS name of two labels or more, when another owner holds the
// same spot id, the same name or the same base domain, when a per-host owner
// already holds as many as it may claim, and (unless the store is in learn
// mode) when it overlaps another owner's names: a name under their base
// domain, a base domain over one of their names, or a base domain over or
// under one of their base domains. A base domain under another owner's exact
// name is accepted: an exact name routes only itself.
//
// Between two pools that register over HTTP only an identical hostname or
// alias is a conflict. They may hold the same base domain together, and one
// pool's names may lie under another pool's base domain: that is how pools
// behind one sentinel are laid out (each daemon advertises its --base-domain
// unless told otherwise), the sentinel routes an exact name before a base
// domain, and those callers are one trust domain already. None of this
// applies between a pool and a tunnel owner.
//
// The check and the write are one step, and a claim that needs a new binding
// is accepted only after it is on disk. An empty owner claims nothing. The
// receipt lists what this call newly bound.
func (s *TunnelClaimStore) ClaimNew(owner, spotID string, names, bases []string) (TunnelClaimReceipt, error) {
	none := TunnelClaimReceipt{}
	if s == nil || owner == "" {
		return none, nil
	}
	names, bases = normalizeClaimNames(names), normalizeClaimNames(bases)
	if err := validateClaimNames("public name", names); err != nil {
		return none, err
	}
	if err := validateClaimNames("base domain", bases); err != nil {
		return none, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	// peer reports whether other is a pool this pool shares rules with.
	pool := isPoolClaimOwner(owner)
	peer := func(other string) bool { return pool && isPoolClaimOwner(other) }

	var newSpot bool
	var newExact, newBase, newShared, overlaps []string
	if spotID != "" {
		switch held, ok := s.state.Spots[spotID]; {
		case !ok:
			newSpot = true
		case held != owner:
			return none, fmt.Errorf("%w: spot_id %q is held by another owner", ErrTunnelClaimConflict, spotID)
		}
	}
	seen := map[string]bool{}
	for _, n := range names {
		held, ok := s.state.Exact[n]
		if ok && held != owner {
			return none, fmt.Errorf("%w: public name %q is held by another owner", ErrTunnelClaimConflict, n)
		}
		if ok || seen["n:"+n] {
			continue
		}
		seen["n:"+n] = true
		newExact = append(newExact, n)
		for b, o := range s.state.Base {
			if !s.holdsBaseLocked(b, owner) && !peer(o) && underDomain(n, b) {
				overlaps = append(overlaps, fmt.Sprintf("public name %q is under base domain %q held by another owner", n, b))
			}
		}
	}
	for _, b := range bases {
		held, ok := s.state.Base[b]
		if ok && !s.holdsBaseLocked(b, owner) && !peer(held) {
			return none, fmt.Errorf("%w: base domain %q is held by another owner", ErrTunnelClaimConflict, b)
		}
		if s.holdsBaseLocked(b, owner) || seen["b:"+b] {
			continue
		}
		seen["b:"+b] = true
		if ok {
			newShared = append(newShared, b) // held by other pools: hold it with them
		} else {
			newBase = append(newBase, b)
		}
		for b2, o := range s.state.Base {
			if b2 != b && !s.holdsBaseLocked(b2, owner) && !peer(o) && (underDomain(b, b2) || underDomain(b2, b)) {
				overlaps = append(overlaps, fmt.Sprintf("base domain %q overlaps base domain %q held by another owner", b, b2))
			}
		}
		for n, o := range s.state.Exact {
			if o != owner && !peer(o) && underDomain(n, b) {
				overlaps = append(overlaps, fmt.Sprintf("base domain %q covers public name %q held by another owner", b, n))
			}
		}
	}
	if len(overlaps) > 0 {
		sort.Strings(overlaps)
		if s.mode != TunnelClaimLearn {
			return none, fmt.Errorf("%w: %s", ErrTunnelClaimConflict, overlaps[0])
		}
		log.Printf("[tunnel-claims] learn mode: recording an overlapping claim by %q: %s", owner, strings.Join(overlaps, "; "))
	}
	if !newSpot && len(newExact) == 0 && len(newBase) == 0 && len(newShared) == 0 {
		return none, nil
	}
	if s.readOnly {
		return none, fmt.Errorf("%w: no new spot id or public name can be bound until an operator repairs the store (%s)", ErrTunnelClaimStoreReadOnly, s.loadErr)
	}
	if claimLimited(owner) {
		heldSpots, heldNames := s.countOwnedLocked(owner)
		if newSpot && heldSpots+1 > MaxTunnelClaimSpotsPerOwner {
			return none, fmt.Errorf("%w: this owner already holds %d spot ids; an operator must release some", ErrTunnelClaimLimit, heldSpots)
		}
		if n := len(newExact) + len(newBase); n > 0 && heldNames+n > MaxTunnelClaimNamesPerOwner {
			return none, fmt.Errorf("%w: this owner already holds %d public names and base domains; an operator must release some", ErrTunnelClaimLimit, heldNames)
		}
	}
	rc := TunnelClaimReceipt{owner: owner, exact: newExact, base: newBase, shared: newShared}
	prev := s.cloneLocked()
	if newSpot {
		rc.spotID = spotID
		s.state.Spots[spotID] = owner
	}
	for _, n := range newExact {
		s.state.Exact[n] = owner
	}
	for _, b := range newBase {
		s.state.Base[b] = owner
	}
	for _, b := range newShared {
		s.state.BaseShared[b] = append(s.state.BaseShared[b], owner)
	}
	if err := s.saveLocked(); err != nil {
		s.state = prev
		return none, fmt.Errorf("%w: the binding could not be written: %v", ErrTunnelClaimStoreReadOnly, err)
	}
	log.Printf("[tunnel-claims] bound to %q: spot=%v names=%q base_domains=%q shared_base_domains=%q", owner, newSpot, newExact, newBase, newShared)
	return rc, nil
}

// holdsBaseLocked reports whether owner holds base domain b, alone or
// together with other pools. The caller holds mu.
func (s *TunnelClaimStore) holdsBaseLocked(b, owner string) bool {
	if held, ok := s.state.Base[b]; !ok || held == owner {
		return ok
	}
	for _, o := range s.state.BaseShared[b] {
		if o == owner {
			return true
		}
	}
	return false
}

// dropBaseHolderLocked removes owner from the holders of base domain b and
// reports whether it was one. When owner was the pool in Base and other
// pools hold b with it, the first of them takes its place. The caller holds
// mu.
func (s *TunnelClaimStore) dropBaseHolderLocked(b, owner string) bool {
	shared := s.state.BaseShared[b]
	if s.state.Base[b] == owner {
		if len(shared) == 0 {
			delete(s.state.Base, b)
			return true
		}
		s.state.Base[b], shared = shared[0], shared[1:]
	} else {
		kept := make([]string, 0, len(shared))
		for _, o := range shared {
			if o != owner {
				kept = append(kept, o)
			}
		}
		if len(kept) == len(shared) {
			return false
		}
		shared = kept
	}
	if len(shared) == 0 {
		delete(s.state.BaseShared, b)
	} else {
		s.state.BaseShared[b] = shared
	}
	return true
}

// Held returns the entries of names and bases that owner holds already, in
// the order and spelling given.
func (s *TunnelClaimStore) Held(owner string, names, bases []string) (heldNames, heldBases []string) {
	if s == nil {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, n := range names {
		if o, ok := s.state.Exact[normalizeClaimName(n)]; ok && o == owner {
			heldNames = append(heldNames, n)
		}
	}
	for _, b := range bases {
		if s.holdsBaseLocked(normalizeClaimName(b), owner) {
			heldBases = append(heldBases, b)
		}
	}
	return heldNames, heldBases
}

// countOwnedLocked returns how many spot ids, and how many names and base
// domains, owner holds. The caller holds mu.
func (s *TunnelClaimStore) countOwnedLocked(owner string) (spots, names int) {
	for _, o := range s.state.Spots {
		if o == owner {
			spots++
		}
	}
	for _, m := range []map[string]string{s.state.Exact, s.state.Base} {
		for _, o := range m {
			if o == owner {
				names++
			}
		}
	}
	return spots, names
}

// dropLocked removes the bindings a receipt lists that its owner still
// holds, and returns how many it removed. The caller holds mu.
func (s *TunnelClaimStore) dropLocked(rc TunnelClaimReceipt) int {
	n := 0
	if rc.spotID != "" && s.state.Spots[rc.spotID] == rc.owner {
		delete(s.state.Spots, rc.spotID)
		n++
	}
	for _, name := range rc.exact {
		if s.state.Exact[name] == rc.owner {
			delete(s.state.Exact, name)
			n++
		}
	}
	for _, b := range append(append([]string{}, rc.base...), rc.shared...) {
		if s.dropBaseHolderLocked(b, rc.owner) {
			n++
		}
	}
	return n
}

// Unclaim takes back what one claim newly bound, for a claim whose session or
// registration was refused after the claim was written. Bindings the owner
// held before that claim are not in the receipt and stay. A binding an
// operator has since moved to another owner is left alone.
func (s *TunnelClaimStore) Unclaim(rc TunnelClaimReceipt) error {
	if s == nil || rc.Empty() {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.cloneLocked()
	if s.dropLocked(rc) == 0 {
		return nil
	}
	if err := s.saveLocked(); err != nil {
		s.state = prev
		return fmt.Errorf("%w: %v", ErrTunnelClaimStoreReadOnly, err)
	}
	log.Printf("[tunnel-claims] took back a refused claim by %q: spot=%q names=%q base_domains=%q", rc.owner, rc.spotID, rc.exact, rc.base)
	return nil
}

// Bind is the operator's way to set bindings directly: every given spot id,
// name and base domain is assigned to owner, replacing whoever held it and
// without the overlap check. It is how an operator pre-seeds a host, moves a
// name, or allows a layout the overlap rule refuses.
func (s *TunnelClaimStore) Bind(owner string, spotIDs, names, bases []string) error {
	if owner == "" {
		return errors.New("owner is required")
	}
	// The same name rule as a claim: a name bound here that a claim refuses
	// could never be claimed by the owner it was bound to.
	names, bases = normalizeClaimNames(names), normalizeClaimNames(bases)
	if err := validateClaimNames("public name", names); err != nil {
		return err
	}
	if err := validateClaimNames("base domain", bases); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.readOnly {
		return fmt.Errorf("%w (%s)", ErrTunnelClaimStoreReadOnly, s.loadErr)
	}
	prev := s.cloneLocked()
	for _, id := range spotIDs {
		if id != "" {
			s.state.Spots[id] = owner
		}
	}
	for _, n := range names {
		s.state.Exact[n] = owner
	}
	for _, b := range bases {
		s.state.Base[b] = owner
		delete(s.state.BaseShared, b) // a bound base domain has the one holder named
	}
	if err := s.saveLocked(); err != nil {
		s.state = prev
		return fmt.Errorf("%w: %v", ErrTunnelClaimStoreReadOnly, err)
	}
	return nil
}

// Release removes bindings and returns how many it removed. A non-empty
// owner removes everything that owner holds; spotID removes that spot id's
// binding; name removes that hostname, alias and base domain binding. The
// next claim of a released spot id or name binds it again.
func (s *TunnelClaimStore) Release(owner, spotID, name string) (int, error) {
	name = normalizeClaimName(name)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.readOnly {
		return 0, fmt.Errorf("%w (%s)", ErrTunnelClaimStoreReadOnly, s.loadErr)
	}
	prev := s.cloneLocked()
	n := 0
	drop := func(m map[string]string) {
		for k, o := range m {
			if owner != "" && o == owner {
				delete(m, k)
				n++
			}
		}
	}
	drop(s.state.Spots)
	drop(s.state.Exact)
	if owner != "" {
		// A base domain other pools hold too stays with them.
		held := make([]string, 0, len(s.state.Base))
		for b := range s.state.Base {
			held = append(held, b)
		}
		for _, b := range held {
			if s.dropBaseHolderLocked(b, owner) {
				n++
			}
		}
	}
	if _, ok := s.state.Spots[spotID]; ok && spotID != "" {
		delete(s.state.Spots, spotID)
		n++
	}
	if name != "" {
		if _, ok := s.state.Exact[name]; ok {
			delete(s.state.Exact, name)
			n++
		}
		if _, ok := s.state.Base[name]; ok { // every holder of the base domain
			n += 1 + len(s.state.BaseShared[name])
			delete(s.state.Base, name)
			delete(s.state.BaseShared, name)
		}
	}
	if n == 0 {
		return 0, nil
	}
	if err := s.saveLocked(); err != nil {
		s.state = prev
		return 0, fmt.Errorf("%w: %v", ErrTunnelClaimStoreReadOnly, err)
	}
	return n, nil
}

// Snapshot returns a copy of the bindings and the store's condition.
func (s *TunnelClaimStore) Snapshot() TunnelClaimSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.cloneLocked()
	mode := "enforce"
	if s.mode == TunnelClaimLearn {
		mode = "learn"
	}
	return TunnelClaimSnapshot{Mode: mode, ReadOnly: s.readOnly, Error: s.loadErr, Spots: c.Spots, Exact: c.Exact, Base: c.Base, BaseShared: c.BaseShared}
}

func (s *TunnelClaimStore) cloneLocked() tunnelClaimState {
	c := newTunnelClaimState()
	for k, v := range s.state.Spots {
		c.Spots[k] = v
	}
	for k, v := range s.state.Exact {
		c.Exact[k] = v
	}
	for k, v := range s.state.Base {
		c.Base[k] = v
	}
	for k, v := range s.state.BaseShared {
		c.BaseShared[k] = append([]string(nil), v...)
	}
	return c
}

// saveLocked writes the state to a temporary file, keeps the current file as
// the backup, and renames the new one into place. In-memory stores skip it.
func (s *TunnelClaimStore) saveLocked() error {
	if s.path == "" {
		return nil
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create tunnel claim store dir: %w", err)
	}
	b, err := json.Marshal(s.state)
	if err != nil {
		return fmt.Errorf("marshal tunnel claim store: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".tunnel-claims-*.json.tmp")
	if err != nil {
		return fmt.Errorf("create temp tunnel claim store: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }() // no-op once renamed
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp tunnel claim store: %w", err)
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp tunnel claim store: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp tunnel claim store: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp tunnel claim store: %w", err)
	}
	if _, err := os.Stat(s.path); err == nil {
		if err := os.Rename(s.path, tunnelClaimBackupPath(s.path)); err != nil {
			return fmt.Errorf("keep tunnel claim store backup: %w", err)
		}
	}
	if err := os.Rename(tmpPath, s.path); err != nil {
		return fmt.Errorf("rename tunnel claim store into place: %w", err)
	}
	// Sync the directory so the renames themselves survive a power loss. The
	// new file is already in place, so a failure here is logged and not
	// reported as a failed save: memory and disk agree either way.
	if d, err := os.Open(dir); err == nil { // #nosec G304 -- the store's own directory
		if syncErr := d.Sync(); syncErr != nil {
			log.Printf("[tunnel-claims] WARNING: could not sync %s after a save: %v", dir, syncErr)
		}
		_ = d.Close()
	}
	return nil
}
