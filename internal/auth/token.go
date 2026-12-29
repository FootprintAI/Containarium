package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"log"
	"os"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/footprintai/containarium/internal/config"
	"github.com/footprintai/containarium/internal/tokenid"
	"github.com/golang-jwt/jwt/v5"
)

// MintedID is what an issuer must keep to revoke a token it issued: the jti
// a mint stamped and the expiry it signed. A type alias (not a wrapper
// struct) onto internal/tokenid.MintedID so internal/modelgateway — which
// imports no other internal/ package — can share the exact same type
// without importing internal/auth. See internal/tokenid's package doc.
type MintedID = tokenid.MintedID

// DefaultMaxTokenExpiry is the default maximum token expiry (30 days)
const DefaultMaxTokenExpiry = 30 * 24 * time.Hour

// MinSecretKeyLen is the smallest acceptable JWT signing key.
// HMAC-SHA256 expects a key with at least 32 bytes of entropy for
// the security level it claims; weaker keys are brute-forceable
// offline within practical compute budgets. Tracks audit finding
// A-MED-2.
const MinSecretKeyLen = 32

// DefaultAudience is the audience claim Containarium-issued tokens
// carry by default. Validators reject tokens whose `aud` doesn't
// include this string, so a token minted for an unrelated service
// (or by a future tool that shares the same signing key) can't be
// replayed against the daemon. Tracks audit finding A-HIGH-1.
const DefaultAudience = "containarium-api"

// Claims represents the JWT claims for authentication.
//
// Phase 1.7 — `Scopes` is the OAuth2-style scope list for
// least-privilege tokens (typically agent-facing tokens).
// `omitempty` keeps pre-1.7 tokens identical on the wire;
// HasScope treats a nil/missing scopes array as "no
// restriction" for backwards compat.
//
// Phase 1.6 — `TokenType` (claim `tt`) distinguishes access
// tokens (used for API auth) from refresh tokens (used only
// to exchange for new access tokens). `omitempty` keeps
// pre-1.6 tokens identical on the wire; an empty / missing
// tt is interpreted as TokenTypeAccess (backwards compat).
// API auth (HTTP middleware) calls ValidateAccessToken,
// which refuses any token whose tt is explicitly
// "refresh" — so a stolen refresh token can't make API
// calls even though it has a valid signature.
type Claims struct {
	Username  string   `json:"username"`
	Roles     []string `json:"roles"`
	Scopes    []string `json:"scopes,omitempty"`
	TokenType string   `json:"tt,omitempty"`
	// Act (#1677) is the RFC 8693 delegation claim: who this token was
	// minted on behalf of. `omitempty` keeps every token minted for its own
	// subject — which is every pre-1677 token, and every token minted
	// today for a human/CLI/system caller — identical on the wire. Absence
	// is valid and reported as unattributed, never rejected; see
	// GenerateDelegatedToken and ActFromGRPCContext.
	Act *Actor `json:"act,omitempty"`
	// RunID (#1815) binds a token to one skill run, so the issuer can
	// revoke exactly the credentials it minted for that run without
	// affecting any other token issued for the same subject. `omitempty`
	// keeps every mint path that doesn't pass a run id (which is every
	// pre-#1815 call site) identical on the wire.
	RunID string `json:"run_id,omitempty"`
	// TrackerConn (#1922) binds a run-scoped token to exactly one named
	// tracker connection, minted at RunAgentSkill time from
	// RunAgentSkillRequest.tracker_connection after validating it against
	// the caller's tenant. The tracker verb RPCs reject a request naming
	// a different connection than this claim — the same anti-forgery
	// shape as Act: derived from the verified token, never trusted from
	// a request field. `omitempty` keeps every token minted without a
	// tracker connection (every pre-#1922 call site, and every run not
	// bound to one) identical on the wire. Empty means "no binding" —
	// an operator token (no run_id either) may name any connection in
	// its tenant.
	TrackerConn string `json:"tracker_conn,omitempty"`
	// RunTenant (#2268) names the tenant a run-scoped token acts for: the
	// subject that dispatched the run, whose tracker connection
	// TrackerConn was validated against. A run token's own Username is the
	// BOX (agent-<skill-id>, no roles), so AuthorizeTenant can never match
	// it to the tenant the in-box tracker_* tools name — this claim is
	// what AuthorizeTrackerTenant matches instead, and only on a token that
	// also carries RunID. Same anti-forgery shape as Act and TrackerConn:
	// derived from the dispatching caller's verified token at mint time,
	// never from a request field. `omitempty` keeps every token minted
	// outside the run path identical on the wire; it is never copied onto
	// a token derived from a run token (ExchangeDelegatedToken mints
	// without it), so it cannot be laundered onto a non-run credential.
	RunTenant string `json:"run_tenant,omitempty"`
	// FamilyID identifies a refresh token's rotation chain: every token
	// minted by successive RefreshToken exchanges starting from one
	// original login shares the same value. It exists so reuse of an
	// already-rotated refresh token — the signal a stolen-and-replayed
	// token produces — can revoke every token descended from it, not
	// just the one jti that was replayed. `omitempty` keeps access
	// tokens and every pre-family-tracking refresh token (where it
	// falls back to the token's own jti) unaffected on the wire.
	FamilyID string `json:"fam,omitempty"`
	jwt.RegisteredClaims
}

// Token-type constants for the `tt` claim.
const (
	TokenTypeAccess  = "access"
	TokenTypeRefresh = "refresh"
)

// DefaultRefreshTokenExpiry is the cap for refresh-token
// lifetime when a caller passes zero. Long enough for a
// CLI / agent session, short enough that a leaked token
// has bounded blast radius. Capped at the same
// maxTokenExpiry as access tokens — operators can shorten
// either via CONTAINARIUM_MAX_TOKEN_EXPIRY_HOURS.
const DefaultRefreshTokenExpiry = 30 * 24 * time.Hour

// DefaultAccessTokenExpiry is the default for access tokens
// minted via GenerateAccessToken when caller passes 0.
// Short by design — that's the whole point of Phase 1.6;
// the refresh token does the long-lived work.
const DefaultAccessTokenExpiry = 15 * time.Minute

// TokenManager handles JWT token generation and validation
type TokenManager struct {
	secretKey      []byte
	issuer         string
	audience       string
	maxTokenExpiry time.Duration

	// Phase 1.2 — optional revocation list. nil = check
	// disabled (tests, minimal deployments). Production
	// wires a Postgres-backed PgRevocationStore here. Read
	// only through revocationStore(): after a degraded start
	// the store is swapped in while requests are validated
	// (#3328).
	revocation atomic.Pointer[revocationRef]
	// revocationPending: a store is expected but not installed
	// yet (Postgres was down at startup). Tokens are still
	// validated (#3335 Q8); revocationSkipLogged makes the
	// skip visible once per state change, not per request.
	revocationPending    atomic.Bool
	revocationSkipLogged atomic.Bool
}

type revocationRef struct{ store RevocationStore }

// SetRevocationStore enables the revocation-list check on
// ValidateToken. Pass nil to disable. Wired at daemon startup
// after the Postgres pool is ready, or later by the late-install
// helper after a degraded start; safe while serving. A non-nil
// store ends the pending state set by SetRevocationPending.
func (tm *TokenManager) SetRevocationStore(store RevocationStore) {
	tm.revocation.Store(&revocationRef{store: store})
	if store != nil {
		tm.revocationPending.Store(false)
		tm.revocationSkipLogged.Store(false)
	}
}

// SetRevocationPending marks the revocation store as expected but
// not installed yet (the daemon's startup Postgres check failed).
// Until SetRevocationStore installs one, ValidateToken still
// validates tokens without the revocation check and logs that once.
func (tm *TokenManager) SetRevocationPending() {
	tm.revocationSkipLogged.Store(false)
	tm.revocationPending.Store(true)
}

// revocationStore is the one read of the current store; nil when
// none is installed.
func (tm *TokenManager) revocationStore() RevocationStore {
	if r := tm.revocation.Load(); r != nil {
		return r.store
	}
	return nil
}

// NewTokenManager creates a new token manager. Returns an error if
// the secret key is shorter than MinSecretKeyLen — fail-closed
// rather than silently accepting weak crypto (audit finding
// A-MED-2).
//
// The default audience is DefaultAudience; override via
// CONTAINARIUM_JWT_AUDIENCE for cross-tenant token issuance.
func NewTokenManager(secretKey string, issuer string) (*TokenManager, error) {
	if len(secretKey) < MinSecretKeyLen {
		return nil, fmt.Errorf("JWT secret is %d bytes, want >=%d (HMAC-SHA256 minimum); generate with `openssl rand -base64 48`", len(secretKey), MinSecretKeyLen)
	}

	maxExpiry := DefaultMaxTokenExpiry

	// Allow override via environment variable (in hours)
	if envMaxExpiry := os.Getenv("CONTAINARIUM_MAX_TOKEN_EXPIRY_HOURS"); envMaxExpiry != "" {
		if hours, err := strconv.ParseInt(envMaxExpiry, 10, 64); err == nil && hours > 0 {
			maxExpiry = time.Duration(hours) * time.Hour
		}
	}

	audience := DefaultAudience
	if env := os.Getenv(config.EnvJWTAudience); env != "" {
		audience = env
	}

	return &TokenManager{
		secretKey:      []byte(secretKey),
		issuer:         issuer,
		audience:       audience,
		maxTokenExpiry: maxExpiry,
	}, nil
}

// MaxTokenExpiry returns the effective maximum token lifetime (default 30d,
// or CONTAINARIUM_MAX_TOKEN_EXPIRY_HOURS). Callers that accept an operator-
// supplied lifetime use it to reject out-of-range values rather than relying
// on the silent clamp in generate (#2592).
func (tm *TokenManager) MaxTokenExpiry() time.Duration { return tm.maxTokenExpiry }

// GenerateToken creates a JWT token for a user.
//
// SECURITY FIX: Non-expiring tokens are no longer allowed.
// Maximum expiry is enforced (default: 30 days, configurable
// via CONTAINARIUM_MAX_TOKEN_EXPIRY_HOURS).
//
// Phase 1.2: every token now carries a `jti` claim — a
// cryptographic-random 128-bit ID base64url-encoded. The
// jti is the key the revocation list operates on, so a
// token's lifetime can be cut short by writing one row.
//
// Phase 1.7: the variadic `scopes` parameter sets the
// least-privilege `scopes` claim. Pass nothing (or nil)
// for a no-restriction token — matches pre-1.7 behavior.
// Pass a list to mint a least-privilege token, e.g. for
// an LLM agent that should only see read APIs.
func (tm *TokenManager) GenerateToken(username string, roles []string, expiresIn time.Duration, scopes ...string) (string, error) {
	// Backwards-compatible shim. New code should call
	// GenerateAccessToken / GenerateRefreshToken directly.
	// Existing callers (CLI, daemon system tokens) keep
	// minting access tokens with their current call sites
	// because tt defaults to "" → access semantics.
	tok, _, err := tm.generate(username, roles, scopes, "", expiresIn, nil, RunBinding{}, "")
	return tok, err
}

// GenerateAccessToken mints a short-lived access token.
// Phase 1.6 — pass 0 for the daemon default
// (DefaultAccessTokenExpiry). Carries `tt: "access"`;
// ValidateAccessToken on the API surface enforces it.
func (tm *TokenManager) GenerateAccessToken(username string, roles []string, expiresIn time.Duration, scopes ...string) (string, error) {
	if expiresIn <= 0 {
		expiresIn = DefaultAccessTokenExpiry
	}
	tok, _, err := tm.generate(username, roles, scopes, TokenTypeAccess, expiresIn, nil, RunBinding{}, "")
	return tok, err
}

// GenerateRefreshToken mints a long-lived refresh token that starts a new
// rotation family (its own jti doubles as the family id — see FamilyID).
// Pass 0 for the daemon default (DefaultRefreshTokenExpiry). Carries
// `tt: "refresh"`; ValidateAccessToken on the API surface REJECTS this
// token, so a stolen refresh token can't make API calls. Use
// ValidateRefreshToken when implementing the exchange RPC (Phase 1.6 part
// B).
func (tm *TokenManager) GenerateRefreshToken(username string, roles []string, expiresIn time.Duration, scopes ...string) (string, error) {
	return tm.GenerateRefreshTokenInFamily(username, roles, expiresIn, "", scopes...)
}

// GenerateRefreshTokenInFamily mints a refresh token continuing an existing
// rotation family. The RefreshToken RPC's rotation path uses this so every
// token minted across successive exchanges of one original login carries
// the same FamilyID — that's what lets reuse of any one of them revoke the
// whole chain (see RevocationStore.RevokeFamily). A blank familyID starts a
// new family, identical to GenerateRefreshToken.
func (tm *TokenManager) GenerateRefreshTokenInFamily(username string, roles []string, expiresIn time.Duration, familyID string, scopes ...string) (string, error) {
	if expiresIn <= 0 {
		expiresIn = DefaultRefreshTokenExpiry
	}
	tok, _, err := tm.generate(username, roles, scopes, TokenTypeRefresh, expiresIn, nil, RunBinding{}, familyID)
	return tok, err
}

// GenerateDelegatedToken mints a token carrying the RFC 8693 `act`
// delegation claim (#1677) — a token minted for username but presented on
// behalf of act's chain. act must be built by the caller from its OWN
// authenticated context (see agent_server.go's mintedAgentAct), never from
// client/request input — that is the anti-forgery invariant this claim
// exists to hold. Pass nil for a token with no delegation, identical to
// GenerateToken. Rejects (does not mint) a chain exceeding MaxActDepth.
func (tm *TokenManager) GenerateDelegatedToken(username string, roles []string, expiresIn time.Duration, act *Actor, scopes ...string) (string, error) {
	tok, _, err := tm.GenerateDelegatedTokenWithID(username, roles, expiresIn, act, "", scopes...)
	return tok, err
}

// GenerateDelegatedTokenWithID is GenerateDelegatedToken that also returns
// the minted jti and expiry (#1815), so the issuer of a skill-run credential
// can later revoke exactly what it issued without re-parsing the token.
// runID, when non-empty, lands in the `run_id` claim; empty leaves it off
// the wire (Claims.RunID's omitempty), identical to every call site that
// doesn't bind a run. See GenerateDelegatedTokenWithRun for also binding a
// tracker connection.
func (tm *TokenManager) GenerateDelegatedTokenWithID(username string, roles []string, expiresIn time.Duration, act *Actor, runID string, scopes ...string) (string, MintedID, error) {
	return tm.GenerateDelegatedTokenWithRun(username, roles, expiresIn, act, RunBinding{RunID: runID}, scopes...)
}

// RunBinding is everything a run-scoped token says about the run it was
// minted for. Each field is optional and, when empty, left off the wire
// (the matching Claims field's omitempty), so a zero RunBinding mints the
// same token GenerateDelegatedToken does.
type RunBinding struct {
	// RunID (#1815) — the `run_id` claim; see Claims.RunID.
	RunID string
	// TrackerConn (#1922) — the `tracker_conn` claim; see Claims.TrackerConn.
	// The caller has already validated it against Tenant's own connections.
	TrackerConn string
	// Tenant (#2268) — the `run_tenant` claim; see Claims.RunTenant. The
	// caller derives it from the dispatching caller's verified subject.
	Tenant string
}

// GenerateDelegatedTokenWithRun is GenerateDelegatedTokenWithID that also
// binds the run to a tracker connection (#1922) and to the tenant it was
// started for (#2268): run.TrackerConn, when non-empty, lands in the
// `tracker_conn` claim after the caller (RunAgentSkill) has already
// validated it against that tenant's own connections, and run.Tenant lands
// in the `run_tenant` claim — this function trusts its caller on both, the
// same way it trusts run.RunID. Empty fields stay off the wire (the Claims
// fields' omitempty), identical to every call site that doesn't bind them.
func (tm *TokenManager) GenerateDelegatedTokenWithRun(username string, roles []string, expiresIn time.Duration, act *Actor, run RunBinding, scopes ...string) (string, MintedID, error) {
	if err := validateActDepth(act); err != nil {
		return "", MintedID{}, fmt.Errorf("mint delegated token: %w", err)
	}
	return tm.generate(username, roles, scopes, "", expiresIn, act, run, "")
}

// generate is the shared implementation. tt may be the
// empty string for the legacy GenerateToken path; it
// stays omitempty on the wire so pre-1.6 token shapes are
// byte-identical for existing test fixtures. act is nil for
// every call site except GenerateDelegatedToken (#1677); nil
// stays omitempty on the wire too, so every other mint path's
// token shape is unaffected. runID is empty for every call site
// except GenerateDelegatedTokenWithID/WithRun (#1815); empty stays
// omitempty on the wire for the same reason. run.TrackerConn and
// run.Tenant are empty for every call site except
// GenerateDelegatedTokenWithRun (#1922, #2268); same omitempty
// reasoning. familyID is only ever non-empty for
// GenerateRefreshTokenInFamily's rotation call sites; for every other
// tt (including a fresh, family-starting refresh token) it's derived
// from the freshly minted jti below.
//
// Returns the MintedID (jti + expiry) alongside the signed token so callers
// that need to revoke what they minted don't have to re-parse it.
func (tm *TokenManager) generate(username string, roles, scopes []string, tt string, expiresIn time.Duration, act *Actor, run RunBinding, familyID string) (string, MintedID, error) {
	// SECURITY FIX: Enforce maximum expiry - no more non-expiring tokens
	if expiresIn <= 0 || expiresIn > tm.maxTokenExpiry {
		expiresIn = tm.maxTokenExpiry
	}

	jti, err := newJTI()
	if err != nil {
		return "", MintedID{}, fmt.Errorf("generate jti: %w", err)
	}

	var scopesClaim []string
	if len(scopes) > 0 {
		scopesClaim = scopes
	}

	// A refresh token with no explicit family (every fresh mint that
	// isn't a rotation continuation) starts its own family, keyed on
	// its own jti. Access/legacy tokens don't carry a family at all —
	// reuse detection only applies to the refresh-rotation chain.
	if tt == TokenTypeRefresh && familyID == "" {
		familyID = jti
	}

	now := time.Now()

	claims := Claims{
		Username:    username,
		Roles:       roles,
		Scopes:      scopesClaim,
		TokenType:   tt,
		Act:         act,
		RunID:       run.RunID,
		TrackerConn: run.TrackerConn,
		RunTenant:   run.Tenant,
		FamilyID:    familyID,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        jti,
			ExpiresAt: jwt.NewNumericDate(now.Add(expiresIn)),
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			Issuer:    tm.issuer,
			Audience:  jwt.ClaimStrings{tm.audience},
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString(tm.secretKey)
	if err != nil {
		return "", MintedID{}, err
	}
	// MintedID.ExpiresAt must equal the signed exp exactly: read it back from
	// the claims' NumericDate (which jwt.NewNumericDate already truncated to
	// jwt.TimePrecision), not from the pre-truncation time.Now().Add(ttl) —
	// those differ by up to a second.
	return signed, MintedID{JTI: jti, ExpiresAt: claims.ExpiresAt.Time}, nil
}

// newJTI returns a base64url-encoded 128-bit cryptographic
// random ID. 128 bits is enough that collisions never happen
// in practice (birthday-bound ~2^64 issuances), and base64url
// keeps the encoded form URL-safe and JWT-friendly.
func newJTI() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// errInvalidToken is the only token-validation error returned to
// clients. Keeping it generic prevents reconnaissance via error
// messages (which algorithm was tried, whether the signature or the
// expiry failed, etc.). The full reason is still logged server-side.
var errInvalidToken = fmt.Errorf("invalid token")

// ValidateToken validates a JWT token and returns claims.
//
// Hardening for zero-trust:
//
//   - Algorithm is pinned to HS256. Tokens this daemon issues are
//     always HS256 (see GenerateToken). Accepting any HMAC variant
//     (HS384, HS512) widens the attack surface for nothing — and the
//     loose check that was here previously left the door open to
//     library-level alg-confusion bugs if a dependency ever
//     regressed. See finding A-CRIT-3 in docs/security/.
//   - The error returned to clients is a generic "invalid token",
//     never leaking the offending algorithm name or the
//     library-level parse error. Full detail is still logged via
//     %w-wrapping at the caller's discretion.
func (tm *TokenManager) ValidateToken(tokenString string) (*Claims, error) {
	claims, err := tm.parseAndVerify(tokenString)
	if err != nil {
		return nil, err
	}

	// Phase 1.2 — revocation list check. We use a short
	// background timeout so a slow DB doesn't stall the
	// auth path. A DB outage fails *open* by design
	// (revocation is a kill-switch, not the primary auth
	// gate); a noisy log makes the failure visible without
	// taking the daemon down. Tokens issued before this
	// release lack a jti — IsRevoked short-circuits on
	// empty input.
	store := tm.revocationStore()
	if store == nil && tm.revocationPending.Load() && tm.revocationSkipLogged.CompareAndSwap(false, true) {
		log.Printf("WARNING: JWT revocation list is not installed yet (Postgres unavailable at startup): tokens are validated WITHOUT the revocation check until it installs in-process; readiness reports it NOT_SERVING (logged once per state change)")
	}
	if store != nil && claims.ID != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		revoked, rerr := store.IsRevoked(ctx, claims.ID)
		if rerr != nil {
			log.Printf("WARNING: revocation lookup failed for jti=%s: %v (allowing token; revocation list is the kill-switch, not the primary gate)", claims.ID, rerr)
		} else if revoked {
			return nil, errInvalidToken
		}
	}

	return claims, nil
}

// parseAndVerify checks signature (pinned to HS256), exp/nbf, iss/aud, and
// the #1677 act-depth guard — everything ValidateToken checks EXCEPT the
// revocation list. It does not consult the revocation list at all, so it
// returns the claims of an already-revoked-but-otherwise-valid token
// instead of the same generic error every other failure produces.
//
// General callers must keep using ValidateToken / ValidateAccessToken /
// ValidateRefreshToken, all of which enforce revocation. This exists only
// for ValidateRefreshTokenClaims, whose caller (the refresh-rotation path)
// needs to distinguish "this exact credential was already spent" from
// "never valid" — see that function's doc comment.
func (tm *TokenManager) parseAndVerify(tokenString string) (*Claims, error) {
	token, err := jwt.ParseWithClaims(tokenString, &Claims{}, func(token *jwt.Token) (interface{}, error) {
		// Pin to HS256 exactly. SigningMethodHS256.Alg() == "HS256".
		if token.Method.Alg() != jwt.SigningMethodHS256.Alg() {
			return nil, errInvalidToken
		}
		return tm.secretKey, nil
	},
		// Audit A-HIGH-1: iss and aud must match this daemon's
		// configuration. A token signed by the same key for a
		// different deployment or with a different intended audience
		// is now rejected.
		jwt.WithIssuer(tm.issuer),
		jwt.WithAudience(tm.audience),
	)

	if err != nil {
		return nil, errInvalidToken
	}

	claims, ok := token.Claims.(*Claims)
	if !ok || !token.Valid {
		return nil, errInvalidToken
	}

	// #1677 — defense in depth: GenerateDelegatedToken already refuses to
	// mint a chain past MaxActDepth, but reject one here too rather than
	// trust every future mint path to remember that. A missing Act (nil)
	// always passes — absence is the valid, backward-compatible case.
	if err := validateActDepth(claims.Act); err != nil {
		return nil, errInvalidToken
	}

	return claims, nil
}

// ValidateAccessToken validates a token AND enforces that
// the `tt` claim is either empty (pre-1.6 token, treated as
// access for backwards compat) or "access". A token marked
// "refresh" is REJECTED — it must not be usable for API
// calls. Wire this in the HTTP middleware once the daemon
// is ready to start enforcing the access/refresh split.
//
// Returns the same generic errInvalidToken on any failure
// (signature, expiry, type mismatch) — no reconnaissance
// detail leaks to the client.
func (tm *TokenManager) ValidateAccessToken(tokenString string) (*Claims, error) {
	claims, err := tm.ValidateToken(tokenString)
	if err != nil {
		return nil, err
	}
	if claims.TokenType != "" && claims.TokenType != TokenTypeAccess {
		return nil, errInvalidToken
	}
	return claims, nil
}

// ValidateRefreshToken validates a token AND enforces that
// `tt == "refresh"`. Used by the refresh-exchange RPC
// (Phase 1.6 part B). Rejects access tokens and pre-1.6
// tokens — only an explicit refresh token can be
// exchanged.
func (tm *TokenManager) ValidateRefreshToken(tokenString string) (*Claims, error) {
	claims, err := tm.ValidateToken(tokenString)
	if err != nil {
		return nil, err
	}
	if claims.TokenType != TokenTypeRefresh {
		return nil, errInvalidToken
	}
	return claims, nil
}

// ValidateRefreshTokenClaims validates a refresh token's signature, exp,
// iss/aud and tt claim like ValidateRefreshToken — but, via
// parseAndVerify, WITHOUT checking the revocation list.
//
// This exists for the RefreshToken RPC's reuse detection. Rotation makes
// every successfully-exchanged refresh token revoked by definition, so if
// ValidateRefreshToken (which enforces revocation) were used there, a
// replay of an already-rotated token would be rejected at this parse step
// with the same generic error as a malformed or expired one — before the
// rotation handler ever got a chance to see that the credential was
// specifically *reused*, which is the signal that should revoke the whole
// rotation family (see RevocationStore.RevokeFamily). The handler performs
// its own revocation check afterward, via RevokeClaim, and that check IS
// the reuse signal.
//
// Do not use this for anything that authenticates a request — an
// already-revoked token must never be treated as valid for API access.
// It exists solely so the rotation handler can read an already-spent
// token's claims (username, family id) to correlate and kill the chain.
func (tm *TokenManager) ValidateRefreshTokenClaims(tokenString string) (*Claims, error) {
	claims, err := tm.parseAndVerify(tokenString)
	if err != nil {
		return nil, err
	}
	if claims.TokenType != TokenTypeRefresh {
		return nil, errInvalidToken
	}
	return claims, nil
}

// RevokeToken adds the given claims' jti to the revocation
// list, using its exp claim as the cleanup horizon. Typically
// called from logout / admin-revoke flows after the claims
// have already been validated.
//
// Returns an error if the store is unconfigured (the caller
// is asking to revoke when there's no revocation list — that
// would silently no-op, which is dangerous).
func (tm *TokenManager) RevokeToken(ctx context.Context, claims *Claims, reason string) error {
	store := tm.revocationStore()
	if store == nil {
		return fmt.Errorf("revocation store not configured")
	}
	if claims == nil || claims.ID == "" {
		return fmt.Errorf("token has no jti — cannot revoke (pre-Phase-1.2 token?)")
	}
	exp := time.Time{}
	if claims.ExpiresAt != nil {
		exp = claims.ExpiresAt.Time
	}
	return store.Revoke(ctx, claims.ID, exp, reason)
}

// Context keys for storing authentication information
type contextKey string

const (
	ContextKeyUsername    contextKey = "username"
	ContextKeyRoles       contextKey = "roles"
	ContextKeyScopes      contextKey = "scopes"       // Phase 1.7b
	ContextKeyAct         contextKey = "act"          // #1677
	ContextKeyJTI         contextKey = "jti"          // #1678
	ContextKeyRunID       contextKey = "run_id"       // #1922
	ContextKeyTrackerConn contextKey = "tracker_conn" // #1922
	ContextKeyRunTenant   contextKey = "run_tenant"   // #2268
	ContextKeyTokenExpiry contextKey = "token_exp"    // #4678
)

// ContextWithClaims adds authentication claims to context
func ContextWithClaims(ctx context.Context, claims *Claims) context.Context {
	ctx = context.WithValue(ctx, ContextKeyUsername, claims.Username)
	ctx = context.WithValue(ctx, ContextKeyRoles, claims.Roles)
	if claims.Scopes != nil {
		ctx = context.WithValue(ctx, ContextKeyScopes, claims.Scopes)
	}
	if claims.Act != nil {
		ctx = context.WithValue(ctx, ContextKeyAct, claims.Act)
	}
	if claims.ID != "" {
		ctx = context.WithValue(ctx, ContextKeyJTI, claims.ID)
	}
	if claims.RunID != "" {
		ctx = context.WithValue(ctx, ContextKeyRunID, claims.RunID)
	}
	if claims.TrackerConn != "" {
		ctx = context.WithValue(ctx, ContextKeyTrackerConn, claims.TrackerConn)
	}
	if claims.RunTenant != "" {
		ctx = context.WithValue(ctx, ContextKeyRunTenant, claims.RunTenant)
	}
	if claims.ExpiresAt != nil {
		ctx = context.WithValue(ctx, ContextKeyTokenExpiry, claims.ExpiresAt.Time)
	}
	return ctx
}

// UsernameFromContext retrieves username from context
func UsernameFromContext(ctx context.Context) (string, bool) {
	username, ok := ctx.Value(ContextKeyUsername).(string)
	return username, ok
}

// RolesFromContext retrieves roles from context
func RolesFromContext(ctx context.Context) ([]string, bool) {
	roles, ok := ctx.Value(ContextKeyRoles).([]string)
	return roles, ok
}

// ScopesFromContext retrieves the JWT `scopes` claim from
// context. Returns (nil, false) when no scopes were carried —
// callers should treat as "no restriction" (the Phase 1.7
// backwards-compat path). Phase 1.7b.
func ScopesFromContext(ctx context.Context) ([]string, bool) {
	scopes, ok := ctx.Value(ContextKeyScopes).([]string)
	return scopes, ok
}

// ActFromContext retrieves the JWT `act` delegation claim from context.
// Returns (nil, false) when no delegation was carried — the
// backward-compatible "unattributed" case, valid for every non-derived
// token. #1677.
func ActFromContext(ctx context.Context) (*Actor, bool) {
	act, ok := ctx.Value(ContextKeyAct).(*Actor)
	return act, ok
}

// JTIFromContext retrieves the JWT `jti` claim from context. Returns ("",
// false) when no jti was carried. #1678.
func JTIFromContext(ctx context.Context) (string, bool) {
	jti, ok := ctx.Value(ContextKeyJTI).(string)
	return jti, ok
}

// RunIDFromContext retrieves the JWT `run_id` claim from context. Returns
// ("", false) when no run id was carried — every operator/human token, and
// every token minted before run binding (#1815) existed. #1922.
func RunIDFromContext(ctx context.Context) (string, bool) {
	runID, ok := ctx.Value(ContextKeyRunID).(string)
	return runID, ok
}

// TrackerConnFromContext retrieves the JWT `tracker_conn` claim from
// context. Returns ("", false) when no tracker connection binding was
// carried — every operator/human token, and every run not bound to one.
// #1922.
func TrackerConnFromContext(ctx context.Context) (string, bool) {
	conn, ok := ctx.Value(ContextKeyTrackerConn).(string)
	return conn, ok
}

// RunTenantFromContext retrieves the JWT `run_tenant` claim from context.
// Returns ("", false) when no run tenant was carried — every operator/human
// token, and every run token minted before #2268.
func RunTenantFromContext(ctx context.Context) (string, bool) {
	tenant, ok := ctx.Value(ContextKeyRunTenant).(string)
	return tenant, ok
}

// TokenExpiryFromContext retrieves the JWT `exp` claim from context.
// Returns false when the caller was not authenticated by a token. #4678.
func TokenExpiryFromContext(ctx context.Context) (time.Time, bool) {
	exp, ok := ctx.Value(ContextKeyTokenExpiry).(time.Time)
	return exp, ok
}
