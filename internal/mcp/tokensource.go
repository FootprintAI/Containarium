package mcp

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/footprintai/containarium/internal/client"
	"github.com/footprintai/containarium/internal/credentials"
)

// DoctorCommand is the CLI command a token error points the agent (or the
// human behind it) at. One constant so the error text, the README and the
// tests cannot drift from the cobra subcommand.
const DoctorCommand = "containarium mcp doctor"

// TokenSourceKind names where the MCP server gets its bearer token. The three
// kinds are the three rows of the precedence table in cmd/mcp-server/README.md.
type TokenSourceKind string

const (
	// TokenSourceNone: no token was found at startup.
	TokenSourceNone TokenSourceKind = ""
	// TokenSourceEnv: CONTAINARIUM_JWT_TOKEN, captured once at startup.
	TokenSourceEnv TokenSourceKind = "env"
	// TokenSourceFile: CONTAINARIUM_JWT_TOKEN_FILE, re-read per request.
	TokenSourceFile TokenSourceKind = "token_file"
	// TokenSourceCredentials: the ~/.containarium/credentials.json entry for
	// the server, re-read per request (#3975).
	TokenSourceCredentials TokenSourceKind = "credentials"
)

// TokenSource says which credential the MCP server uses. It never carries the
// token value, so it is always safe to print.
type TokenSource struct {
	Kind TokenSourceKind
	// Path is the token file (TokenSourceFile) or credentials.json
	// (TokenSourceCredentials).
	Path string
	// Server is the credentials.json entry looked up (TokenSourceCredentials).
	Server string
}

// Describe is a one-line, token-free description of the source.
func (s TokenSource) Describe() string {
	switch s.Kind {
	case TokenSourceEnv:
		return "CONTAINARIUM_JWT_TOKEN (environment variable, fixed at MCP server start)"
	case TokenSourceFile:
		return fmt.Sprintf("CONTAINARIUM_JWT_TOKEN_FILE %s (re-read on every request)", s.Path)
	case TokenSourceCredentials:
		return fmt.Sprintf("credentials.json entry for %s in %s (re-read on every request)", s.Server, s.Path)
	default:
		return "no token source configured"
	}
}

// readCredentialsToken reads the token for server out of the credentials file
// at path. A missing entry, an unreadable or malformed file, and an empty
// token are all errors: the credentials fallback never silently falls through
// to another source (#3975). credExpiry is the entry's recorded expiry, if any.
func readCredentialsToken(path, server string) (token string, credExpiry *time.Time, err error) {
	cf, err := credentials.Load(path)
	if err != nil {
		return "", nil, fmt.Errorf("credentials file %s is unreadable or malformed (%w); fix it or run `containarium login`; diagnose with `%s`", path, err, DoctorCommand)
	}
	_, creds, ok := cf.Lookup(server)
	if !ok {
		return "", nil, fmt.Errorf("credentials file %s has no entry for %s; run `containarium login`; diagnose with `%s`", path, server, DoctorCommand)
	}
	tok := strings.TrimSpace(creds.Token)
	if tok == "" {
		return "", nil, fmt.Errorf("credentials file %s has an empty token for %s; run `containarium login`; diagnose with `%s`", path, server, DoctorCommand)
	}
	return tok, creds.ExpiresAt, nil
}

// jwtExpiry returns the `exp` claim of a JWT, unverified (the daemon is the
// authority; this is only for the message). ok is false for a non-JWT such as
// a `ctnr_` API key, or a JWT without `exp`.
func jwtExpiry(token string) (time.Time, bool) {
	segments := strings.Split(token, ".")
	if len(segments) != 3 {
		return time.Time{}, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(segments[1])
	if err != nil {
		payload, err = base64.URLEncoding.DecodeString(segments[1])
		if err != nil {
			return time.Time{}, false
		}
	}
	var claims struct {
		Exp *float64 `json:"exp"`
	}
	if json.Unmarshal(payload, &claims) != nil || claims.Exp == nil {
		return time.Time{}, false
	}
	return time.Unix(int64(*claims.Exp), 0).UTC(), true
}

// TokenExpiry is the expiry of token from its own claims, falling back to the
// credentials.json entry's recorded expiry when the source is the credentials
// file and the token carries none.
func TokenExpiry(src TokenSource, token string) (time.Time, bool) {
	if t, ok := jwtExpiry(token); ok {
		return t, true
	}
	if src.Kind == TokenSourceCredentials {
		if _, exp, err := readCredentialsToken(src.Path, src.Server); err == nil && exp != nil {
			return exp.UTC(), true
		}
	}
	return time.Time{}, false
}

func describeExpiry(exp time.Time, now time.Time) string {
	d := now.Sub(exp).Round(time.Second)
	if d >= 0 {
		return fmt.Sprintf("expired at %s (%s ago)", exp.Format(time.RFC3339), d)
	}
	return fmt.Sprintf("expires at %s (in %s)", exp.Format(time.RFC3339), -d)
}

// authFailureHint is the sentence appended to a 401: which source the token
// came from, its expiry when known, and what to run. Never contains the token.
func authFailureHint(src TokenSource, token string, now time.Time) string {
	var b strings.Builder
	b.WriteString("MCP token source: ")
	b.WriteString(src.Describe())
	if exp, ok := TokenExpiry(src, token); ok {
		b.WriteString("; token " + describeExpiry(exp, now))
	} else {
		b.WriteString("; token carries no expiry claim")
	}
	b.WriteString("; run `" + DoctorCommand + "` for details")
	return b.String()
}

// AuthError is a 401 from the daemon, annotated with the token source. It
// unwraps to the original *client.HTTPStatusError, so errors.As callers and the
// "API error (status 401)" text are unchanged.
type AuthError struct {
	Cause *client.HTTPStatusError
	Hint  string
}

func (e *AuthError) Error() string { return e.Cause.Error() + " — " + e.Hint }
func (e *AuthError) Unwrap() error { return e.Cause }

// annotateAuthError wraps a 401 with the token source; any other error is
// returned unchanged. tokenFn reads the current token (best-effort).
func annotateAuthError(err error, src TokenSource, tokenFn func() (string, error), now time.Time) error {
	var se *client.HTTPStatusError
	if err == nil || !errors.As(err, &se) || se.Status != 401 {
		return err
	}
	var tok string
	if tokenFn != nil {
		tok, _ = tokenFn()
	}
	return &AuthError{Cause: se, Hint: authFailureHint(src, tok, now)}
}

// CredentialStatus is the state of one credential, without its value.
type CredentialStatus struct {
	Present bool
	Expiry  *time.Time
	Expired bool
	// Error is why the credential could not be read, if it could not.
	Error string
}

// Diagnosis is what `containarium mcp doctor` reports.
type Diagnosis struct {
	ServerURL string
	Source    TokenSource
	// MCP is the credential the MCP server would use right now.
	MCP CredentialStatus
	// CLI is the credentials.json entry the CLI itself would use.
	CLI CredentialStatus
	// SameCredential is true when MCP and CLI would send the same token.
	SameCredential bool
}

// Healthy reports whether the MCP server's credential looks usable.
func (d Diagnosis) Healthy() bool { return d.MCP.Present && !d.MCP.Expired && d.MCP.Error == "" }

func statusOf(token string, exp *time.Time, now time.Time) CredentialStatus {
	st := CredentialStatus{Present: token != ""}
	if exp != nil {
		e := exp.UTC()
		st.Expiry = &e
		st.Expired = !e.After(now)
	}
	return st
}

// Diagnose reports, from cfg, the source the MCP server would use, whether
// that credential is expired, and whether the CLI's own credential is valid.
func Diagnose(cfg *Config, credsPath string, now time.Time) Diagnosis {
	d := Diagnosis{ServerURL: cfg.ServerURL, Source: cfg.TokenSource}

	// The credential the MCP server would use.
	var mcpTok string
	var credExp *time.Time
	switch cfg.TokenSource.Kind {
	case TokenSourceEnv:
		mcpTok = cfg.JWTToken
	case TokenSourceFile:
		c := &Client{jwtTokenFile: cfg.TokenSource.Path}
		tok, err := c.readToken()
		if err != nil {
			d.MCP.Error = err.Error()
		}
		mcpTok = tok
	case TokenSourceCredentials:
		tok, exp, err := readCredentialsToken(cfg.TokenSource.Path, cfg.TokenSource.Server)
		if err != nil {
			d.MCP.Error = err.Error()
		}
		mcpTok, credExp = tok, exp
	default:
		d.MCP.Error = "no token found: set CONTAINARIUM_JWT_TOKEN or CONTAINARIUM_JWT_TOKEN_FILE, or run `containarium login`"
	}
	if exp, ok := jwtExpiry(mcpTok); ok {
		credExp = &exp
	}
	errMsg := d.MCP.Error
	d.MCP = statusOf(mcpTok, credExp, now)
	d.MCP.Error = errMsg

	// The credential the CLI would use: the credentials.json entry for the
	// same server.
	var cliTok string
	cf, err := credentials.Load(credsPath)
	switch {
	case err != nil:
		d.CLI.Error = err.Error()
	default:
		if _, c, ok := cf.Lookup(cfg.ServerURL); ok {
			cliTok = strings.TrimSpace(c.Token)
			exp := c.ExpiresAt
			if e, ok := jwtExpiry(cliTok); ok {
				exp = &e
			}
			d.CLI = statusOf(cliTok, exp, now)
		}
	}
	d.SameCredential = mcpTok != "" && mcpTok == cliTok
	return d
}
