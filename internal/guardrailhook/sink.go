package guardrailhook

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// The findings sink (#4260): `containarium guardrail flush` reads the
// findings spool and posts what the server can store to its report endpoint,
// as the box's own token. It creates and stores no credential: it reads the
// token the box already holds, and a user who cannot read one reports nothing.
//
// The spool is never edited in place. A flush renames it aside (the hook's
// appends keep going to a fresh file, so the spool's size cap still bounds the
// box), posts the renamed file in batches, and rewrites it to the rows not yet
// sent after each batch. A failed post leaves that file for the next flush; at
// most one such file exists.

const (
	sendingFile   = "findings.sending"
	flushLockFile = "flush.lock"

	// DefaultSinkBatch is how many findings one request carries. The server
	// refuses more than this many in one request.
	DefaultSinkBatch = 100
	// SinkExcerptMax is the longest excerpt the server stores, in characters.
	SinkExcerptMax = 400

	flushLockStale = 2 * time.Minute

	// BoxTokenFileEnv names the file a run's token is in (docs/BOX-RUN-API.md).
	BoxTokenFileEnv = "CONTAINARIUM_JWT_TOKEN_FILE"
	// ServerURLEnv names the server the box reports to.
	ServerURLEnv = "CONTAINARIUM_SERVER_URL"

	// grpcFailedPrecondition is how the gateway's error body says the org is
	// not enforcing Guardrails; the status line is 400, shared with every
	// invalid request, so the code is what is read.
	grpcFailedPrecondition = 9
	// notEnforcedMessage is the server's wording for an organisation that is
	// not on ENFORCE ("agent traffic Guardrails is not enforced for this
	// organization"). It is matched because the code is shared with "no
	// findings key configured"; a distinct code would remove the match.
	notEnforcedMessage = "is not enforced"
)

// SinkConfig is one flush's settings. Zero values take the defaults.
type SinkConfig struct {
	// StateDir is the hook's state directory (DefaultStateDir when empty).
	StateDir string
	// ServerURL is the server's base URL (ServerURLEnv when empty).
	ServerURL string
	// TokenFile is the box or run token (BoxTokenFileEnv, else
	// ~/.config/containarium/box-token, when empty).
	TokenFile string
	// MaxBatch is the findings per request (DefaultSinkBatch).
	MaxBatch int
	// HTTP is the client; a 10 second timeout by default.
	HTTP *http.Client
}

// SinkResult says what one flush did.
type SinkResult struct {
	// Sent is how many findings the server accepted a request for.
	Sent int
	// Dropped is how many spool rows were not sendable: a coverage row (no
	// finding kind), a value the server has no type for (a tool input), or a
	// line that is not a record. They are counted and discarded, never sent
	// as free text.
	Dropped int
	// Refused is how many findings the server declined because the org does
	// not enforce Guardrails. They are discarded: held back, they would
	// arrive late if the org later turned it on.
	Refused int
	// Skipped is true when there was no credential or server to report to;
	// the spool is untouched.
	Skipped bool
	// Busy is true when another flush was running.
	Busy bool
}

// sinkFinding is one finding in the server's request body. The enum values
// are the server's proto names.
type sinkFinding struct {
	OccurredAt string `json:"occurredAt"`
	SessionID  string `json:"sessionId,omitempty"`
	AgentID    string `json:"agentId,omitempty"`
	Path       string `json:"path"`
	Source     string `json:"source"`
	ToolName   string `json:"toolName,omitempty"`
	Kind       string `json:"kind"`
	Type       string `json:"type"`
	Outcome    string `json:"outcome"`
	Excerpt    string `json:"redactedExcerpt,omitempty"`
	Truncated  bool   `json:"truncated,omitempty"`
}

type sinkRequest struct {
	Findings []sinkFinding `json:"findings"`
}

type gatewayError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// DefaultSinkTokenFile is the token a flush presents when none is named.
func DefaultSinkTokenFile() string {
	if p := os.Getenv(BoxTokenFileEnv); p != "" {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".config", "containarium", "box-token")
}

// Flush posts the spool's findings to the server. It returns an error only
// when rows were kept for a retry (the server or the network failed, or the
// token was refused); having nothing to send, nothing to send it with, or an
// org that does not enforce is not an error.
func Flush(ctx context.Context, cfg SinkConfig) (SinkResult, error) {
	var res SinkResult
	if cfg.StateDir == "" {
		d, err := DefaultStateDir()
		if err != nil {
			return res, err
		}
		cfg.StateDir = d
	}
	if cfg.ServerURL == "" {
		cfg.ServerURL = os.Getenv(ServerURLEnv)
	}
	if cfg.TokenFile == "" {
		cfg.TokenFile = DefaultSinkTokenFile()
	}
	if cfg.MaxBatch <= 0 || cfg.MaxBatch > DefaultSinkBatch {
		cfg.MaxBatch = DefaultSinkBatch
	}
	if cfg.HTTP == nil {
		cfg.HTTP = &http.Client{Timeout: 10 * time.Second}
	}
	// Never follow a redirect: only the first URL is checked for https, and a
	// redirected POST can become a GET whose 200 would delete unsent rows.
	client := *cfg.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	cfg.HTTP = &client

	token, org := readSinkToken(cfg.TokenFile)
	if cfg.ServerURL == "" || token == "" || org == "" {
		res.Skipped = true
		return res, nil
	}
	if !secureSinkURL(cfg.ServerURL) {
		return res, fmt.Errorf("guardrail flush: %q is not an https URL (or a loopback address); the box token is not sent over plain http", cfg.ServerURL)
	}
	endpoint := strings.TrimRight(cfg.ServerURL, "/") + "/v1/orgs/" + url.PathEscape(org) + "/guardrail/agent-traffic/findings"

	if err := ensureStateDir(cfg.StateDir); err != nil {
		return res, err
	}
	unlock, ok := acquireFlushLock(filepath.Join(cfg.StateDir, flushLockFile))
	if !ok {
		res.Busy = true
		return res, nil
	}
	defer unlock()

	spool := filepath.Join(cfg.StateDir, spoolFile)
	pending := filepath.Join(cfg.StateDir, sendingFile)
	raw, nothing, err := rotateSpool(spool, pending, cfg.StateDir)
	if err != nil || nothing {
		return res, err
	}
	lines := splitLines(raw)
	if len(lines) == 0 { // only blank lines: clear it for the next flush
		return res, rewritePending(pending, nil)
	}

	for len(lines) > 0 {
		var batch []sinkFinding
		used, dropped := 0, 0
		for used < len(lines) && len(batch) < cfg.MaxBatch {
			if f, ok := mapSinkRecord(lines[used]); ok {
				batch = append(batch, f)
			} else {
				dropped++
			}
			used++
		}
		if len(batch) > 0 {
			refused, err := postBatch(ctx, cfg.HTTP, endpoint, token, batch)
			if err != nil {
				return res, err
			}
			if refused {
				res.Refused += len(batch)
				res.Dropped += dropped
				_ = os.Remove(pending)
				return res, nil
			}
			res.Sent += len(batch)
		}
		res.Dropped += dropped
		lines = lines[used:]
		if err := rewritePending(pending, lines); err != nil {
			return res, err
		}
	}
	return res, nil
}

// rotateSpool renames the spool aside to pending, unless a pending file from a
// failed flush is still there, and returns pending's contents. It holds the
// spool lock throughout and releases it before returning, so no hook write can
// land in pending after it was read, and no network call waits on the lock
// (#4300). nothing is true when there is neither a pending file nor a spool.
func rotateSpool(spool, pending, dir string) (raw []byte, nothing bool, err error) {
	unlock, err := lockSpool(dir)
	if err != nil {
		return nil, false, err
	}
	defer unlock()
	// A pending file with no rows would otherwise be kept for good, and the
	// spool would never be picked up again.
	if info, err := os.Stat(pending); err == nil && info.Size() == 0 {
		if err := os.Remove(pending); err != nil {
			return nil, false, err
		}
	}
	if _, err := os.Stat(pending); errors.Is(err, os.ErrNotExist) {
		if err := os.Rename(spool, pending); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, true, nil
			}
			return nil, false, err
		}
	}
	raw, err = os.ReadFile(pending) // #nosec G304 -- a fixed name under the state directory
	if err != nil {
		return nil, false, err
	}
	if afterPendingRead != nil {
		afterPendingRead()
	}
	return raw, false, nil
}

// afterPendingRead, when set by a test, runs once Flush has read the pending
// file (#4300).
var afterPendingRead func()

func splitLines(b []byte) [][]byte {
	var out [][]byte
	for _, l := range bytes.Split(b, []byte{'\n'}) {
		if len(bytes.TrimSpace(l)) > 0 {
			out = append(out, l)
		}
	}
	return out
}

// rewritePending leaves only the rows not yet sent, or removes the file.
func rewritePending(path string, lines [][]byte) error {
	if len(lines) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(bytes.Join(lines, []byte{'\n'}), '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// postBatch sends one request. refused is true when the server says the org
// does not enforce Guardrails; any other failure is an error.
func postBatch(ctx context.Context, c *http.Client, endpoint, token string, batch []sinkFinding) (refused bool, err error) {
	body, err := json.Marshal(sinkRequest{Findings: batch})
	if err != nil {
		return false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.Do(req)
	if err != nil {
		return false, fmt.Errorf("guardrail flush: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode/100 == 2 {
		return false, nil
	}
	var ge gatewayError
	// The same code also says "this control plane has no findings key", which
	// is not a reason to discard rows: only the enforce message is.
	if resp.StatusCode == http.StatusBadRequest && json.Unmarshal(b, &ge) == nil && ge.Code == grpcFailedPrecondition &&
		strings.Contains(ge.Message, notEnforcedMessage) {
		return true, nil
	}
	return false, fmt.Errorf("guardrail flush: server answered %d", resp.StatusCode)
}

// mapSinkRecord maps one spool line to the server's finding, or reports that
// the server has no type for it. The mapping is closed: an unlisted source or
// outcome is dropped, never sent as a string.
func mapSinkRecord(line []byte) (sinkFinding, bool) {
	var r pb.GuardrailHookRecord
	if err := protojson.Unmarshal(line, &r); err != nil {
		return sinkFinding{}, false
	}
	if r.GetKind() == pb.GuardrailKind_GUARDRAIL_KIND_UNSPECIFIED || r.GetType() == "" || r.GetObservedAt() == nil {
		return sinkFinding{}, false
	}
	var source string
	switch r.GetSource() {
	case pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_PROMPT:
		source = "AGENT_TRAFFIC_SOURCE_USER_PROMPT"
	case pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_TASK_NOTIFICATION:
		source = "AGENT_TRAFFIC_SOURCE_TASK_NOTIFICATION"
	case pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_TOOL_RESULT:
		source = "AGENT_TRAFFIC_SOURCE_TOOL_RESULT"
	case pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_INSTRUCTIONS:
		source = "AGENT_TRAFFIC_SOURCE_INSTRUCTIONS"
	default: // a tool's input: the server has no source for it
		return sinkFinding{}, false
	}
	var outcome string
	switch r.GetOutcome() {
	case pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_REDACTED:
		outcome = "AGENT_TRAFFIC_OUTCOME_REDACTED"
	case pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_BLOCKED:
		outcome = "AGENT_TRAFFIC_OUTCOME_BLOCKED"
	case pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_UNREDACTED_AT_BATCH:
		outcome = "AGENT_TRAFFIC_OUTCOME_UNREDACTED_AT_BATCH"
	case pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_MARKER_IN_TOOL_INPUT:
		outcome = "AGENT_TRAFFIC_OUTCOME_MARKER_WRITTEN_LITERALLY"
	case pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_RECORDED:
		if r.GetSource() != pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_INSTRUCTIONS {
			return sinkFinding{}, false
		}
		outcome = "AGENT_TRAFFIC_OUTCOME_FOUND_IN_INSTRUCTIONS"
	default:
		return sinkFinding{}, false
	}
	f := sinkFinding{
		OccurredAt: r.GetObservedAt().AsTime().UTC().Format(time.RFC3339Nano),
		SessionID:  r.GetSessionId(),
		AgentID:    r.GetAgentId(),
		Path:       "AGENT_TRAFFIC_PATH_IN_BOX_HOOKS",
		Source:     source,
		ToolName:   r.GetToolName(),
		Kind:       r.GetKind().String(),
		Type:       r.GetType(),
		Outcome:    outcome,
	}
	// A blocked prompt's text is never stored, so the sink does not send it.
	if r.GetOutcome() != pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_BLOCKED {
		f.Excerpt = r.GetExcerpt()
		if rs := []rune(f.Excerpt); len(rs) > SinkExcerptMax {
			f.Excerpt, f.Truncated = string(rs[:SinkExcerptMax]), true
		}
	}
	return f, true
}

// readSinkToken returns the token and the organisation id in its claims. The
// signature is not checked here: the server verifies it and refuses an org
// that is not the token's own.
func readSinkToken(path string) (token, org string) {
	if path == "" {
		return "", ""
	}
	b, err := os.ReadFile(path) // #nosec G304 -- the box's own token file, named by the caller or the environment
	if err != nil {
		return "", ""
	}
	token = strings.TrimSpace(string(b))
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", ""
	}
	var claims struct {
		OrgID string `json:"org_id"`
	}
	if json.Unmarshal(payload, &claims) != nil || claims.OrgID == "" {
		return "", ""
	}
	return token, claims.OrgID
}

// acquireFlushLock takes the flush lock, replacing one a dead flusher left
// (older than flushLockStale). ok is false while another flush holds it.
func acquireFlushLock(path string) (unlock func(), ok bool) {
	for attempt := 0; attempt < 2; attempt++ {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 -- a fixed name under the state directory
		if err == nil {
			_ = f.Close()
			return func() { _ = os.Remove(path) }, true
		}
		info, serr := os.Stat(path)
		if serr != nil || time.Since(info.ModTime()) < flushLockStale {
			if serr != nil {
				continue
			}
			return nil, false
		}
		_ = os.Remove(path)
	}
	return nil, false
}

// secureSinkURL accepts an https URL, or http only to a loopback host (a local
// engine or test server): the box token is a bearer credential.
func secureSinkURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	if u.Scheme != "http" {
		return false
	}
	h := u.Hostname()
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
