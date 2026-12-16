package guardrailhook

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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
	"unicode/utf8"

	spb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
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
//
// A row is never kept for good (#4299). One that fails validation in the box,
// or a batch the server refuses for a reason a retry cannot change (a token it
// will not take, a request it calls invalid), is moved to the quarantine file,
// bounded like the spool, and the later batches are still sent. When it is
// full, a refused batch stays in the pending file and the flush fails; a row
// that failed validation can never be sent, so it is dropped and counted, and
// the flush fails without holding up the rows behind it. Only a failure that
// may pass (the network, a 5xx, a 408, 425 or 429, a control plane with no
// findings key) keeps the rows for the next flush. Each flush that fails writes
// its error to FlushErrorFileName, under the flush lock, since the hook
// discards a flush's output; a clean flush removes it.

const (
	sendingFile   = "findings.sending"
	flushLockFile = "flush.lock"
	// RejectedFileName is the quarantine: spool rows no flush will send, as
	// they were, one per line. It is never read back; an operator can inspect
	// it, or append it to the spool to send it again (docs/architecture/guardrail.md).
	RejectedFileName = "findings.rejected"
	// FlushErrorFileName holds the last failed flush's time and error, one
	// line. A flush that completes without one removes it.
	FlushErrorFileName = "flush.error"
	// SinkFieldMax is the longest type, tool name, session id or agent id a
	// finding may carry, in characters. A longer one fails validation.
	SinkFieldMax = 256
	// RejectedMaxBytes bounds the quarantine file, as the spool is bounded.
	RejectedMaxBytes = DefaultSpoolMaxBytes

	// DefaultSinkBatch is how many findings one request carries. The server
	// refuses more than this many in one request.
	DefaultSinkBatch = 100
	// SinkExcerptMax is the longest excerpt the server stores, in characters.
	SinkExcerptMax = 400

	// BoxTokenFileEnv names the file a run's token is in (docs/BOX-RUN-API.md).
	BoxTokenFileEnv = "CONTAINARIUM_JWT_TOKEN_FILE"
	// ServerURLEnv names the server the box reports to.
	ServerURLEnv = "CONTAINARIUM_SERVER_URL"

	// notEnforcingStampFile records, in the state directory, that the server
	// said the org does not enforce. Its modification time starts the back-off
	// and its content is a fingerprint of the token and org that were refused.
	notEnforcingStampFile = "flush.not-enforcing"
	// notEnforcingBackoff is how long no findings are sent after such a refusal.
	notEnforcingBackoff = time.Hour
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
	// Quarantined is how many rows were moved to RejectedFileName: a row
	// that failed validation (a kind the proto does not define, a field over
	// SinkFieldMax), or a batch the server refused for good. When it is full
	// a refused row is kept and an invalid one is dropped; either fails the
	// flush.
	Quarantined int
	// Kept is how many rows a failed flush left in the pending file for the
	// next one.
	Kept int
	// Skipped is true when there was no credential or server to report to;
	// the spool is untouched.
	Skipped bool
	// Busy is true when another flush was running.
	Busy bool
	// ErrorRecorded is true when the flush's error was written to
	// FlushErrorFileName.
	ErrorRecorded bool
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

// Flush posts the spool's findings to the server. It returns an error when
// rows were kept for a retry (the server or the network failed) or the server
// refused a batch for good, which is then quarantined; having nothing to send,
// nothing to send it with, an org that does not enforce, or a row that fails
// validation is not an error. An error is also written to FlushErrorFileName.
func Flush(ctx context.Context, cfg SinkConfig) (SinkResult, error) {
	if cfg.StateDir == "" {
		d, err := DefaultStateDir()
		if err != nil {
			return SinkResult{}, err
		}
		cfg.StateDir = d
	}
	return flush(ctx, cfg)
}

// withCounts ends a flush's error with what the flush did, so the recorded
// error never says more than happened.
func withCounts(res SinkResult, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w (sent %d, moved %d to %s, kept %d in %s, dropped %d)",
		err, res.Sent, res.Quarantined, RejectedFileName, res.Kept, sendingFile, res.Dropped)
}

// recordFlushOutcome writes a failed flush's error to the state directory, or
// removes the last one after a flush that ran clean, and reports whether it
// wrote the error. It runs under the flush lock, so a concurrent flush cannot
// overwrite or remove what this one wrote, except for a flush that could not
// take the lock at all: that error is written anyway, since the hook discards
// a background flush's output and a lasting lock failure would otherwise never
// be seen. Best effort: it never fails the flush.
func recordFlushOutcome(stateDir string, res SinkResult, err error, now time.Time) (written bool) {
	p := filepath.Join(stateDir, FlushErrorFileName)
	switch {
	case res.Busy:
	case err != nil:
		line := now.UTC().Format(time.RFC3339) + " " + strings.ReplaceAll(err.Error(), "\n", " ") + "\n"
		tmp := p + ".tmp"
		if os.WriteFile(tmp, []byte(line), 0o600) == nil {
			return os.Rename(tmp, p) == nil
		}
	case !res.Skipped:
		_ = os.Remove(p)
	}
	return false
}

func flush(ctx context.Context, cfg SinkConfig) (SinkResult, error) {
	var res SinkResult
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
	if err := ensureStateDir(cfg.StateDir); err != nil {
		return res, err
	}
	unlock, ok, err := acquireFlushLock(cfg.StateDir)
	if err != nil {
		err = fmt.Errorf("guardrail flush: lock: %w", err)
		res.ErrorRecorded = recordFlushOutcome(cfg.StateDir, res, err, time.Now())
		return res, err
	}
	if !ok {
		res.Busy = true
		return res, nil
	}
	defer unlock()
	// Recorded before the deferred unlock runs.
	res, err = flushLocked(ctx, cfg, token, org)
	err = withCounts(res, err)
	res.ErrorRecorded = recordFlushOutcome(cfg.StateDir, res, err, time.Now())
	return res, err
}

// flushLocked is one flush, under the flush lock.
func flushLocked(ctx context.Context, cfg SinkConfig, token, org string) (SinkResult, error) {
	var res SinkResult
	if !secureSinkURL(cfg.ServerURL) {
		return res, fmt.Errorf("guardrail flush: %q is not an https URL (or a loopback address); the box token is not sent over plain http", cfg.ServerURL)
	}
	endpoint := strings.TrimRight(cfg.ServerURL, "/") + "/v1/orgs/" + url.PathEscape(org) + "/guardrail/agent-traffic/findings"

	spool := filepath.Join(cfg.StateDir, spoolFile)
	pending := filepath.Join(cfg.StateDir, sendingFile)
	info, statErr := os.Stat(pending)
	retry := statErr == nil && info.Size() > 0 // a kept batch from an earlier flush
	raw, nothing, err := rotateSpool(ctx, spool, pending, cfg.StateDir)
	if err != nil || nothing {
		return res, err
	}
	lines := splitLines(raw)
	if len(lines) == 0 { // only blank lines: clear it for the next flush
		return res, rewritePending(pending, nil)
	}

	// An org that refused findings is not asked again until the back-off ends:
	// each retry would put excerpts and session ids in the gateway's logs for
	// nothing. The rows are discarded, as a refusal would discard them.
	stamp := filepath.Join(cfg.StateDir, notEnforcingStampFile)
	if notEnforcingBackoffActive(stamp, token, org, time.Now()) {
		res.Refused, res.Dropped = countDiscarded(lines)
		_ = os.Remove(pending)
		return res, nil
	}

	rejected := filepath.Join(cfg.StateDir, RejectedFileName)
	// quarantine moves rows to the quarantine file and returns those that did
	// not fit (or could not be written); they are never discarded.
	quarantine := func(rows [][]byte) [][]byte {
		n := appendRejected(rejected, rows)
		res.Quarantined += n
		return rows[n:]
	}
	// keep leaves rows in the pending file for the next flush and returns err.
	keep := func(rows [][]byte, err error) error {
		res.Kept = len(rows)
		if werr := rewritePending(pending, rows); werr != nil {
			err = errors.Join(err, werr)
		}
		return err
	}
	full := func(n int) error {
		return fmt.Errorf("guardrail flush: %s is full or not writable; %d rows that belong there were kept in %s", RejectedFileName, n, sendingFile)
	}
	var rejectErrs []error
	for len(lines) > 0 {
		var batch []*pb.AgentTrafficFindingReport
		var batchRows, invalid [][]byte
		used, dropped := 0, 0
		for used < len(lines) && len(batch) < cfg.MaxBatch {
			f, ok := mapSinkRecord(lines[used])
			switch {
			case !ok:
				dropped++
			case validSinkFinding(f) != nil:
				invalid = append(invalid, lines[used])
			default:
				batch = append(batch, f)
				batchRows = append(batchRows, lines[used])
			}
			used++
		}
		// A row that failed validation can never be sent: kept, it would only
		// block the rows behind it, so with no room it is dropped and counted.
		if left := quarantine(invalid); len(left) > 0 {
			res.Dropped += len(left)
			rejectErrs = append(rejectErrs, fmt.Errorf("guardrail flush: %s is full or not writable; %d invalid rows were dropped", RejectedFileName, len(left)))
		}
		if len(batch) > 0 {
			refused, err := postBatch(ctx, cfg.HTTP, endpoint, token, batch)
			var rej *rejectedError
			switch {
			case errors.As(err, &rej):
				left := quarantine(batchRows)
				rej.moved = len(batchRows) - len(left)
				rejectErrs = append(rejectErrs, rej)
				if len(left) > 0 {
					res.Dropped += dropped
					return res, withRejections(keep(append(left, lines[used:]...), full(len(left))), rejectErrs)
				}
			case err != nil:
				// Keep this batch and the rest; its quarantined and unsendable
				// rows are already accounted for.
				res.Dropped += dropped
				return res, withRejections(keep(append(batchRows, lines[used:]...), err), rejectErrs)
			case refused:
				// Every row left is discarded with the batch, so all are counted.
				res.Refused += len(batch)
				res.Dropped += dropped
				restRefused, restDropped := countDiscarded(lines[used:])
				res.Refused += restRefused
				res.Dropped += restDropped
				_ = os.WriteFile(stamp, []byte(notEnforcingFingerprint(token, org)), 0o600)
				rmErr := os.Remove(pending)
				if errors.Is(rmErr, os.ErrNotExist) {
					rmErr = nil
				} else if rmErr != nil {
					// The file was not removed, so its rows are still pending.
					// It is not rewritten: the rows are only counted.
					res.Kept = len(lines)
				}
				return res, withRejections(rmErr, rejectErrs)
			default:
				res.Sent += len(batch)
				_ = os.Remove(stamp)
			}
		}
		res.Dropped += dropped
		lines = lines[used:]
		if err := rewritePending(pending, lines); err != nil {
			return res, err
		}
	}
	// The pending file is drained. When it was a retry, rows spooled since are
	// still waiting; send them now, not at the next flush (#4295). Only a
	// retry follows up, so a spool that keeps growing cannot hold this flush.
	if !retry {
		return res, withRejections(nil, rejectErrs)
	}
	more, err := flushLocked(ctx, cfg, token, org)
	res.Sent += more.Sent
	res.Dropped += more.Dropped
	res.Refused += more.Refused
	res.Quarantined += more.Quarantined
	res.Kept += more.Kept
	return res, withRejections(err, rejectErrs)
}

// notEnforcingFingerprint identifies the box identity a refusal was for.
func notEnforcingFingerprint(token, org string) string {
	sum := sha256.Sum256([]byte(token + "\x00" + org))
	return hex.EncodeToString(sum[:])
}

// notEnforcingBackoffActive reports whether a refusal for this token and org
// is younger than the back-off. A stamp for another token or org, or an
// expired one, is removed.
func notEnforcingBackoffActive(stamp, token, org string, now time.Time) bool {
	info, err := os.Stat(stamp)
	if err != nil {
		return false
	}
	got, rerr := os.ReadFile(stamp) // #nosec G304 -- the sink's own stamp in its state directory
	if rerr != nil || string(got) != notEnforcingFingerprint(token, org) || now.Sub(info.ModTime()) >= notEnforcingBackoff {
		_ = os.Remove(stamp)
		return false
	}
	return true
}

// countDiscarded splits rows that are about to be discarded into those the
// server would have refused and those that were never sendable.
func countDiscarded(rows [][]byte) (refused, dropped int) {
	for _, r := range rows {
		if _, ok := mapSinkRecord(r); ok {
			refused++
		} else {
			dropped++
		}
	}
	return refused, dropped
}

// withRejections joins a flush's error with the rejections it quarantined.
func withRejections(err error, rejects []error) error {
	if len(rejects) == 0 {
		return err
	}
	return errors.Join(append([]error{err}, rejects...)...)
}

// rejectedError is a batch the server refused for a reason a retry cannot
// change; its rows are quarantined rather than kept.
type rejectedError struct{ status, moved int }

func (e *rejectedError) Error() string {
	return fmt.Sprintf("guardrail flush: server rejected a batch (%d); %d of its rows moved to %s", e.status, e.moved, RejectedFileName)
}

// rejectedForGood reports whether a non-2xx answer will not change on a retry:
// a 4xx other than a timeout or a rate limit. A FailedPrecondition is read
// before this, by its code.
func rejectedForGood(status int) bool {
	switch status {
	case http.StatusRequestTimeout, http.StatusTooEarly, http.StatusTooManyRequests:
		return false
	}
	return status >= 400 && status < 500
}

// validSinkFinding checks a finding against what the server can store, so a
// row it would refuse is never sent: a kind the proto defines, and the free
// text fields no longer than SinkFieldMax.
func validSinkFinding(f *pb.AgentTrafficFindingReport) error {
	if _, ok := pb.GuardrailKind_name[int32(f.GetKind())]; !ok || f.GetKind() == pb.GuardrailKind_GUARDRAIL_KIND_UNSPECIFIED {
		return fmt.Errorf("kind %d is not defined", f.GetKind())
	}
	for _, fv := range []struct{ name, value string }{
		{"type", f.GetType()}, {"toolName", f.GetToolName()}, {"sessionId", f.GetSessionId()}, {"agentId", f.GetAgentId()},
	} {
		if utf8.RuneCountInString(fv.value) > SinkFieldMax {
			return fmt.Errorf("%s is longer than %d characters", fv.name, SinkFieldMax)
		}
	}
	return nil
}

// appendRejected appends rows to the quarantine file and returns how many fit
// under RejectedMaxBytes; the rest are not written, and the caller keeps them.
func appendRejected(path string, rows [][]byte) int {
	if len(rows) == 0 {
		return 0
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- a fixed name under the state directory
	if err != nil {
		return 0
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return 0
	}
	start := info.Size()
	size, n := start, 0
	var buf bytes.Buffer
	// A write cut short can leave a torn last line; start on a fresh line so
	// it does not swallow the first row written now. Read back, the torn line
	// is not a record and is dropped.
	if start > 0 {
		last := make([]byte, 1)
		if _, err := f.ReadAt(last, start-1); err != nil {
			return 0
		}
		if last[0] != '\n' {
			buf.WriteByte('\n')
			size++
		}
	}
	for _, r := range rows {
		if size+int64(len(r))+1 > RejectedMaxBytes {
			break
		}
		buf.Write(r)
		buf.WriteByte('\n')
		size += int64(len(r)) + 1
		n++
	}
	if n == 0 {
		return 0
	}
	if _, err := f.Write(buf.Bytes()); err != nil {
		_ = f.Truncate(start) // leave no part of the rows the caller keeps
		return 0
	}
	return n
}

// rotateSpool renames the spool aside to pending, unless a pending file from a
// failed flush is still there, and returns pending's contents. It holds the
// spool lock throughout and releases it before returning, so no hook write can
// land in pending after it was read, and no network call waits on the lock
// (#4300). nothing is true when there is neither a pending file nor a spool.
func rotateSpool(ctx context.Context, spool, pending, dir string) (raw []byte, nothing bool, err error) {
	unlock, err := lockSpool(ctx, dir)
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
func postBatch(ctx context.Context, c *http.Client, endpoint, token string, batch []*pb.AgentTrafficFindingReport) (refused bool, err error) {
	body, err := marshalSinkRequest(&pb.ReportAgentTrafficFindingsRequest{Findings: batch})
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
	// The org not enforcing is FailedPrecondition, and only that: "this control
	// plane has no findings key" is Unavailable (a 503, kept for a retry). The
	// code is read, never the message, so a reworded message changes nothing.
	if resp.StatusCode == http.StatusBadRequest && gatewayCode(b) == codes.FailedPrecondition {
		return true, nil
	}
	if rejectedForGood(resp.StatusCode) {
		return false, &rejectedError{status: resp.StatusCode}
	}
	return false, fmt.Errorf("guardrail flush: server answered %d", resp.StatusCode)
}

// marshalSinkRequest writes the request as protojson with no insignificant
// whitespace, so the bytes sent do not vary from run to run (protojson adds
// spaces at random to stop callers relying on its output's form).
func marshalSinkRequest(req *pb.ReportAgentTrafficFindingsRequest) ([]byte, error) {
	b, err := protojson.Marshal(req)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := json.Compact(&out, b); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// gatewayCode is the gRPC code in a gateway error body (a google.rpc.Status),
// or codes.Unknown when the body is not one.
func gatewayCode(body []byte) codes.Code {
	var st spb.Status
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(body, &st); err != nil {
		return codes.Unknown
	}
	return codes.Code(st.GetCode()) // #nosec G115 -- a gRPC code; an out-of-range value matches no case
}

// mapSinkRecord maps one spool line to the server's finding, or reports that
// the server has no type for it. The mapping is closed: an unlisted source or
// outcome is dropped, never sent.
func mapSinkRecord(line []byte) (*pb.AgentTrafficFindingReport, bool) {
	var r pb.GuardrailHookRecord
	if err := protojson.Unmarshal(line, &r); err != nil {
		return nil, false
	}
	if r.GetKind() == pb.GuardrailKind_GUARDRAIL_KIND_UNSPECIFIED || r.GetType() == "" || r.GetObservedAt() == nil {
		return nil, false
	}
	var source pb.AgentTrafficSource
	switch r.GetSource() {
	case pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_PROMPT:
		source = pb.AgentTrafficSource_AGENT_TRAFFIC_SOURCE_USER_PROMPT
	case pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_TASK_NOTIFICATION:
		source = pb.AgentTrafficSource_AGENT_TRAFFIC_SOURCE_TASK_NOTIFICATION
	case pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_TOOL_RESULT:
		source = pb.AgentTrafficSource_AGENT_TRAFFIC_SOURCE_TOOL_RESULT
	case pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_INSTRUCTIONS:
		source = pb.AgentTrafficSource_AGENT_TRAFFIC_SOURCE_INSTRUCTIONS
	default: // a tool's input: the server has no source for it
		return nil, false
	}
	var outcome pb.AgentTrafficOutcome
	switch r.GetOutcome() {
	case pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_REDACTED:
		outcome = pb.AgentTrafficOutcome_AGENT_TRAFFIC_OUTCOME_REDACTED
	case pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_BLOCKED:
		outcome = pb.AgentTrafficOutcome_AGENT_TRAFFIC_OUTCOME_BLOCKED
	case pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_UNREDACTED_AT_BATCH:
		outcome = pb.AgentTrafficOutcome_AGENT_TRAFFIC_OUTCOME_UNREDACTED_AT_BATCH
	case pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_RECORDED:
		switch r.GetSource() {
		case pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_INSTRUCTIONS:
			outcome = pb.AgentTrafficOutcome_AGENT_TRAFFIC_OUTCOME_FOUND_IN_INSTRUCTIONS
		case pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_TOOL_RESULT:
			// Left in a structured tool result that could not be rewritten:
			// the value reached the model unredacted.
			outcome = pb.AgentTrafficOutcome_AGENT_TRAFFIC_OUTCOME_UNREDACTED_AT_BATCH
		default:
			return nil, false
		}
	default:
		return nil, false
	}
	f := &pb.AgentTrafficFindingReport{
		OccurredAt: r.GetObservedAt(),
		SessionId:  r.GetSessionId(),
		AgentId:    r.GetAgentId(),
		Path:       pb.AgentTrafficPath_AGENT_TRAFFIC_PATH_IN_BOX_HOOKS,
		Source:     source,
		ToolName:   r.GetToolName(),
		Kind:       r.GetKind(),
		Type:       r.GetType(),
		Outcome:    outcome,
	}
	// A blocked prompt's text is never stored, so the sink does not send it.
	if r.GetOutcome() != pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_BLOCKED {
		f.RedactedExcerpt = r.GetExcerpt()
		if rs := []rune(f.RedactedExcerpt); len(rs) > SinkExcerptMax {
			f.RedactedExcerpt, f.Truncated = string(rs[:SinkExcerptMax]), true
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
