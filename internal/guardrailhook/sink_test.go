package guardrailhook

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

const sinkOrg = "11111111-2222-3333-4444-555555555555"

// sinkToken is an unsigned JWT-shaped string: the sink reads only the org
// claim, and the server is the one that verifies it.
func sinkToken(org string) string {
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	return enc(`{"alg":"none"}`) + "." + enc(`{"org_id":"`+org+`"}`) + "." + "sig"
}

type sinkFixture struct {
	dir, tokenFile string
	cfg            SinkConfig
	posts          atomic.Int32
	bodies         chan string
	status         atomic.Int32
	reply          atomic.Value // string: the body for a non-200 status
}

func newSinkFixture(t *testing.T) *sinkFixture {
	t.Helper()
	// Flush falls back to these when the config leaves them empty; a
	// configured dev box must not leak its real server or token into a test.
	t.Setenv(ServerURLEnv, "")
	t.Setenv(BoxTokenFileEnv, "")
	f := &sinkFixture{dir: t.TempDir(), bodies: make(chan string, 16)}
	if err := os.Chmod(f.dir, 0o700); err != nil { // the hook refuses a state directory open to others
		t.Fatal(err)
	}
	f.status.Store(http.StatusOK)
	f.reply.Store("")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.posts.Add(1)
		b, _ := io.ReadAll(r.Body)
		if r.Header.Get("Authorization") != "Bearer "+sinkToken(sinkOrg) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/v1/orgs/"+sinkOrg+"/guardrail/agent-traffic/findings" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		f.bodies <- string(b)
		if st := int(f.status.Load()); st != http.StatusOK {
			w.WriteHeader(st)
			_, _ = w.Write([]byte(f.reply.Load().(string)))
			return
		}
		_, _ = w.Write([]byte(`{"accepted":1,"dropped":0}`))
	}))
	t.Cleanup(srv.Close)
	f.tokenFile = filepath.Join(t.TempDir(), "box-token")
	if err := os.WriteFile(f.tokenFile, []byte(sinkToken(sinkOrg)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.cfg = SinkConfig{StateDir: f.dir, ServerURL: srv.URL, TokenFile: f.tokenFile}
	return f
}

func (f *sinkFixture) spool(t *testing.T, recs ...*pb.GuardrailHookRecord) {
	t.Helper()
	var sb strings.Builder
	for _, r := range recs {
		if r.ObservedAt == nil {
			r.ObservedAt = timestamppb.New(time.Date(2026, 12, 12, 1, 2, 3, 0, time.UTC))
		}
		b, err := protojson.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		sb.Write(b)
		sb.WriteByte('\n')
	}
	if err := os.WriteFile(filepath.Join(f.dir, spoolFile), []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

func rec(ev pb.GuardrailHookEvent, src pb.GuardrailHookSource, out pb.GuardrailHookOutcome, kind pb.GuardrailKind, typ, excerpt string) *pb.GuardrailHookRecord {
	return &pb.GuardrailHookRecord{SessionId: "s1", Event: ev, Source: src, Outcome: out, Kind: kind, Type: typ, Excerpt: excerpt}
}

func promptRedacted() *pb.GuardrailHookRecord {
	return rec(pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_WRAPPER, pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_PROMPT,
		pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_REDACTED, pb.GuardrailKind_GUARDRAIL_KIND_PII, "EMAIL", "")
}

func toolRedacted() *pb.GuardrailHookRecord {
	return rec(pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_POST_TOOL_USE, pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_TOOL_RESULT,
		pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_REDACTED, pb.GuardrailKind_GUARDRAIL_KIND_SECRET, "API_KEY", "key=[[API_KEY:ab12]]")
}

// lastBody decodes the last request body as the generated request type. An
// unknown field or enum name fails the decode, so a body that drifts from the
// published contract fails every test that reads it.
func lastBody(t *testing.T, f *sinkFixture) *pb.ReportAgentTrafficFindingsRequest {
	t.Helper()
	select {
	case b := <-f.bodies:
		var req pb.ReportAgentTrafficFindingsRequest
		if err := protojson.Unmarshal([]byte(b), &req); err != nil {
			t.Fatalf("body is not a ReportAgentTrafficFindingsRequest: %v\n%s", err, b)
		}
		return &req
	default:
		t.Fatal("no request was made")
		return nil
	}
}

func TestFlush_PostsTypedFindingsAndClearsTheSpool(t *testing.T) {
	f := newSinkFixture(t)
	f.spool(t, promptRedacted(), toolRedacted())

	res, err := Flush(context.Background(), f.cfg)
	if err != nil {
		t.Fatalf("Flush: %v", err)
	}
	if res.Sent != 2 || res.Dropped != 0 {
		t.Fatalf("result = %+v, want 2 sent, 0 dropped", res)
	}
	got := lastBody(t, f).GetFindings()
	if len(got) != 2 {
		t.Fatalf("findings = %d, want 2", len(got))
	}
	wantPrompt := &pb.AgentTrafficFindingReport{
		OccurredAt: timestamppb.New(time.Date(2026, 12, 12, 1, 2, 3, 0, time.UTC)),
		SessionId:  "s1",
		Path:       pb.AgentTrafficPath_AGENT_TRAFFIC_PATH_IN_BOX_HOOKS,
		Source:     pb.AgentTrafficSource_AGENT_TRAFFIC_SOURCE_USER_PROMPT,
		Kind:       pb.GuardrailKind_GUARDRAIL_KIND_PII,
		Type:       "EMAIL",
		Outcome:    pb.AgentTrafficOutcome_AGENT_TRAFFIC_OUTCOME_REDACTED,
	}
	if !proto.Equal(got[0], wantPrompt) {
		t.Errorf("prompt finding = %v, want %v", got[0], wantPrompt)
	}
	if got[1].GetSource() != pb.AgentTrafficSource_AGENT_TRAFFIC_SOURCE_TOOL_RESULT || got[1].GetRedactedExcerpt() != "key=[[API_KEY:ab12]]" {
		t.Errorf("tool finding = %v", got[1])
	}
	for _, name := range []string{spoolFile, sendingFile} {
		if _, err := os.Stat(filepath.Join(f.dir, name)); !os.IsNotExist(err) {
			t.Errorf("%s still exists after a clean flush (err=%v)", name, err)
		}
	}
}

func TestFlush_DropsAndCountsWhatTheServerHasNoTypeFor(t *testing.T) {
	f := newSinkFixture(t)
	coverage := rec(pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_POST_TOOL_BATCH, pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_TOOL_RESULT,
		pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_SKIPPED_BINARY, pb.GuardrailKind_GUARDRAIL_KIND_UNSPECIFIED, "", "")
	toolInput := rec(pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_PRE_TOOL_USE, pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_TOOL_INPUT,
		pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_REDACTED, pb.GuardrailKind_GUARDRAIL_KIND_SECRET, "API_KEY", "")
	f.spool(t, coverage, toolInput, promptRedacted())
	// A line that is not a record at all.
	sp := filepath.Join(f.dir, spoolFile)
	b, _ := os.ReadFile(sp)
	_ = os.WriteFile(sp, append(b, []byte("not json\n")...), 0o600)

	res, err := Flush(context.Background(), f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if res.Sent != 1 || res.Dropped != 3 {
		t.Fatalf("result = %+v, want 1 sent, 3 dropped", res)
	}
	if n := len(lastBody(t, f).GetFindings()); n != 1 {
		t.Errorf("posted %d findings, want only the typed one", n)
	}
}

func TestFlush_ABlockedPromptCarriesNoExcerpt(t *testing.T) {
	f := newSinkFixture(t)
	f.spool(t, rec(pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_USER_PROMPT_SUBMIT, pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_PROMPT,
		pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_BLOCKED, pb.GuardrailKind_GUARDRAIL_KIND_PII, "EMAIL", "mail [[EMAIL:2ec0]]"))
	if _, err := Flush(context.Background(), f.cfg); err != nil {
		t.Fatal(err)
	}
	if ex := lastBody(t, f).GetFindings()[0].GetRedactedExcerpt(); ex != "" {
		t.Errorf("a blocked prompt was sent with excerpt %q", ex)
	}
}

func TestFlush_CapsTheExcerptAtFourHundredCharacters(t *testing.T) {
	f := newSinkFixture(t)
	r := toolRedacted()
	r.Excerpt = strings.Repeat("é", 500)
	f.spool(t, r)
	if _, err := Flush(context.Background(), f.cfg); err != nil {
		t.Fatal(err)
	}
	g := lastBody(t, f).GetFindings()[0]
	if n := len([]rune(g.GetRedactedExcerpt())); n != 400 || !g.GetTruncated() {
		t.Errorf("excerpt runes = %d, truncated = %v; want 400, true", n, g.GetTruncated())
	}
}

func TestFlush_AFailedPostKeepsTheRowsForTheNextFlush(t *testing.T) {
	f := newSinkFixture(t)
	f.spool(t, promptRedacted())
	f.status.Store(http.StatusServiceUnavailable)
	if _, err := Flush(context.Background(), f.cfg); err == nil {
		t.Fatal("Flush returned nil on a 503")
	}
	if _, err := os.Stat(filepath.Join(f.dir, sendingFile)); err != nil {
		t.Fatalf("the unsent rows are not kept: %v", err)
	}
	f.status.Store(http.StatusOK)
	res, err := Flush(context.Background(), f.cfg)
	if err != nil || res.Sent != 1 {
		t.Fatalf("retry: %+v, %v; want 1 sent", res, err)
	}
	if _, err := os.Stat(filepath.Join(f.dir, sendingFile)); !os.IsNotExist(err) {
		t.Error("pending file kept after a successful retry")
	}
}

// The gateway answers FailedPrecondition with 400 and the gRPC code in the
// body, so the sink reads the code, not the status line.
func TestFlush_AnOrgThatDoesNotEnforceIsNotAnError(t *testing.T) {
	f := newSinkFixture(t)
	f.spool(t, promptRedacted())
	f.status.Store(http.StatusBadRequest)
	f.reply.Store(`{"code":9,"message":"agent traffic Guardrails is not enforced for this organization"}`)
	res, err := Flush(context.Background(), f.cfg)
	if err != nil {
		t.Fatalf("a refusal because the org is not enforcing must not be an error: %v", err)
	}
	if res.Refused != 1 {
		t.Errorf("result = %+v, want the refusal counted", res)
	}
	if _, err := os.Stat(filepath.Join(f.dir, sendingFile)); !os.IsNotExist(err) {
		t.Error("rows kept for a box whose org does not enforce")
	}
}

// A retried findings.sending must not leave the fresh spool waiting for a
// later flush (#4295).
func TestFlush_ARetriedPendingFileIsFollowedByTheFreshSpool(t *testing.T) {
	f := newSinkFixture(t)
	f.spool(t, promptRedacted())
	f.status.Store(http.StatusServiceUnavailable)
	if _, err := Flush(context.Background(), f.cfg); err == nil {
		t.Fatal("Flush returned nil on a 503")
	}
	f.spool(t, toolRedacted()) // a hook wrote after the failed flush
	f.status.Store(http.StatusOK)
	res, err := Flush(context.Background(), f.cfg)
	if err != nil || res.Sent != 2 {
		t.Fatalf("retry: %+v, %v; want the kept row and the fresh row both sent", res, err)
	}
	if _, err := os.Stat(filepath.Join(f.dir, spoolFile)); !os.IsNotExist(err) {
		t.Error("the fresh spool was left for a later flush")
	}
}

// A failed removal of the pending file after a refusal is an error, not a
// silent success that would resend the rows (#4295).
func TestFlush_ARefusalWhosePendingFileCannotBeRemovedIsAnError(t *testing.T) {
	f := newSinkFixture(t)
	f.spool(t, promptRedacted(), toolRedacted())
	f.status.Store(http.StatusBadRequest)
	f.reply.Store(`{"code":9,"message":"agent traffic Guardrails is not enforced for this organization"}`)
	pending := filepath.Join(f.dir, sendingFile)
	afterPendingRead = func() {
		// Make the pending path something os.Remove cannot delete.
		_ = os.Remove(pending)
		_ = os.Mkdir(pending, 0o700)
		_ = os.WriteFile(filepath.Join(pending, "x"), []byte("x"), 0o600)
	}
	t.Cleanup(func() { afterPendingRead = nil })
	res, err := Flush(context.Background(), f.cfg)
	if err == nil {
		t.Fatal("Flush returned nil although the pending file could not be removed")
	}
	// The rows are still pending, so Kept must say so and the error must agree.
	if res.Kept != 2 {
		t.Errorf("Kept = %d, want the 2 rows still pending", res.Kept)
	}
	if want := "kept 2 in " + sendingFile; !strings.Contains(err.Error(), want) {
		t.Errorf("error %q does not contain %q", err, want)
	}
}

// "No findings key on this control plane" is Unavailable (REST 503), a code of
// its own, and must not delete the rows.
func TestFlush_AControlPlaneWithNoFindingsKeyKeepsTheRows(t *testing.T) {
	f := newSinkFixture(t)
	f.spool(t, promptRedacted())
	f.status.Store(http.StatusServiceUnavailable)
	f.reply.Store(`{"code":14,"message":"the Guardrails findings log is not configured on this control plane (no findings sealer)"}`)
	if _, err := Flush(context.Background(), f.cfg); err == nil {
		t.Fatal("want an error so the rows are retried")
	}
	if _, err := os.Stat(filepath.Join(f.dir, sendingFile)); err != nil {
		t.Errorf("rows were discarded for a control plane that has no findings key: %v", err)
	}
}

func TestFlush_NeverSendsTheTokenOverPlainHTTPToARemoteHost(t *testing.T) {
	f := newSinkFixture(t)
	f.spool(t, promptRedacted())
	f.cfg.ServerURL = "http://example.com"
	if _, err := Flush(context.Background(), f.cfg); err == nil {
		t.Fatal("want a refusal for a plain http remote URL")
	}
	if f.posts.Load() != 0 {
		t.Error("a request was made")
	}
}

func TestFlush_NoCredentialLeavesTheSpoolAlone(t *testing.T) {
	for name, mod := range map[string]func(*SinkConfig){
		"no token file": func(c *SinkConfig) { c.TokenFile = filepath.Join(t.TempDir(), "missing") },
		"no server url": func(c *SinkConfig) { c.ServerURL = "" },
		"token no org":  func(c *SinkConfig) { _ = os.WriteFile(c.TokenFile, []byte("junk"), 0o600) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newSinkFixture(t)
			f.spool(t, promptRedacted())
			mod(&f.cfg)
			res, err := Flush(context.Background(), f.cfg)
			if err != nil || !res.Skipped {
				t.Fatalf("got %+v, %v; want Skipped and no error", res, err)
			}
			if _, err := os.Stat(filepath.Join(f.dir, spoolFile)); err != nil {
				t.Errorf("spool touched: %v", err)
			}
			if f.posts.Load() != 0 {
				t.Error("a request was made without a credential")
			}
		})
	}
}

func TestFlush_AStaleLockDoesNotStopTheSink(t *testing.T) {
	f := newSinkFixture(t)
	f.spool(t, promptRedacted())
	lock := filepath.Join(f.dir, flushLockFile)
	if err := os.WriteFile(lock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	_ = os.Chtimes(lock, old, old)
	if res, err := Flush(context.Background(), f.cfg); err != nil || res.Sent != 1 {
		t.Fatalf("got %+v, %v; want the row sent past a dead flusher's lock", res, err)
	}
}

// TestFlush_TwoFlushersNeverBothRun holds one flush in its request, with its
// lock file as old as a dead flusher's, and starts more: none may run (#4302).
func TestFlush_TwoFlushersNeverBothRun(t *testing.T) {
	f := newSinkFixture(t)
	f.spool(t, promptRedacted())
	var inFlight, maxInFlight atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	var first atomic.Bool
	f.cfg.HTTP = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		n := inFlight.Add(1)
		defer inFlight.Add(-1)
		for m := maxInFlight.Load(); n > m && !maxInFlight.CompareAndSwap(m, n); m = maxInFlight.Load() {
		}
		if first.CompareAndSwap(false, true) {
			close(entered)
			<-release
		}
		return http.DefaultTransport.RoundTrip(r)
	})}

	done := make(chan error, 1)
	go func() {
		_, err := Flush(context.Background(), f.cfg)
		done <- err
	}()
	<-entered
	// A flush can outlive any age a stale-lock rule would pick; its lock must
	// still hold.
	old := time.Now().Add(-time.Hour)
	_ = os.Chtimes(filepath.Join(f.dir, flushLockFile), old, old)
	f.spool(t, promptRedacted())

	const others = 8
	busy := make(chan bool, others)
	for i := 0; i < others; i++ {
		go func() {
			res, err := Flush(context.Background(), f.cfg)
			busy <- err == nil && res.Busy
		}()
	}
	for i := 0; i < others; i++ {
		if !<-busy {
			t.Error("a second flusher ran while the first held the lock")
		}
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("first flush: %v", err)
	}
	if got := maxInFlight.Load(); got != 1 {
		t.Errorf("flushers posting at once = %d, want 1", got)
	}
}

func TestFlush_AFailedBatchResendsOnlyTheUnsentRows(t *testing.T) {
	f := newSinkFixture(t)
	f.cfg.MaxBatch = 2
	f.spool(t, promptRedacted(), promptRedacted(), promptRedacted())
	var n atomic.Int32
	f.cfg.HTTP = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if n.Add(1) == 2 {
			return &http.Response{StatusCode: 500, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{}}, nil
		}
		return http.DefaultTransport.RoundTrip(r)
	})}
	if _, err := Flush(context.Background(), f.cfg); err == nil {
		t.Fatal("want an error from the failing second batch")
	}
	b, _ := os.ReadFile(filepath.Join(f.dir, sendingFile))
	if got := strings.Count(string(b), "\n"); got != 1 {
		t.Errorf("pending rows = %d, want only the 1 unsent", got)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The https check covers only the first URL, so a redirect is never followed:
// it could carry the box token over plain http, or turn the POST into a GET
// whose 200 would delete rows that were never delivered.
func TestFlush_ARedirectIsNotFollowedAndKeepsTheRows(t *testing.T) {
	for _, status := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect} {
		f := newSinkFixture(t)
		var followed atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/elsewhere" {
				followed.Add(1)
				return
			}
			http.Redirect(w, r, "/elsewhere", status)
		}))
		t.Cleanup(srv.Close)
		f.cfg.ServerURL = srv.URL
		f.spool(t, promptRedacted())

		if _, err := Flush(context.Background(), f.cfg); err == nil {
			t.Errorf("status %d: Flush reported success", status)
		}
		if n := followed.Load(); n != 0 {
			t.Errorf("status %d: the redirect was followed %d times", status, n)
		}
		if _, err := os.Stat(filepath.Join(f.dir, sendingFile)); err != nil {
			t.Errorf("status %d: the unsent rows are gone: %v", status, err)
		}
	}
}

// A pending file with no rows must not stop later findings from being sent.
func TestFlush_AnEmptyPendingFileDoesNotBlockTheSpool(t *testing.T) {
	f := newSinkFixture(t)
	if err := os.WriteFile(filepath.Join(f.dir, sendingFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	f.spool(t, promptRedacted())

	res, err := Flush(context.Background(), f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if res.Sent != 1 {
		t.Errorf("sent %d rows, want 1", res.Sent)
	}
}

// TestFlush_AnAppendRacingTheRotationIsKept is #4300: a hook that opened the
// spool before a flush renamed it, and writes after the flush read the renamed
// file, must not lose its row when the flush rewrites that file. The hook's
// open-to-write and the flush's rename-to-read share one lock, so either the
// row is in what the flush read, or it lands in the fresh spool.
func TestFlush_AnAppendRacingTheRotationIsKept(t *testing.T) {
	f := newSinkFixture(t)
	f.spool(t, promptRedacted())

	opened := make(chan struct{})
	flushRead := make(chan struct{})
	spoolPath := filepath.Join(f.dir, spoolFile)
	beforeAppendWrite = func(path string) {
		if path != spoolPath {
			return
		}
		close(opened)
		// Without the lock the flush renames and reads now; with it the flush
		// waits for this write, so only wait a moment for a read that cannot come.
		select {
		case <-flushRead:
		case <-time.After(300 * time.Millisecond):
		}
	}
	afterPendingRead = func() { close(flushRead) }
	t.Cleanup(func() { beforeAppendWrite, afterPendingRead = nil, nil })

	s := &state{dir: f.dir, now: time.Now}
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.appendRecord(toolRedacted())
	}()
	<-opened

	res, err := Flush(context.Background(), f.cfg)
	if err != nil {
		t.Fatalf("Flush: %v", err)
	}
	<-done

	left := 0
	for _, name := range []string{spoolFile, sendingFile} {
		if b, err := os.ReadFile(filepath.Join(f.dir, name)); err == nil {
			left += len(splitLines(b))
		}
	}
	if res.Sent+left != 2 {
		t.Fatalf("sent %d and %d left in the spool, want both rows accounted for (the hook's append was lost)", res.Sent, left)
	}
}

// TestFlush_TheSpoolLockIsFreeDuringThePost is #4300: a slow server must not
// hold up the hook, so the flush releases the spool lock before it posts.
func TestFlush_TheSpoolLockIsFreeDuringThePost(t *testing.T) {
	f := newSinkFixture(t)
	f.spool(t, promptRedacted())
	var appended atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := make(chan struct{})
		go func() {
			(&state{dir: f.dir, now: time.Now}).appendRecord(toolRedacted())
			close(got)
		}()
		select {
		case <-got:
			appended.Store(true)
		case <-time.After(2 * time.Second):
		}
		_, _ = w.Write([]byte(`{"accepted":1,"dropped":0}`))
	}))
	t.Cleanup(srv.Close)
	f.cfg.ServerURL = srv.URL

	res, err := Flush(context.Background(), f.cfg)
	if err != nil {
		t.Fatalf("Flush: %v", err)
	}
	if !appended.Load() {
		t.Fatal("a hook append waited on the spool lock while the flush was posting")
	}
	if res.Sent != 1 {
		t.Fatalf("sent %d, want the one row that was spooled before the flush", res.Sent)
	}
	b, err := os.ReadFile(filepath.Join(f.dir, spoolFile))
	if err != nil || len(splitLines(b)) != 1 {
		t.Fatalf("the row appended during the post is not in the fresh spool (err=%v)", err)
	}
}

func countLines(t *testing.T, path string) int {
	t.Helper()
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	return len(splitLines(b))
}

// A batch the server refuses for good (a token it will not take, a request it
// says is invalid) is moved to the quarantine file, the later batches are still
// sent, and the live spool is read again on the next flush (#4299).
func TestFlush_ABatchRejectedForGoodIsQuarantinedAndDoesNotBlockLaterBatches(t *testing.T) {
	for _, tc := range []struct {
		status int
		reply  string
	}{
		{http.StatusBadRequest, `{"code":3,"message":"proto: invalid value for enum field kind: \"99\""}`},
		{http.StatusUnauthorized, `{"code":16,"message":"invalid or expired token"}`},
		{http.StatusForbidden, `{"code":7,"message":"permission denied"}`},
		{http.StatusNotFound, `{"code":5,"message":"box not found"}`},
	} {
		f := newSinkFixture(t)
		f.cfg.MaxBatch = 1
		f.spool(t, promptRedacted(), toolRedacted(), promptRedacted())
		var n atomic.Int32
		f.cfg.HTTP = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if n.Add(1) == 1 {
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.reply)), Header: http.Header{}}, nil
			}
			return http.DefaultTransport.RoundTrip(r)
		})}

		res, err := Flush(context.Background(), f.cfg)
		if err == nil {
			t.Errorf("status %d: a rejected batch must be reported as an error", tc.status)
		}
		if res.Sent != 2 || res.Quarantined != 1 {
			t.Errorf("status %d: result = %+v, want 2 sent, 1 quarantined", tc.status, res)
		}
		if got := countLines(t, filepath.Join(f.dir, RejectedFileName)); got != 1 {
			t.Errorf("status %d: quarantined rows = %d, want 1", tc.status, got)
		}
		if _, err := os.Stat(filepath.Join(f.dir, sendingFile)); !os.IsNotExist(err) {
			t.Errorf("status %d: the pending file is kept after a rejection, blocking the spool (err=%v)", tc.status, err)
		}

		// The next flush reads the live spool.
		f.spool(t, promptRedacted())
		res, err = Flush(context.Background(), f.cfg)
		if err != nil || res.Sent != 1 {
			t.Errorf("status %d: next flush = %+v, %v; want the new row sent", tc.status, res, err)
		}
	}
}

// A server or network that fails for now keeps the rows; only a rejection for
// good quarantines them.
func TestFlush_ATransientFailureQuarantinesNothing(t *testing.T) {
	for _, status := range []int32{http.StatusRequestTimeout, http.StatusTooEarly, http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusBadGateway} {
		f := newSinkFixture(t)
		f.spool(t, promptRedacted())
		f.status.Store(status)
		res, err := Flush(context.Background(), f.cfg)
		if err == nil {
			t.Errorf("status %d: Flush returned nil", status)
		}
		if res.Quarantined != 0 || countLines(t, filepath.Join(f.dir, RejectedFileName)) != 0 {
			t.Errorf("status %d: rows quarantined on a transient failure: %+v", status, res)
		}
		if countLines(t, filepath.Join(f.dir, sendingFile)) != 1 {
			t.Errorf("status %d: the row was not kept for a retry", status)
		}
	}
}

// A row the server could not store fails validation in the box: it is never
// sent, so it can never make the server refuse a whole batch (#4299).
func TestFlush_AMalformedRowFailsValidationLocally(t *testing.T) {
	long := strings.Repeat("x", SinkFieldMax+1)
	for name, mod := range map[string]func(*pb.GuardrailHookRecord){
		"kind out of range":  func(r *pb.GuardrailHookRecord) { r.Kind = pb.GuardrailKind(99) },
		"negative kind":      func(r *pb.GuardrailHookRecord) { r.Kind = pb.GuardrailKind(-1) },
		"type too long":      func(r *pb.GuardrailHookRecord) { r.Type = long },
		"tool name too long": func(r *pb.GuardrailHookRecord) { r.ToolName = long },
		"session too long":   func(r *pb.GuardrailHookRecord) { r.SessionId = long },
		"agent too long":     func(r *pb.GuardrailHookRecord) { r.AgentId = long },
	} {
		t.Run(name, func(t *testing.T) {
			f := newSinkFixture(t)
			bad := toolRedacted()
			mod(bad)
			f.spool(t, bad, promptRedacted())

			res, err := Flush(context.Background(), f.cfg)
			if err != nil {
				t.Fatalf("Flush: %v", err)
			}
			if res.Sent != 1 || res.Quarantined != 1 {
				t.Errorf("result = %+v, want 1 sent, 1 quarantined", res)
			}
			got := lastBody(t, f).GetFindings()
			if len(got) != 1 || got[0].GetSource() != pb.AgentTrafficSource_AGENT_TRAFFIC_SOURCE_USER_PROMPT {
				t.Errorf("posted %v, want only the valid prompt finding", got)
			}
			if n := countLines(t, filepath.Join(f.dir, RejectedFileName)); n != 1 {
				t.Errorf("quarantined rows = %d, want 1", n)
			}
		})
	}
}

// A field at the limit is valid.
func TestFlush_AFieldAtTheLimitIsSent(t *testing.T) {
	f := newSinkFixture(t)
	r := toolRedacted()
	at := strings.Repeat("é", SinkFieldMax)
	r.Type, r.ToolName, r.SessionId, r.AgentId = at, at, at, at
	f.spool(t, r)
	res, err := Flush(context.Background(), f.cfg)
	if err != nil || res.Sent != 1 || res.Quarantined != 0 {
		t.Fatalf("got %+v, %v; want the row sent", res, err)
	}
}

// The hook starts flushes with their output discarded, so the last failure is
// written to the state directory, and a clean flush clears it (#4299).
func TestFlush_RecordsTheLastErrorInTheStateDir(t *testing.T) {
	f := newSinkFixture(t)
	f.spool(t, promptRedacted())
	f.status.Store(http.StatusServiceUnavailable)
	_, ferr := Flush(context.Background(), f.cfg)
	if ferr == nil {
		t.Fatal("Flush returned nil on a 503")
	}
	p := filepath.Join(f.dir, FlushErrorFileName)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("no last-error file: %v", err)
	}
	if !strings.Contains(string(b), ferr.Error()) {
		t.Errorf("last-error file = %q, want it to hold %q", b, ferr.Error())
	}
	if info, err := os.Stat(p); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("last-error file mode = %v, %v; want 0600", info.Mode().Perm(), err)
	}

	f.status.Store(http.StatusOK)
	if _, err := Flush(context.Background(), f.cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Errorf("the last-error file is kept after a clean flush (err=%v)", err)
	}
}

func TestFlush_RecordsARejectionInTheStateDir(t *testing.T) {
	f := newSinkFixture(t)
	f.spool(t, promptRedacted())
	f.status.Store(http.StatusUnauthorized)
	if _, err := Flush(context.Background(), f.cfg); err == nil {
		t.Fatal("Flush returned nil on a 401")
	}
	b, err := os.ReadFile(filepath.Join(f.dir, FlushErrorFileName))
	if err != nil || !strings.Contains(string(b), "401") || !strings.Contains(string(b), RejectedFileName) {
		t.Errorf("last-error file = %q, %v; want the 401 and where the rows went", b, err)
	}
}

// TestFlush_ALockFailureIsRecordedInTheStateDir: a flush that cannot take its
// lock for a reason other than another flush fails, and says why in the
// last-error file, since the hook discards a background flush's output (#4302).
func TestFlush_ALockFailureIsRecordedInTheStateDir(t *testing.T) {
	f := newSinkFixture(t)
	f.spool(t, promptRedacted())
	if err := os.Mkdir(filepath.Join(f.dir, flushLockFile), 0o700); err != nil {
		t.Fatal(err)
	}
	res, err := Flush(context.Background(), f.cfg)
	if err == nil || res.Busy {
		t.Fatalf("got %+v, %v; want a lock error, not Busy", res, err)
	}
	b, rerr := os.ReadFile(filepath.Join(f.dir, FlushErrorFileName))
	if rerr != nil || !strings.Contains(string(b), err.Error()) {
		t.Errorf("last-error file = %q, %v; want the lock error %q", b, rerr, err)
	}
	if f.posts.Load() != 0 {
		t.Error("a flush that holds no lock posted")
	}
}

// fillQuarantine fills the quarantine file to its cap.
func fillQuarantine(t *testing.T, dir string) {
	t.Helper()
	big := strings.Repeat("y", RejectedMaxBytes-1)
	if err := os.WriteFile(filepath.Join(dir, RejectedFileName), []byte(big+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The quarantine file is bounded like the spool. A row that fails validation
// can never be sent, so when it does not fit it is dropped and counted, the
// rows behind it are still sent, and the last error says so (#4299 review).
func TestFlush_TheQuarantineFileIsBounded(t *testing.T) {
	f := newSinkFixture(t)
	fillQuarantine(t, f.dir)
	bad := promptRedacted()
	bad.Kind = pb.GuardrailKind(99)
	f.spool(t, bad, promptRedacted(), toolRedacted())

	res, err := Flush(context.Background(), f.cfg)
	if err == nil {
		t.Fatal("a finding dropped for want of room must make the flush fail")
	}
	if res.Sent != 2 || res.Quarantined != 0 || res.Kept != 0 || res.Dropped != 1 {
		t.Errorf("result = %+v, want 2 sent, 0 quarantined, 0 kept, 1 dropped", res)
	}
	if _, err := os.Stat(filepath.Join(f.dir, sendingFile)); !os.IsNotExist(err) {
		t.Errorf("the malformed row was kept and blocks the spool (err=%v)", err)
	}
	if info, _ := os.Stat(filepath.Join(f.dir, RejectedFileName)); info.Size() > RejectedMaxBytes {
		t.Errorf("quarantine file grew to %d bytes", info.Size())
	}
	b, rerr := os.ReadFile(filepath.Join(f.dir, FlushErrorFileName))
	if rerr != nil {
		t.Fatalf("no last-error file: %v", rerr)
	}
	for _, want := range []string{"dropped 1", "kept 0", "moved 0", "1 invalid"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("last error %q does not say %q", b, want)
		}
	}
	if strings.Contains(string(b), "were kept") {
		t.Errorf("last error %q claims rows were kept", b)
	}
}

// runRecovery is the documented recovery step: append the quarantine to the
// spool and remove it.
func runRecovery(t *testing.T, dir string) {
	t.Helper()
	q, err := os.ReadFile(filepath.Join(dir, RejectedFileName))
	if err != nil {
		t.Fatal(err)
	}
	sp, err := os.OpenFile(filepath.Join(dir, spoolFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sp.Write(q); err != nil {
		t.Fatal(err)
	}
	_ = sp.Close()
	if err := os.Remove(filepath.Join(dir, RejectedFileName)); err != nil {
		t.Fatal(err)
	}
}

// The documented recovery step drains: after a full quarantine kept a batch
// the server refused, renewing access and appending the quarantine back sends
// everything on the next flushes, and a malformed row goes back to the
// quarantine instead of blocking.
func TestFlush_TheRecoveryStepDrains(t *testing.T) {
	f := newSinkFixture(t)
	fillQuarantine(t, f.dir)
	bad := promptRedacted()
	bad.Kind = pb.GuardrailKind(99)
	f.spool(t, promptRedacted(), toolRedacted())
	f.status.Store(http.StatusUnauthorized)
	if res, err := Flush(context.Background(), f.cfg); err == nil || res.Kept != 2 {
		t.Fatalf("setup: %+v, %v; want 2 kept and an error", res, err)
	}

	// The quarantine also holds a malformed row the operator appends back.
	bad.ObservedAt = timestamppb.New(time.Date(2026, 12, 12, 1, 2, 3, 0, time.UTC))
	b, _ := protojson.Marshal(bad)
	q, _ := os.OpenFile(filepath.Join(f.dir, RejectedFileName), os.O_APPEND|os.O_WRONLY, 0o600)
	_, _ = q.Write(append(b, '\n'))
	_ = q.Close()

	runRecovery(t, f.dir)
	f.status.Store(http.StatusOK)
	var sent, quarantined int
	for i := 0; i < 3; i++ {
		res, err := Flush(context.Background(), f.cfg)
		if err != nil {
			t.Fatalf("flush %d after recovery: %v", i, err)
		}
		sent += res.Sent
		quarantined += res.Quarantined
	}
	if sent != 2 || quarantined != 1 {
		t.Errorf("after recovery: %d sent, %d quarantined; want 2 and 1", sent, quarantined)
	}
	for _, name := range []string{sendingFile, spoolFile, FlushErrorFileName} {
		if _, err := os.Stat(filepath.Join(f.dir, name)); !os.IsNotExist(err) {
			t.Errorf("%s is left after recovery (err=%v)", name, err)
		}
	}
	if n := countLines(t, filepath.Join(f.dir, RejectedFileName)); n != 1 {
		t.Errorf("quarantine rows = %d, want only the malformed one", n)
	}
}

// A torn last line in the quarantine (a write cut short) does not swallow the
// next row appended there, and after recovery it is dropped as not a record
// while the rows around it are sent.
func TestFlush_ATornQuarantineLineIsSkipped(t *testing.T) {
	f := newSinkFixture(t)
	good, _ := protojson.Marshal(func() *pb.GuardrailHookRecord {
		r := promptRedacted()
		r.ObservedAt = timestamppb.New(time.Date(2026, 12, 12, 1, 2, 3, 0, time.UTC))
		return r
	}())
	torn := []byte(`{"event":"GUARDRAIL_HOOK_EVENT_WRAPPER","kind":"GUARD`)
	if err := os.WriteFile(filepath.Join(f.dir, RejectedFileName), append(append(good, '\n'), torn...), 0o600); err != nil {
		t.Fatal(err)
	}
	bad := toolRedacted()
	bad.Kind = pb.GuardrailKind(99)
	f.spool(t, bad)
	if res, err := Flush(context.Background(), f.cfg); err != nil || res.Quarantined != 1 {
		t.Fatalf("quarantine after a torn line: %+v, %v", res, err)
	}
	if n := countLines(t, filepath.Join(f.dir, RejectedFileName)); n != 3 {
		t.Errorf("quarantine lines = %d, want 3: the row appended after a torn line is on its own line", n)
	}

	runRecovery(t, f.dir)
	res, err := Flush(context.Background(), f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if res.Sent != 1 || res.Dropped != 1 || res.Quarantined != 1 {
		t.Errorf("result = %+v, want the good row sent, the torn line dropped, the malformed row quarantined", res)
	}
}

// A batch the server rejects for good while the quarantine is full stays in
// the pending file, and the last error does not claim it was moved.
func TestFlush_ARejectedBatchThatDoesNotFitIsKept(t *testing.T) {
	f := newSinkFixture(t)
	fillQuarantine(t, f.dir)
	f.spool(t, promptRedacted(), toolRedacted())
	f.status.Store(http.StatusUnauthorized)

	res, err := Flush(context.Background(), f.cfg)
	if err == nil {
		t.Fatal("Flush returned nil")
	}
	if res.Quarantined != 0 || res.Kept != 2 || res.Dropped != 0 {
		t.Errorf("result = %+v, want 0 quarantined, 2 kept, 0 dropped", res)
	}
	if n := countLines(t, filepath.Join(f.dir, sendingFile)); n != 2 {
		t.Errorf("pending rows = %d, want both kept", n)
	}
	b, _ := os.ReadFile(filepath.Join(f.dir, FlushErrorFileName))
	if strings.Contains(string(b), "were moved") || !strings.Contains(string(b), "moved 0") || !strings.Contains(string(b), "kept 2") {
		t.Errorf("last error %q, want it to say moved 0, kept 2 and no claim that rows were moved", b)
	}
}

// A secret left in a structured tool result (recorded, not rewritten) reached
// the model unredacted; the server types that as UNREDACTED_AT_BATCH.
func TestMapSinkRecord_ASecretLeftInAToolResultIsUnredactedAtBatch(t *testing.T) {
	r := rec(pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_POST_TOOL_USE, pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_TOOL_RESULT,
		pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_RECORDED, pb.GuardrailKind_GUARDRAIL_KIND_SECRET, "API_KEY", "")
	r.ObservedAt = timestamppb.New(time.Date(2026, 12, 12, 1, 2, 3, 0, time.UTC))
	line, err := protojson.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	f, ok := mapSinkRecord(line)
	if !ok {
		t.Fatal("the finding was dropped; want it sent")
	}
	if f.GetOutcome() != pb.AgentTrafficOutcome_AGENT_TRAFFIC_OUTCOME_UNREDACTED_AT_BATCH || f.GetSource() != pb.AgentTrafficSource_AGENT_TRAFFIC_SOURCE_TOOL_RESULT {
		t.Errorf("got outcome %v source %v", f.GetOutcome(), f.GetSource())
	}
}

// refuseOnce arms the fixture's server to say the org does not enforce, spools
// one row and flushes it, so a back-off stamp exists afterwards.
func refuseOnce(t *testing.T, f *sinkFixture) {
	t.Helper()
	f.status.Store(http.StatusBadRequest)
	f.reply.Store(`{"code":9,"message":"agent traffic Guardrails is not enforced for this organization"}`)
	f.spool(t, promptRedacted())
	if res, err := Flush(context.Background(), f.cfg); err != nil || res.Refused != 1 {
		t.Fatalf("first flush: %+v, %v; want 1 refused", res, err)
	}
}

func TestFlush_AfterARefusalNoFindingsAreSentUntilTheTTLExpires(t *testing.T) {
	f := newSinkFixture(t)
	refuseOnce(t, f)
	f.spool(t, promptRedacted(), toolRedacted())
	res, err := Flush(context.Background(), f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if f.posts.Load() != 1 {
		t.Errorf("posts = %d, want 1: a flush inside the back-off sent findings", f.posts.Load())
	}
	if res.Refused != 2 || res.Sent != 0 {
		t.Errorf("result = %+v, want the 2 discarded rows counted as refused", res)
	}
	if _, err := os.Stat(filepath.Join(f.dir, sendingFile)); !os.IsNotExist(err) {
		t.Error("rows kept during the back-off")
	}

	// Past the TTL the sink asks again, and an org that now enforces is served.
	stamp := filepath.Join(f.dir, notEnforcingStampFile)
	old := time.Now().Add(-2 * notEnforcingBackoff)
	if err := os.Chtimes(stamp, old, old); err != nil {
		t.Fatal(err)
	}
	f.status.Store(http.StatusOK)
	f.spool(t, promptRedacted())
	res, err = Flush(context.Background(), f.cfg)
	if err != nil || res.Sent != 1 {
		t.Fatalf("after the TTL: %+v, %v; want 1 sent", res, err)
	}
	if _, err := os.Stat(stamp); !os.IsNotExist(err) {
		t.Error("the stamp survived an accepted post")
	}
}

func TestFlush_ARefusalCountsEveryDiscardedRowNotJustTheBatch(t *testing.T) {
	f := newSinkFixture(t)
	f.cfg.MaxBatch = 1
	f.status.Store(http.StatusBadRequest)
	f.reply.Store(`{"code":9,"message":"agent traffic Guardrails is not enforced for this organization"}`)
	f.spool(t, promptRedacted(), promptRedacted(), promptRedacted())
	res, err := Flush(context.Background(), f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if res.Refused != 3 || f.posts.Load() != 1 {
		t.Errorf("refused = %d, posts = %d; want 3, 1", res.Refused, f.posts.Load())
	}
}

func TestFlush_ANewTokenClearsTheBackoff(t *testing.T) {
	f := newSinkFixture(t)
	refuseOnce(t, f)
	// A new token (here: another signature on the same org) is a new box
	// identity; the old refusal says nothing about it.
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	tok := enc(`{"alg":"none"}`) + "." + enc(`{"org_id":"`+sinkOrg+`"}`) + ".other"
	if err := os.WriteFile(f.cfg.TokenFile, []byte(tok), 0o600); err != nil {
		t.Fatal(err)
	}
	f.spool(t, promptRedacted())
	_, _ = Flush(context.Background(), f.cfg)
	if f.posts.Load() != 2 {
		t.Errorf("posts = %d, want 2: a changed token must be tried again", f.posts.Load())
	}
}

// The sink's source and outcome mapping is closed (#4273): each row below is
// either a typed pair the server stores or a row that is never sent.
func TestMapSinkRecord_SourceAndOutcomeMapping(t *testing.T) {
	const (
		prompt   = pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_PROMPT
		task     = pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_TASK_NOTIFICATION
		toolRes  = pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_TOOL_RESULT
		toolIn   = pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_TOOL_INPUT
		instr    = pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_INSTRUCTIONS
		redacted = pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_REDACTED
		recorded = pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_RECORDED
		atBatch  = pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_UNREDACTED_AT_BATCH
	)
	tests := []struct {
		name        string
		source      pb.GuardrailHookSource
		outcome     pb.GuardrailHookOutcome
		wantSource  pb.AgentTrafficSource
		wantOutcome pb.AgentTrafficOutcome // UNSPECIFIED: the row is not sent
	}{
		{"task notification, redacted", task, redacted, pb.AgentTrafficSource_AGENT_TRAFFIC_SOURCE_TASK_NOTIFICATION, pb.AgentTrafficOutcome_AGENT_TRAFFIC_OUTCOME_REDACTED},
		{"instructions, recorded", instr, recorded, pb.AgentTrafficSource_AGENT_TRAFFIC_SOURCE_INSTRUCTIONS, pb.AgentTrafficOutcome_AGENT_TRAFFIC_OUTCOME_FOUND_IN_INSTRUCTIONS},
		{"prompt, unredacted at batch", prompt, atBatch, pb.AgentTrafficSource_AGENT_TRAFFIC_SOURCE_USER_PROMPT, pb.AgentTrafficOutcome_AGENT_TRAFFIC_OUTCOME_UNREDACTED_AT_BATCH},
		{"tool result, unredacted at batch", toolRes, atBatch, pb.AgentTrafficSource_AGENT_TRAFFIC_SOURCE_TOOL_RESULT, pb.AgentTrafficOutcome_AGENT_TRAFFIC_OUTCOME_UNREDACTED_AT_BATCH},
		{"prompt, recorded", prompt, recorded, 0, 0},
		{"task notification, recorded", task, recorded, 0, 0},
		{"tool input, recorded", toolIn, recorded, 0, 0},
		{"tool input, redacted", toolIn, redacted, 0, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := rec(pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_POST_TOOL_USE, tc.source, tc.outcome, pb.GuardrailKind_GUARDRAIL_KIND_SECRET, "API_KEY", "")
			r.ObservedAt = timestamppb.New(time.Date(2026, 12, 12, 1, 2, 3, 0, time.UTC))
			line, err := protojson.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			got, ok := mapSinkRecord(line)
			if tc.wantOutcome == pb.AgentTrafficOutcome_AGENT_TRAFFIC_OUTCOME_UNSPECIFIED {
				if ok {
					t.Fatalf("sent %+v; want the row not sent", got)
				}
				return
			}
			if !ok {
				t.Fatal("the row was dropped; want it sent")
			}
			if got.GetSource() != tc.wantSource || got.GetOutcome() != tc.wantOutcome {
				t.Errorf("got source %v outcome %v; want %v %v", got.GetSource(), got.GetOutcome(), tc.wantSource, tc.wantOutcome)
			}
		})
	}
}

// A refusal discards the rows after the batch it refused too, counts the ones
// the server could have stored as refused and the rest as dropped, and leaves
// nothing in the pending file to be posted again.
func TestFlush_ARefusalDiscardsRowsBeyondTheBatchAndSplitsTheCount(t *testing.T) {
	f := newSinkFixture(t)
	f.cfg.MaxBatch = 1
	f.status.Store(http.StatusBadRequest)
	f.reply.Store(`{"code":9,"message":"agent traffic Guardrails is not enforced for this organization"}`)
	toolInput := rec(pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_POST_TOOL_USE, pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_TOOL_INPUT,
		pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_REDACTED, pb.GuardrailKind_GUARDRAIL_KIND_SECRET, "API_KEY", "")
	f.spool(t, promptRedacted(), toolInput, toolRedacted())
	res, err := Flush(context.Background(), f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if res.Refused != 2 || res.Dropped != 1 || res.Sent != 0 {
		t.Errorf("result = %+v; want 2 refused (one in the batch, one beyond it), 1 dropped", res)
	}
	if _, err := os.Stat(filepath.Join(f.dir, sendingFile)); !os.IsNotExist(err) {
		t.Errorf("rows beyond the refused batch were kept: %v", err)
	}
	// A later flush has nothing left to post, even past the back-off.
	stamp := filepath.Join(f.dir, notEnforcingStampFile)
	old := time.Now().Add(-2 * notEnforcingBackoff)
	if err := os.Chtimes(stamp, old, old); err != nil {
		t.Fatal(err)
	}
	f.status.Store(http.StatusOK)
	if res, err := Flush(context.Background(), f.cfg); err != nil || res.Sent != 0 || f.posts.Load() != 1 {
		t.Errorf("later flush: %+v, %v, posts %d; want nothing sent and one post in all", res, err, f.posts.Load())
	}
}

// The body the sink sends is the one the hand-written struct sent before the
// generated types replaced it (#4305): the same field names in the same order,
// the same enum value names, and the same omissions. wireBeforeGeneratedTypes
// was captured from the sink at f53dd0c7 for these three records.
const wireBeforeGeneratedTypes = `{"findings":[` +
	`{"occurredAt":"2026-12-12T01:02:03Z","sessionId":"s1","path":"AGENT_TRAFFIC_PATH_IN_BOX_HOOKS","source":"AGENT_TRAFFIC_SOURCE_USER_PROMPT","kind":"GUARDRAIL_KIND_PII","type":"EMAIL","outcome":"AGENT_TRAFFIC_OUTCOME_REDACTED"},` +
	`{"occurredAt":"2026-12-12T01:02:03.123456789Z","sessionId":"s1","agentId":"a1","path":"AGENT_TRAFFIC_PATH_IN_BOX_HOOKS","source":"AGENT_TRAFFIC_SOURCE_TOOL_RESULT","toolName":"Bash","kind":"GUARDRAIL_KIND_SECRET","type":"API_KEY","outcome":"AGENT_TRAFFIC_OUTCOME_REDACTED","redactedExcerpt":"key=[[API_KEY:ab12]]"},` +
	`{"occurredAt":"2026-12-12T01:02:03Z","sessionId":"s1","path":"AGENT_TRAFFIC_PATH_IN_BOX_HOOKS","source":"AGENT_TRAFFIC_SOURCE_INSTRUCTIONS","kind":"GUARDRAIL_KIND_SECRET","type":"API_KEY","outcome":"AGENT_TRAFFIC_OUTCOME_FOUND_IN_INSTRUCTIONS","redactedExcerpt":"` + "xxxxxxxxxx" + `","truncated":true}` +
	`]}`

func TestFlush_TheWireBodyIsUnchangedByTheGeneratedTypes(t *testing.T) {
	f := newSinkFixture(t)
	tool := toolRedacted()
	tool.AgentId, tool.ToolName = "a1", "Bash"
	tool.ObservedAt = timestamppb.New(time.Date(2026, 12, 12, 1, 2, 3, 123456789, time.UTC))
	instr := rec(pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_INSTRUCTIONS_LOADED, pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_INSTRUCTIONS,
		pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_RECORDED, pb.GuardrailKind_GUARDRAIL_KIND_SECRET, "API_KEY", strings.Repeat("x", SinkExcerptMax+1))
	f.spool(t, promptRedacted(), tool, instr)
	if _, err := Flush(context.Background(), f.cfg); err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(wireBeforeGeneratedTypes, `"xxxxxxxxxx"`, `"`+strings.Repeat("x", SinkExcerptMax)+`"`, 1)
	select {
	case got := <-f.bodies:
		if got != want {
			t.Errorf("body changed:\n got %s\nwant %s", got, want)
		}
	default:
		t.Fatal("no request was made")
	}
}

// A timestamp the old struct wrote with trailing zeros trimmed (".5Z") is now
// written as protojson writes it (".500Z"). Both are RFC 3339 and decode to the
// same instant, which is all the control plane's protojson decoder reads.
func TestFlush_ATimestampDecodesToTheSameInstantAsBefore(t *testing.T) {
	f := newSinkFixture(t)
	r := promptRedacted()
	at := time.Date(2026, 12, 12, 1, 2, 3, 500000000, time.UTC)
	r.ObservedAt = timestamppb.New(at)
	f.spool(t, r)
	if _, err := Flush(context.Background(), f.cfg); err != nil {
		t.Fatal(err)
	}
	var before pb.ReportAgentTrafficFindingsRequest
	old := `{"findings":[{"occurredAt":"2026-12-12T01:02:03.5Z","sessionId":"s1","path":"AGENT_TRAFFIC_PATH_IN_BOX_HOOKS","source":"AGENT_TRAFFIC_SOURCE_USER_PROMPT","kind":"GUARDRAIL_KIND_PII","type":"EMAIL","outcome":"AGENT_TRAFFIC_OUTCOME_REDACTED"}]}`
	if err := protojson.Unmarshal([]byte(old), &before); err != nil {
		t.Fatal(err)
	}
	if got := lastBody(t, f); !proto.Equal(got, &before) {
		t.Errorf("decoded body = %v, want %v", got, &before)
	}
}

// The refusal is read from the gRPC code alone (#4305): FailedPrecondition is
// "this org is not enforcing" whatever the message says, and every other code
// keeps its own handling whatever its message says.
func TestFlush_TheRefusalIsReadByCodeNotByMessage(t *testing.T) {
	tests := []struct {
		name        string
		status      int32
		reply       string
		wantRefused int
		wantErr     bool
		wantKept    bool
	}{
		{"failed precondition, reworded", http.StatusBadRequest, `{"code":9,"message":"agent-traffic mode is OFF"}`, 1, false, false},
		{"failed precondition, no message", http.StatusBadRequest, `{"code":9}`, 1, false, false},
		{"unavailable, with the old refusal wording", http.StatusServiceUnavailable, `{"code":14,"message":"agent traffic Guardrails is not enforced for this organization"}`, 0, true, true},
		{"invalid argument, with the old refusal wording", http.StatusBadRequest, `{"code":3,"message":"is not enforced"}`, 0, true, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newSinkFixture(t)
			f.spool(t, promptRedacted())
			f.status.Store(tc.status)
			f.reply.Store(tc.reply)
			res, err := Flush(context.Background(), f.cfg)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, want error %v", err, tc.wantErr)
			}
			if res.Refused != tc.wantRefused {
				t.Errorf("refused = %d, want %d (result %+v)", res.Refused, tc.wantRefused, res)
			}
			_, statErr := os.Stat(filepath.Join(f.dir, sendingFile))
			if kept := statErr == nil; kept != tc.wantKept {
				t.Errorf("rows kept = %v, want %v", kept, tc.wantKept)
			}
		})
	}
}
