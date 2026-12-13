package guardrailhook

import (
	"context"
	"encoding/base64"
	"encoding/json"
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

func lastBody(t *testing.T, f *sinkFixture) map[string][]map[string]any {
	t.Helper()
	select {
	case b := <-f.bodies:
		var m map[string][]map[string]any
		if err := json.Unmarshal([]byte(b), &m); err != nil {
			t.Fatalf("body is not JSON: %v\n%s", err, b)
		}
		return m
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
	got := lastBody(t, f)["findings"]
	if len(got) != 2 {
		t.Fatalf("findings = %d, want 2", len(got))
	}
	p := got[0]
	for k, want := range map[string]string{
		"path": "AGENT_TRAFFIC_PATH_IN_BOX_HOOKS", "source": "AGENT_TRAFFIC_SOURCE_USER_PROMPT",
		"kind": "GUARDRAIL_KIND_PII", "type": "EMAIL", "outcome": "AGENT_TRAFFIC_OUTCOME_REDACTED", "sessionId": "s1",
	} {
		if p[k] != want {
			t.Errorf("prompt finding %s = %v, want %s", k, p[k], want)
		}
	}
	if got[1]["source"] != "AGENT_TRAFFIC_SOURCE_TOOL_RESULT" || got[1]["redactedExcerpt"] != "key=[[API_KEY:ab12]]" {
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
	if n := len(lastBody(t, f)["findings"]); n != 1 {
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
	if ex, ok := lastBody(t, f)["findings"][0]["redactedExcerpt"]; ok && ex != "" {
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
	g := lastBody(t, f)["findings"][0]
	if n := len([]rune(g["redactedExcerpt"].(string))); n != 400 || g["truncated"] != true {
		t.Errorf("excerpt runes = %d, truncated = %v; want 400, true", n, g["truncated"])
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

// "No findings key on this control plane" shares the gRPC code with "the org is
// not enforcing", and must not delete the rows.
func TestFlush_AControlPlaneWithNoFindingsKeyKeepsTheRows(t *testing.T) {
	f := newSinkFixture(t)
	f.spool(t, promptRedacted())
	f.status.Store(http.StatusBadRequest)
	f.reply.Store(`{"code":9,"message":"the Guardrails findings log is not configured on this control plane (no findings sealer)"}`)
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

func TestFlush_OnlyOneFlushRunsAtATime(t *testing.T) {
	f := newSinkFixture(t)
	f.spool(t, promptRedacted())
	if err := os.WriteFile(filepath.Join(f.dir, flushLockFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := Flush(context.Background(), f.cfg)
	if err != nil || !res.Busy || f.posts.Load() != 0 {
		t.Fatalf("got %+v, %v, %d posts; want Busy, no error, no post", res, err, f.posts.Load())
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
