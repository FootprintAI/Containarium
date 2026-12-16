package client

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"github.com/footprintai/containarium/pkg/version"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// trackBody records whether it was read to EOF and closed, so a test can
// assert drainClose's drain-before-close behaviour.
type trackBody struct {
	r         io.Reader
	readToEOF bool
	closed    bool
}

func (b *trackBody) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if err == io.EOF {
		b.readToEOF = true
	}
	return n, err
}

func (b *trackBody) Close() error {
	b.closed = true
	return nil
}

// TestDrainClose_DrainsThenCloses guards the HTTP/2 hygiene fix
// (FootprintAI/Containarium#422): a response body must be drained to EOF
// before Close so Go doesn't emit a stream-cancelling RST_STREAM/PING that
// a fronting edge (Cloudflare) treats as abusive.
func TestDrainClose_DrainsThenCloses(t *testing.T) {
	body := &trackBody{r: strings.NewReader("unread payload")}
	drainClose(&http.Response{Body: body})
	if !body.readToEOF {
		t.Error("drainClose must read the body to EOF before closing")
	}
	if !body.closed {
		t.Error("drainClose must close the body")
	}
}

// TestDrainClose_NilSafe: drainClose must tolerate a nil response or body
// (some methods return early before assigning resp).
func TestDrainClose_NilSafe(t *testing.T) {
	drainClose(nil)
	drainClose(&http.Response{})
}

// TestNewHTTPClient_PinsHTTP1 is the regression guard for
// FootprintAI/Containarium#422: the REST client must NOT negotiate
// HTTP/2. A long-running container create carried on an HTTP/2
// connection through a fronting TLS edge intermittently resets with
// `remote error: tls: internal error` (the box is provisioned; only the
// response connection dies), while the same request over HTTP/1.1 is
// clean. The fix clears TLSNextProto on a cloned default transport — the
// documented way to force HTTP/1.1 — so this asserts the transport is
// pinned and h2 cannot be auto-enabled.
func TestNewHTTPClient_PinsHTTP1(t *testing.T) {
	c, err := NewHTTPClient("https://example.test", "tok")
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	guarded, ok := c.httpClient.Transport.(interface{ Unwrap() http.RoundTripper })
	if !ok {
		t.Fatalf("expected the token guard, got %T", c.httpClient.Transport)
	}
	tr, ok := guarded.Unwrap().(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", guarded.Unwrap())
	}
	if tr.ForceAttemptHTTP2 {
		t.Error("ForceAttemptHTTP2 must be false to keep HTTP/2 off")
	}
	// A non-nil but empty TLSNextProto is what disables HTTP/2 auto-upgrade:
	// net/http only installs the h2 ALPN handler when TLSNextProto is nil.
	if tr.TLSNextProto == nil {
		t.Fatal("TLSNextProto must be non-nil (empty) to disable HTTP/2 auto-upgrade")
	}
	if len(tr.TLSNextProto) != 0 {
		t.Errorf("TLSNextProto must be empty, got %d entries", len(tr.TLSNextProto))
	}
	// Sanity: the cloned default transport must preserve sane dial defaults
	// (not a zero-value transport with no timeouts).
	if tr.DialContext == nil {
		t.Error("expected DialContext preserved from http.DefaultTransport clone")
	}
}

// TestNewHTTPClient_EmptyServerRejected pins #1776: an empty server address
// must fail fast with ErrNoServerConfigured, not silently become
// "http://" (baseURL's own prefix-normalization would otherwise turn ""
// into a dialable-looking URL) and attempt to dial it.
func TestNewHTTPClient_EmptyServerRejected(t *testing.T) {
	_, err := NewHTTPClient("", "tok")
	if !errors.Is(err, ErrNoServerConfigured) {
		t.Errorf("NewHTTPClient(\"\", ...) error = %v, want ErrNoServerConfigured", err)
	}
}

// TestDoRequest_AdvertisesClientVersion guards that every CLI→daemon request
// carries the client version — a conventional User-Agent ("containarium/<ver>")
// plus the explicit X-Containarium-Client-Version header — so a server can log
// or gate on it.
func TestDoRequest_AdvertisesClientVersion(t *testing.T) {
	var gotUA, gotVer string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		gotVer = r.Header.Get(version.ClientVersionHeader)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c, err := NewHTTPClient(srv.URL, "tok")
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	resp, err := c.doRequest(context.Background(), http.MethodGet, "/test", nil)
	if err != nil {
		t.Fatalf("doRequest: %v", err)
	}
	drainClose(resp)

	if !strings.HasPrefix(gotUA, "containarium/") {
		t.Errorf("User-Agent = %q; want containarium/<version> prefix", gotUA)
	}
	if gotVer != version.GetVersion() {
		t.Errorf("%s = %q; want %q", version.ClientVersionHeader, gotVer, version.GetVersion())
	}
}

// TestHTTPSetContainerTTL_Success: the client POSTs duration_seconds to
// /v1/containers/{name}/ttl and parses the returned ttl_expires_at. This is
// the keep-on-failure path that #264's TTL-404 left broken (the CLI was a
// client-side stub that never called the endpoint).
func TestHTTPSetContainerTTL_Success(t *testing.T) {
	var gotPath string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.Header().Set("Content-Type", "application/json")
		// grpc-gateway emits camelCase JSON; protojson accepts it.
		_, _ = w.Write([]byte(`{"ttlExpiresAt":"2030-01-01T00:00:00Z"}`))
	}))
	defer srv.Close()

	c, err := NewHTTPClient(srv.URL, "tok")
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	resp, err := c.SetContainerTTL("alice", 3600)
	if err != nil {
		t.Fatalf("SetContainerTTL: %v", err)
	}
	if gotPath != "/v1/containers/alice/ttl" {
		t.Errorf("path = %q; want /v1/containers/alice/ttl", gotPath)
	}
	// JSON numbers decode as float64.
	if gotBody["duration_seconds"] != float64(3600) {
		t.Errorf("duration_seconds = %v; want 3600", gotBody["duration_seconds"])
	}
	if resp.GetTtlExpiresAt() == nil {
		t.Errorf("response ttl_expires_at not parsed")
	}
}

// TestHTTPCreateContainer_SendsRegion is #1606: --region must reach the wire
// so a create against a multi-region hosted control plane can name one. A
// standalone daemon ignores the field, so its absence (empty string) must
// keep the body unchanged from before this field existed — that's what the
// omitempty on createContainerRequest.Region gives us.
func TestHTTPCreateContainer_SendsRegion(t *testing.T) {
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"container":{"name":"c","username":"alice"}}`))
	}))
	defer srv.Close()

	c, err := NewHTTPClient(srv.URL, "tok")
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	if _, err := c.CreateContainer("alice", "img", "1", "1GB", "10GB", nil, false, "", nil, 0, 0, false, "", "", GitSourceOpts{}, 0, 0, false, 0, "", EncryptionOpts{}, "", "", "us-east", nil); err != nil {
		t.Fatalf("CreateContainer: %v", err)
	}
	if gotBody["region"] != "us-east" {
		t.Errorf("region = %v, want us-east", gotBody["region"])
	}
}

// TestHTTPCreateContainer_ReturnsWarnings: the daemon's provisioning warnings
// (a failed stack step does not fail the create, #4171) reach the caller.
func TestHTTPCreateContainer_ReturnsWarnings(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"container":{"name":"c","username":"alice"},"warnings":["stack step 1 of 1 failed"]}`))
	}))
	defer srv.Close()

	c, err := NewHTTPClient(srv.URL, "tok")
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	info, err := c.CreateContainer("alice", "img", "1", "1GB", "10GB", nil, false, "", nil, 0, 0, false, "", "", GitSourceOpts{}, 0, 0, false, 0, "", EncryptionOpts{}, "", "", "", nil)
	if err != nil {
		t.Fatalf("CreateContainer: %v", err)
	}
	if len(info.Warnings) != 1 || info.Warnings[0] != "stack step 1 of 1 failed" {
		t.Errorf("Warnings = %q, want the daemon's warning", info.Warnings)
	}
}

// TestHTTPCreateContainer_SendsLabels: --labels reach the daemon over the
// REST path (#2358 — they used to be parsed and then dropped on the floor
// before the request was built).
func TestHTTPCreateContainer_SendsLabels(t *testing.T) {
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"container":{"name":"c","username":"alice"}}`))
	}))
	defer srv.Close()

	c, err := NewHTTPClient(srv.URL, "tok")
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	labels := map[string]string{"cloud_org_id": "org-a", "team": "dev"}
	if _, err := c.CreateContainer("alice", "img", "1", "1GB", "10GB", nil, false, "", nil, 0, 0, false, "", "", GitSourceOpts{}, 0, 0, false, 0, "", EncryptionOpts{}, "", "", "", labels); err != nil {
		t.Fatalf("CreateContainer: %v", err)
	}
	got, _ := gotBody["labels"].(map[string]any)
	if got["cloud_org_id"] != "org-a" || got["team"] != "dev" {
		t.Errorf("labels = %v, want %v", gotBody["labels"], labels)
	}

	// No labels → no field, so an older daemon sees the same body as before.
	gotBody = nil
	if _, err := c.CreateContainer("alice", "img", "1", "1GB", "10GB", nil, false, "", nil, 0, 0, false, "", "", GitSourceOpts{}, 0, 0, false, 0, "", EncryptionOpts{}, "", "", "", nil); err != nil {
		t.Fatalf("CreateContainer: %v", err)
	}
	if _, present := gotBody["labels"]; present {
		t.Errorf("labels present in body = %v, want absent when unset", gotBody["labels"])
	}
}

// TestHTTPCreateContainer_EmptyRegionOmitted proves an unset --region keeps
// the request body identical to before this field existed — no behavior
// change for a standalone/single-region daemon (#1606 acceptance 3).
func TestHTTPCreateContainer_EmptyRegionOmitted(t *testing.T) {
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"container":{"name":"c","username":"alice"}}`))
	}))
	defer srv.Close()

	c, err := NewHTTPClient(srv.URL, "tok")
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	if _, err := c.CreateContainer("alice", "img", "1", "1GB", "10GB", nil, false, "", nil, 0, 0, false, "", "", GitSourceOpts{}, 0, 0, false, 0, "", EncryptionOpts{}, "", "", "", nil); err != nil {
		t.Fatalf("CreateContainer: %v", err)
	}
	if _, present := gotBody["region"]; present {
		t.Errorf("region present in body = %v, want absent when unset", gotBody["region"])
	}
}

// TestHTTPSetContainerTTL_404IsUnimplemented: a daemon too old to expose the
// endpoint returns 404, which the client maps to codes.Unimplemented so the
// CLI's soft-degrade path fires (Action doesn't hard-fail).
func TestHTTPSetContainerTTL_404IsUnimplemented(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	c, err := NewHTTPClient(srv.URL, "tok")
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	_, err = c.SetContainerTTL("alice", 3600)
	if status.Code(err) != codes.Unimplemented {
		t.Errorf("404 mapped to %v; want Unimplemented", status.Code(err))
	}
}

// TestContainerToIncusInfo_CreatedAt (#2146): the wire `createdAt` field is
// the Container proto's int64 Unix-seconds field, which protojson renders as
// a quoted decimal string (e.g. "1738000000") — not RFC3339. The parser must
// accept both shapes so it also survives a future switch to
// google.protobuf.Timestamp; empty or unparseable input leaves the zero
// time, same as before.
func TestContainerToIncusInfo_CreatedAt(t *testing.T) {
	tests := []struct {
		name      string
		createdAt string
		want      time.Time
	}{
		{
			name:      "unix seconds string",
			createdAt: "1738000000",
			want:      time.Unix(1738000000, 0),
		},
		{
			name:      "rfc3339 string",
			createdAt: "2025-01-27T12:00:00Z",
			want:      time.Date(2025, 1, 27, 12, 0, 0, 0, time.UTC),
		},
		{
			name:      "zero as unix seconds",
			createdAt: "0",
			want:      time.Unix(0, 0),
		},
		{
			name:      "empty stays zero time",
			createdAt: "",
			want:      time.Time{},
		},
		{
			name:      "garbage stays zero time",
			createdAt: "not-a-timestamp",
			want:      time.Time{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info := containerToIncusInfo(&containerResponse{
				Name:      "alice-container",
				CreatedAt: tt.createdAt,
			})
			if !info.CreatedAt.Equal(tt.want) {
				t.Errorf("CreatedAt = %v, want %v", info.CreatedAt, tt.want)
			}
		})
	}
}

// TestHTTPListContainers_ParsesUnixSecondsCreatedAt (#2146): proves the fix
// end to end at the client level — an HTTP daemon (mocked here, no live
// server needed) whose `createdAt` is a Unix-seconds string, as protojson
// actually renders the int64 field, round-trips through ListContainers into
// a populated, non-zero CreatedAt. This is the exact fetch `containarium
// list --http` (and `prune --http`'s preview, which shares the same age
// formatter) uses, so a non-zero CreatedAt here is what lets the CLI's age
// column render instead of showing nothing.
func TestHTTPListContainers_ParsesUnixSecondsCreatedAt(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"containers":[{"name":"alice-container","username":"alice","state":"Running","createdAt":"1738000000"}]}`))
	}))
	defer srv.Close()

	c, err := NewHTTPClient(srv.URL, "tok")
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	containers, err := c.ListContainers()
	if err != nil {
		t.Fatalf("ListContainers: %v", err)
	}
	if len(containers) != 1 {
		t.Fatalf("got %d containers, want 1", len(containers))
	}

	want := time.Unix(1738000000, 0)
	if containers[0].CreatedAt.IsZero() {
		t.Fatalf("CreatedAt is zero — the age column would show nothing, reproducing #2146")
	}
	if !containers[0].CreatedAt.Equal(want) {
		t.Errorf("CreatedAt = %v, want %v", containers[0].CreatedAt, want)
	}
}

// TestHTTPListAgentEngines_DecodesReadinessRows (#2223) pins the HTTP path
// and that the daemon's camelCase JSON enum names decode onto the typed
// Go/proto values the CLI and MCP tool read — not strings pulled out of a
// map.
func TestHTTPListAgentEngines_DecodesReadinessRows(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"engines": [
				{"engine":"AGENT_ENGINE_CLAUDE","provider":"GATEWAY_PROVIDER_ANTHROPIC","readiness":"AGENT_ENGINE_READINESS_READY","source":"AGENT_CREDENTIAL_SOURCE_GLOBAL_KEY","isDefault":true,"skillIds":["hello-agent"]},
				{"engine":"AGENT_ENGINE_CODEX","provider":"GATEWAY_PROVIDER_OPENAI","readiness":"AGENT_ENGINE_READINESS_NOT_READY","reason":"no key for provider openai"}
			],
			"keyOwner": "user:alice"
		}`))
	}))
	defer srv.Close()

	c, err := NewHTTPClient(srv.URL, "tok")
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	resp, err := c.ListAgentEngines()
	if err != nil {
		t.Fatalf("ListAgentEngines: %v", err)
	}
	if gotPath != "/v1/agent-engines" {
		t.Errorf("path = %q, want /v1/agent-engines", gotPath)
	}
	if resp.GetKeyOwner() != "user:alice" {
		t.Errorf("key_owner = %q, want user:alice", resp.GetKeyOwner())
	}
	if len(resp.GetEngines()) != 2 {
		t.Fatalf("engines = %d, want 2", len(resp.GetEngines()))
	}
	claude := resp.GetEngines()[0]
	if claude.GetEngine() != pb.AgentEngine_AGENT_ENGINE_CLAUDE ||
		claude.GetReadiness() != pb.AgentEngineReadiness_AGENT_ENGINE_READINESS_READY ||
		!claude.GetIsDefault() || claude.GetSkillIds()[0] != "hello-agent" {
		t.Errorf("claude row decoded wrong: %+v", claude)
	}
	codex := resp.GetEngines()[1]
	if codex.GetReadiness() != pb.AgentEngineReadiness_AGENT_ENGINE_READINESS_NOT_READY || codex.GetReason() == "" {
		t.Errorf("codex row decoded wrong: %+v", codex)
	}
}
