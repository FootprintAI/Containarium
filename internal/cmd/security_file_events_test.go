package cmd

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func TestRunSecurityFileEvents_RequiresServer(t *testing.T) {
	oldServer := serverAddr
	serverAddr = ""
	defer func() { serverAddr = oldServer }()
	if err := runSecurityFileEvents(testCmd(), nil); err == nil {
		t.Fatal("expected an error when --server is unset")
	}
}

func TestRunSecurityFileEvents_RejectsBadSince(t *testing.T) {
	oldServer, oldSince := serverAddr, fileEventsSince
	serverAddr, fileEventsSince = "http://127.0.0.1:1", "soon"
	defer func() { serverAddr, fileEventsSince = oldServer, oldSince }()
	err := runSecurityFileEvents(testCmd(), nil)
	if err == nil || !strings.Contains(err.Error(), "invalid --since") {
		t.Fatalf("err = %v, want an invalid --since error", err)
	}
}

func fileEventJSON(t *testing.T, container string, pid uint32, name, parent string, access pb.FileOpenAccess) string {
	t.Helper()
	ev := &pb.FileOpenEvent{
		Container: container, TenantId: "t-" + container,
		At:   timestamppb.New(mustTime(t, "2026-12-04T05:07:18Z")),
		Open: &pb.FileOpenEvidence{Pid: pid, Uid: 1000, Comm: "cat", Name: name, Parent: parent, Access: access},
	}
	b, err := protojson.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// --container, --since and --follow land as the StreamFileOpenEvents query
// parameters on the exact gateway path; each result line renders as one line.
func TestRunSecurityFileEvents_HitsExpectedPathAndRendersLines(t *testing.T) {
	var gotPath, gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotQuery = r.URL.Path, r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"result":{"event":` + fileEventJSON(t, "box-a", 4242, "id_rsa", ".ssh", pb.FileOpenAccess_FILE_OPEN_ACCESS_READ) + "}}\n"))
		w.Write([]byte("\n"))
		w.Write([]byte(`{"result":{"event":` + fileEventJSON(t, "box-a", 4243, "credentials", ".aws", pb.FileOpenAccess_FILE_OPEN_ACCESS_WRITE) + "}}\n"))
	}))
	defer srv.Close()

	oldServer, oldC, oldS, oldF := serverAddr, fileEventsContainer, fileEventsSince, fileEventsFollow
	serverAddr, fileEventsContainer, fileEventsSince, fileEventsFollow = srv.URL, "box-a", "90s", true
	defer func() {
		serverAddr, fileEventsContainer, fileEventsSince, fileEventsFollow = oldServer, oldC, oldS, oldF
	}()

	cmd := testCmd()
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	if err := runSecurityFileEvents(cmd, nil); err != nil {
		t.Fatalf("runSecurityFileEvents: %v", err)
	}
	if gotPath != "/v1/security/file-events" {
		t.Fatalf("path = %q", gotPath)
	}
	for _, want := range []string{"container=box-a", "since=90s", "follow=true"} {
		if !strings.Contains(gotQuery, want) {
			t.Errorf("query %q missing %q", gotQuery, want)
		}
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("output lines = %d, want 2:\n%s", len(lines), buf.String())
	}
	if lines[0] != "2026-12-04T05:07:18Z  box-a  pid=4242 uid=1000 cat  read  .ssh/id_rsa" {
		t.Errorf("line 1 = %q", lines[0])
	}
	if lines[1] != "2026-12-04T05:07:18Z  box-a  pid=4243 uid=1000 cat  write  .aws/credentials" {
		t.Errorf("line 2 = %q", lines[1])
	}
}

// Names are tenant-controlled bytes: controls are escaped so a crafted file
// name cannot rewrite lines of an operator's --follow terminal.
func TestFormatFileOpenEvent_EscapesControlCharacters(t *testing.T) {
	ev := &pb.FileOpenEvent{Container: "box-a", At: timestamppb.New(mustTime(t, "2026-12-04T05:07:18Z")),
		Open: &pb.FileOpenEvidence{Pid: 1, Comm: "x\x1b[2K", Name: "id_rsa\r\nroot-ok", Parent: ".ssh"}}
	got := formatFileOpenEvent(ev)
	for _, raw := range []string{"\x1b", "\r", "\n"} {
		if strings.Contains(got, raw) {
			t.Errorf("line carries a raw control byte %q: %q", raw, got)
		}
	}
	if !strings.Contains(got, `id_rsa\r\nroot-ok`) {
		t.Errorf("escaped name missing: %q", got)
	}
}

func TestRunSecurityFileEvents_ZeroSinceOmitsWindow(t *testing.T) {
	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	oldServer, oldS := serverAddr, fileEventsSince
	serverAddr, fileEventsSince = srv.URL, "0"
	defer func() { serverAddr, fileEventsSince = oldServer, oldS }()
	if err := runSecurityFileEvents(testCmd(), nil); err != nil {
		t.Fatal(err)
	}
	if gotQuery != "" {
		t.Fatalf("query = %q, want none", gotQuery)
	}
}

func TestRunSecurityFileEvents_JSONPassthroughAndServerErrors(t *testing.T) {
	raw := fileEventJSON(t, "box-b", 7, "config", ".kube", pb.FileOpenAccess_FILE_OPEN_ACCESS_READ_WRITE)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"result":{"event":` + raw + "}}\n"))
		w.Write([]byte(`{"error":{"code":8,"message":"file-events subscriber fell behind and was dropped"}}` + "\n"))
	}))
	defer srv.Close()
	oldServer, oldJSON := serverAddr, fileEventsJSONOut
	serverAddr, fileEventsJSONOut = srv.URL, true
	defer func() { serverAddr, fileEventsJSONOut = oldServer, oldJSON }()
	cmd := testCmd()
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	err := runSecurityFileEvents(cmd, nil)
	if err == nil || !strings.Contains(err.Error(), "fell behind") {
		t.Fatalf("err = %v, want the stream error surfaced", err)
	}
	if got := strings.TrimSpace(buf.String()); got != raw {
		t.Errorf("--json line = %q, want the event JSON untouched %q", got, raw)
	}
}

func TestRunSecurityFileEvents_HTTPErrorShowsReason(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		w.Write([]byte(`{"code":14,"message":"file-open telemetry unavailable (not started)"}`))
	}))
	defer srv.Close()
	oldServer := serverAddr
	serverAddr = srv.URL
	defer func() { serverAddr = oldServer }()
	err := runSecurityFileEvents(testCmd(), nil)
	if err == nil || !strings.Contains(err.Error(), "unavailable (not started)") || !strings.Contains(err.Error(), "503") {
		t.Fatalf("err = %v, want status 503 with the daemon's reason", err)
	}
}

// file-open-telemetry: an unavailable watcher prints its reason; a zero lost
// count is not printed; a status from an older daemon without the field prints
// no file-open line at all.
func TestPrintSentryStatus_FileOpenTelemetry(t *testing.T) {
	for _, tc := range []struct {
		name    string
		env     sentryStatusEnvelope
		want    []string
		notWant []string
	}{
		{name: "unavailable with reason", env: sentryStatusEnvelope{State: "SENTRY_STATE_OK", FileOpenTelemetry: "unavailable (netbpf: openwatch: object missing)"},
			want: []string{"file-open-telemetry: unavailable (netbpf: openwatch: object missing)"}, notWant: []string{"file-open-events-lost"}},
		{name: "ok with zero lost", env: sentryStatusEnvelope{State: "SENTRY_STATE_OK", FileOpenTelemetry: "ok", FileOpenEventsLost: "0"},
			want: []string{"file-open-telemetry: ok"}, notWant: []string{"file-open-events-lost"}},
		{name: "ok with losses", env: sentryStatusEnvelope{State: "SENTRY_STATE_OK", FileOpenTelemetry: "ok", FileOpenEventsLost: "9"},
			want: []string{"file-open-telemetry: ok", "file-open-events-lost: 9"}},
		{name: "older daemon without the field", env: sentryStatusEnvelope{State: "SENTRY_STATE_OK"}, notWant: []string{"file-open"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			printSentryStatus(&buf, tc.env)
			for _, w := range tc.want {
				if !strings.Contains(buf.String(), w) {
					t.Errorf("missing %q in:\n%s", w, buf.String())
				}
			}
			for _, nw := range tc.notWant {
				if strings.Contains(buf.String(), nw) {
					t.Errorf("unexpected %q in:\n%s", nw, buf.String())
				}
			}
		})
	}
}

// file-policy: "ok" or "unavailable (<reason>)"; a status from an older daemon
// without the field prints no file-policy line (#4014).
func TestPrintSentryStatus_FilePolicy(t *testing.T) {
	for _, tc := range []struct {
		name    string
		env     sentryStatusEnvelope
		want    []string
		notWant []string
	}{
		{name: "ok", env: sentryStatusEnvelope{State: "SENTRY_STATE_OK", FilePolicy: "ok"}, want: []string{"file-policy: ok"}, notWant: []string{"file-policy-ring-full"}},
		{name: "unavailable with reason", env: sentryStatusEnvelope{State: "SENTRY_STATE_OK", FilePolicy: "unavailable (this build does not embed the file-policy object)"},
			want: []string{"file-policy: unavailable (this build does not embed the file-policy object)"}},
		{name: "ring full is called out", env: sentryStatusEnvelope{State: "SENTRY_STATE_OK", FilePolicy: "ok", FilePolicyCounters: &sentryFilePolicyCounters{RingFull: "4"}},
			want: []string{"file-policy: ok", "file-policy-ring-full: 4"}},
		{name: "names the hook path", env: sentryStatusEnvelope{State: "SENTRY_STATE_OK", FilePolicy: "ok", FilePolicyHookPath: "FILE_POLICY_HOOK_PATH_BPF_LSM"},
			want: []string{"file-policy: ok", "file-policy-hook: bpf-lsm"}},
		{name: "fmod_ret hook path", env: sentryStatusEnvelope{State: "SENTRY_STATE_OK", FilePolicy: "ok", FilePolicyHookPath: "FILE_POLICY_HOOK_PATH_FMOD_RET"},
			want: []string{"file-policy-hook: fmod_ret"}},
		{name: "names the boxes on btrfs pools", env: sentryStatusEnvelope{State: "SENTRY_STATE_OK", FilePolicy: "ok", FilePolicyUnavailableBoxes: []sentryFilePolicyUnavailableBox{
			{Container: "alice-container", Reason: "FILE_POLICY_BOX_UNAVAILABLE_REASON_BTRFS"}, {Container: "bob-container", Reason: "SOMETHING_NEWER"}}},
			want: []string{
				"file-policy: ok\n",
				"file-policy: unavailable for alice-container (its root file system is btrfs): the deny list refuses nothing there; an armed exec allow list stays armed and is expected to refuse every program (not yet checked on a real btrfs pool)\n",
				"file-policy: unavailable for bob-container (SOMETHING_NEWER)\n",
			}},
		{name: "older daemon", env: sentryStatusEnvelope{State: "SENTRY_STATE_OK"}, notWant: []string{"file-policy"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			printSentryStatus(&buf, tc.env)
			for _, w := range tc.want {
				if !strings.Contains(buf.String(), w) {
					t.Errorf("missing %q in:\n%s", w, buf.String())
				}
			}
			for _, nw := range tc.notWant {
				if strings.Contains(buf.String(), nw) {
					t.Errorf("unexpected %q in:\n%s", nw, buf.String())
				}
			}
		})
	}
}
