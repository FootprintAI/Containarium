package cmd

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func runCmd(t *testing.T, c interface {
	SetOut(w io.Writer)
	SetErr(w io.Writer)
	SetArgs(a []string)
	Execute() error
}, args ...string) (string, error) {
	t.Helper()
	var buf bytes.Buffer
	c.SetOut(&buf)
	c.SetErr(&buf)
	c.SetArgs(args)
	err := c.Execute()
	return buf.String(), err
}

func TestFilePolicyGet(t *testing.T) {
	ps := &policyServer{reply: `{"policy":{"entries":[{"path":"/k","op":"FILE_POLICY_OP_OPEN"}]},"isOverride":true,"effective":{"mode":"FILE_POLICY_MODE_ENFORCE","entries":[{"path":"/k","op":"FILE_POLICY_OP_OPEN","allowedExes":["/usr/bin/ssh"]}]}}`}
	ps.start(t)
	out, err := runCmd(t, newFilePolicyGetCmd(), "--container", "box1")
	if err != nil {
		t.Fatalf("get: %v\n%s", err, out)
	}
	if ps.method != "GET" || ps.path != "/v1/security/file-policy" || ps.query != "container=box1" {
		t.Errorf("request = %s %s?%s", ps.method, ps.path, ps.query)
	}
	for _, want := range []string{"Container: box1", "(override)", "ENFORCE", "open  /k  (allowed: /usr/bin/ssh)"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestFilePolicyGetJSON(t *testing.T) {
	ps := &policyServer{reply: `{"effective":{"mode":"FILE_POLICY_MODE_LOG_ONLY"}}`}
	ps.start(t)
	out, err := runCmd(t, newFilePolicyGetCmd(), "--json")
	if err != nil || !strings.Contains(out, `"FILE_POLICY_MODE_LOG_ONLY"`) {
		t.Fatalf("get --json: %v\n%s", err, out)
	}
}

func TestFilePolicySetSendsTypedRequest(t *testing.T) {
	ps := &policyServer{reply: `{"effective":{"mode":"FILE_POLICY_MODE_ENFORCE"}}`}
	ps.start(t)
	out, err := runCmd(t, newFilePolicySetCmd(), "--mode", "enforce", "--entry", "open:/k=/usr/bin/ssh", "--entry", "exec:/usr/bin/nc", "--container", "box1")
	if err != nil {
		t.Fatalf("set: %v\n%s", err, out)
	}
	if ps.method != "PUT" || ps.path != "/v1/security/file-policy" {
		t.Errorf("request = %s %s", ps.method, ps.path)
	}
	var req pb.SetFilePolicyRequest
	if err := protojson.Unmarshal(ps.body, &req); err != nil {
		t.Fatalf("body is not a SetFilePolicyRequest: %v\n%s", err, ps.body)
	}
	if req.GetContainer() != "box1" || req.GetPolicy().GetMode() != pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE || len(req.GetPolicy().GetEntries()) != 2 {
		t.Errorf("req = %v", &req)
	}
	// The mode and ops travel as enum names, never free text.
	if !strings.Contains(string(ps.body), "FILE_POLICY_MODE_ENFORCE") || !strings.Contains(string(ps.body), "FILE_POLICY_OP_EXEC") {
		t.Errorf("body does not carry enum names: %s", ps.body)
	}
	if !strings.Contains(out, "File policy updated.") {
		t.Errorf("output = %s", out)
	}
}

func TestFilePolicySetRejectsBadInputBeforeAnyRequest(t *testing.T) {
	ps := &policyServer{reply: `{}`}
	ps.start(t)
	for name, args := range map[string][]string{
		"unknown mode":  {"--mode", "block"},
		"bad entry":     {"--entry", "nonsense"},
		"nothing given": {},
	} {
		if _, err := runCmd(t, newFilePolicySetCmd(), args...); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if ps.method != "" {
		t.Errorf("a request was sent for invalid input: %s %s", ps.method, ps.path)
	}
}

func TestFilePolicyClearSendsClearOverride(t *testing.T) {
	ps := &policyServer{reply: `{"effective":{}}`}
	ps.start(t)
	out, err := runCmd(t, newFilePolicyClearCmd(), "box1")
	if err != nil {
		t.Fatalf("clear: %v\n%s", err, out)
	}
	var req pb.SetFilePolicyRequest
	if err := protojson.Unmarshal(ps.body, &req); err != nil || !req.GetClearOverride() || req.GetContainer() != "box1" {
		t.Errorf("req = %v (%v)", &req, err)
	}
	if !strings.Contains(out, "Cleared override on box1.") {
		t.Errorf("output = %s", out)
	}
}

func TestFilePolicyServerErrorIsReported(t *testing.T) {
	ps := &policyServer{status: 403, reply: `{"message":"permission denied"}`}
	ps.start(t)
	if _, err := runCmd(t, newFilePolicySetCmd(), "--mode", "enforce"); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("err = %v, want a 403", err)
	}
}

func TestFilePolicyEventsURLCarriesATimestampSince(t *testing.T) {
	got, err := filePolicyEventsURL("http://d:8080/", "box1", "5m", true)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"http://d:8080/v1/security/file-policy/events?", "container=box1", "follow=true", "since=20"} {
		if !strings.Contains(got, want) {
			t.Errorf("url %q lacks %q", got, want)
		}
	}
	if strings.Contains(got, "since=300s") {
		t.Errorf("since is a Duration; the proto field is a Timestamp: %s", got)
	}
	if _, err := filePolicyEventsURL("http://d", "", "soon", false); err == nil {
		t.Error("an invalid --since was accepted")
	}
}
