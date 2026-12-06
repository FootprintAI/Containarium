package mcp

import (
	"net/http"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/footprintai/containarium/internal/filepolicy"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func TestFilePolicyGetTool(t *testing.T) {
	resp, _ := protojson.Marshal(&pb.GetFilePolicyResponse{
		Effective: &pb.FilePolicy{Mode: pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE},
	})
	for _, tt := range []struct {
		name      string
		args      map[string]interface{}
		wantQuery string
	}{
		{"backend default", map[string]interface{}{}, ""},
		{"container override", map[string]interface{}{"container": "box-1"}, "container=box-1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv, got := policyServer(t, resp)
			out, err := handleSecurityFilePolicyGet(NewClient(srv.URL, "tok"), tt.args)
			if err != nil {
				t.Fatalf("handler: %v", err)
			}
			if got.method != http.MethodGet || got.path != "/v1/security/file-policy" || got.query != tt.wantQuery || got.auth != "Bearer tok" {
				t.Fatalf("request = %+v, want GET /v1/security/file-policy?%s with the bearer", got, tt.wantQuery)
			}
			if !strings.Contains(out, "FILE_POLICY_MODE_ENFORCE") {
				t.Errorf("output lacks the effective policy: %s", out)
			}
		})
	}
}

// The MCP tool is a thin wrapper: for the same inputs it must send exactly the
// request the CLI builds, because both go through internal/filepolicy.
func TestFilePolicySetToolSendsWhatTheCLIBuilds(t *testing.T) {
	args := map[string]interface{}{
		"mode":      "enforce",
		"entries":   []interface{}{"open:/k=/usr/bin/ssh", "exec:/usr/bin/nc"},
		"container": "box1",
	}
	want, err := filepolicy.BuildSetRequest(filepolicy.SetInput{
		Mode: "enforce", Entries: []string{"open:/k=/usr/bin/ssh", "exec:/usr/bin/nc"}, Container: "box1"})
	if err != nil {
		t.Fatal(err)
	}
	resp, _ := protojson.Marshal(&pb.SetFilePolicyResponse{Effective: &pb.FilePolicy{}})
	srv, got := policyServer(t, resp)
	if _, err := handleSecurityFilePolicySet(NewClient(srv.URL, "tok"), args); err != nil {
		t.Fatalf("handler: %v", err)
	}
	if got.method != http.MethodPut || got.path != "/v1/security/file-policy" {
		t.Fatalf("request = %+v", got)
	}
	var sent pb.SetFilePolicyRequest
	if err := protojson.Unmarshal([]byte(got.body), &sent); err != nil {
		t.Fatalf("body is not a SetFilePolicyRequest: %v\n%s", err, got.body)
	}
	if !proto.Equal(&sent, want) {
		t.Fatalf("MCP sent %v, the CLI's shared builder gives %v", &sent, want)
	}
}

func TestFilePolicySetToolClearOverride(t *testing.T) {
	resp, _ := protojson.Marshal(&pb.SetFilePolicyResponse{})
	srv, got := policyServer(t, resp)
	if _, err := handleSecurityFilePolicySet(NewClient(srv.URL, "tok"), map[string]interface{}{"container": "box1", "clear_override": true}); err != nil {
		t.Fatal(err)
	}
	var sent pb.SetFilePolicyRequest
	if err := protojson.Unmarshal([]byte(got.body), &sent); err != nil || !sent.GetClearOverride() || sent.GetContainer() != "box1" {
		t.Fatalf("sent %v (%v)", &sent, err)
	}
}

func TestFilePolicySetToolRejectsBadInputBeforeAnyRequest(t *testing.T) {
	srv, got := policyServer(t, []byte(`{}`))
	c := NewClient(srv.URL, "tok")
	for name, args := range map[string]map[string]interface{}{
		"unknown mode":                      {"mode": "block"},
		"bad entry":                         {"entries": []interface{}{"nonsense"}},
		"nothing given":                     {},
		"entries as one string, not a list": {"entries": "open:/k"},
	} {
		if _, err := handleSecurityFilePolicySet(c, args); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if got.method != "" {
		t.Errorf("a request was sent for invalid input: %+v", got)
	}
}

func TestFilePolicyToolsAreRegistered(t *testing.T) {
	names := map[string]bool{}
	for _, tl := range filePolicyTools() {
		names[tl.Name] = true
		if tl.Handler == nil || tl.Description == "" {
			t.Errorf("tool %q has no handler or description", tl.Name)
		}
	}
	for _, want := range []string{"security_file_policy_get", "security_file_policy_set"} {
		if !names[want] {
			t.Errorf("tool %q is not defined", want)
		}
	}
}
