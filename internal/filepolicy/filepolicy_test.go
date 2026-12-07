package filepolicy

import (
	"bytes"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func TestParseEntry(t *testing.T) {
	tests := []struct {
		spec    string
		want    *pb.FilePolicyEntry
		wantErr string
	}{
		{"open:/home/u/.ssh/id_ed25519", &pb.FilePolicyEntry{Path: "/home/u/.ssh/id_ed25519", Op: pb.FilePolicyOp_FILE_POLICY_OP_OPEN}, ""},
		{"OPEN:/etc/shadow", &pb.FilePolicyEntry{Path: "/etc/shadow", Op: pb.FilePolicyOp_FILE_POLICY_OP_OPEN}, ""},
		{"exec:/usr/bin/nc", &pb.FilePolicyEntry{Path: "/usr/bin/nc", Op: pb.FilePolicyOp_FILE_POLICY_OP_EXEC}, ""},
		{"open:/k=/usr/bin/ssh,/usr/bin/scp", &pb.FilePolicyEntry{Path: "/k", Op: pb.FilePolicyOp_FILE_POLICY_OP_OPEN, AllowedExes: []string{"/usr/bin/ssh", "/usr/bin/scp"}}, ""},
		{"/etc/shadow", nil, "want OP:PATH"},
		{"read:/etc/shadow", nil, "unknown operation"},
		{"open:", nil, "path"},
		{"open:/k=", nil, "empty allowed executable"},
	}
	for _, tt := range tests {
		t.Run(tt.spec, func(t *testing.T) {
			got, err := ParseEntry(tt.spec)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || !proto.Equal(got, tt.want) {
				t.Fatalf("got %v, %v; want %v", got, err, tt.want)
			}
		})
	}
}

func TestParseMode(t *testing.T) {
	for in, want := range map[string]pb.FilePolicyMode{
		"log-only": pb.FilePolicyMode_FILE_POLICY_MODE_LOG_ONLY,
		"LOG_ONLY": pb.FilePolicyMode_FILE_POLICY_MODE_LOG_ONLY,
		"enforce":  pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE,
		"ENFORCE":  pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE,
	} {
		if got, err := ParseMode(in); err != nil || got != want {
			t.Errorf("ParseMode(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "block", "unspecified"} {
		if _, err := ParseMode(bad); err == nil {
			t.Errorf("ParseMode(%q) accepted a value that is not a mode", bad)
		}
	}
}

func TestBuildSetRequest(t *testing.T) {
	t.Run("mode and entries", func(t *testing.T) {
		req, err := BuildSetRequest(SetInput{Mode: "enforce", Entries: []string{"open:/k=/usr/bin/ssh", "exec:/usr/bin/nc"}, Container: "box1"})
		if err != nil {
			t.Fatal(err)
		}
		want := &pb.SetFilePolicyRequest{Container: "box1", Policy: &pb.FilePolicy{
			Mode: pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE,
			Entries: []*pb.FilePolicyEntry{
				{Path: "/k", Op: pb.FilePolicyOp_FILE_POLICY_OP_OPEN, AllowedExes: []string{"/usr/bin/ssh"}},
				{Path: "/usr/bin/nc", Op: pb.FilePolicyOp_FILE_POLICY_OP_EXEC},
			}}}
		if !proto.Equal(req, want) {
			t.Fatalf("got %v want %v", req, want)
		}
	})
	t.Run("entries alone keep the mode unspecified (inherits)", func(t *testing.T) {
		req, err := BuildSetRequest(SetInput{Entries: []string{"open:/k"}})
		if err != nil || req.GetPolicy().GetMode() != pb.FilePolicyMode_FILE_POLICY_MODE_UNSPECIFIED {
			t.Fatalf("got %v, %v", req, err)
		}
	})
	t.Run("clear override", func(t *testing.T) {
		req, err := BuildSetRequest(SetInput{Container: "box1", ClearOverride: true})
		if err != nil || !req.GetClearOverride() || req.GetPolicy() != nil {
			t.Fatalf("got %v, %v", req, err)
		}
	})
	for name, in := range map[string]SetInput{
		"clear without container":      {ClearOverride: true},
		"clear with policy fields":     {Container: "b", ClearOverride: true, Mode: "enforce"},
		"nothing to set":               {},
		"bad mode":                     {Mode: "block"},
		"bad entry":                    {Entries: []string{"nonsense"}},
		"entries are not deduplicated": {Entries: []string{"open:/k", "open:/k"}},
	} {
		t.Run("rejects "+name, func(t *testing.T) {
			if _, err := BuildSetRequest(in); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestRenderPolicy(t *testing.T) {
	r := &pb.GetFilePolicyResponse{
		Policy:     &pb.FilePolicy{Entries: []*pb.FilePolicyEntry{{Path: "/k", Op: pb.FilePolicyOp_FILE_POLICY_OP_OPEN}}},
		IsOverride: true,
		Effective: &pb.FilePolicy{Mode: pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE, Entries: []*pb.FilePolicyEntry{
			{Path: "/k", Op: pb.FilePolicyOp_FILE_POLICY_OP_OPEN, AllowedExes: []string{"/usr/bin/ssh"}},
			{Path: "/usr/bin/nc", Op: pb.FilePolicyOp_FILE_POLICY_OP_EXEC},
		}},
	}
	var b bytes.Buffer
	RenderPolicy(&b, "box1", r)
	out := b.String()
	for _, want := range []string{"Container: box1", "(override)", "Mode:  ENFORCE", "open  /k  (allowed: /usr/bin/ssh)", "exec  /usr/bin/nc"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	b.Reset()
	RenderPolicy(&b, "", &pb.GetFilePolicyResponse{Effective: &pb.FilePolicy{Mode: pb.FilePolicyMode_FILE_POLICY_MODE_LOG_ONLY}})
	if out := b.String(); !strings.Contains(out, "Backend default") || !strings.Contains(out, "none; the built-in default applies") || !strings.Contains(out, "(no entries)") {
		t.Errorf("unexpected built-in rendering:\n%s", out)
	}
}

func TestRenderEvent(t *testing.T) {
	line := RenderEvent(&pb.FilePolicyEvent{
		Container: "box1", Op: pb.FilePolicyOp_FILE_POLICY_OP_OPEN, Decision: pb.FilePolicyDecision_FILE_POLICY_DECISION_DENIED,
		PolicyPath: "/k", Pid: 4242, Comm: "cat",
	})
	for _, want := range []string{"box1", "DENIED", "open", "/k", "pid=4242", "cat"} {
		if !strings.Contains(line, want) {
			t.Errorf("event line %q lacks %q", line, want)
		}
	}
}

// comm is set by the tenant (who has root in the box). A crafted name must not be
// able to rewrite or spoof lines of a --follow terminal.
func TestRenderEventEscapesTenantControlledText(t *testing.T) {
	line := RenderEvent(&pb.FilePolicyEvent{
		Container: "box1", Comm: "x\x1b[2J\nFAKE denied", PolicyPath: "/k\r/evil",
		Decision: pb.FilePolicyDecision_FILE_POLICY_DECISION_LOGGED, Op: pb.FilePolicyOp_FILE_POLICY_OP_OPEN,
	})
	if strings.ContainsAny(line, "\x1b\r\n") {
		t.Fatalf("control characters reached the terminal line: %q", line)
	}
	if !strings.Contains(line, `\x1b`) && !strings.Contains(line, `\u001b`) {
		t.Fatalf("the escape was dropped rather than shown escaped: %q", line)
	}
}

func TestBuildSetRequest_ExecAllow(t *testing.T) {
	req, err := BuildSetRequest(SetInput{Container: "box-1", ExecAllow: []string{"/usr/bin/python3", "/opt/x=ABCD"}})
	if err != nil {
		t.Fatal(err)
	}
	want := &pb.FilePolicy{
		ExecMode:  pb.FilePolicyExecMode_FILE_POLICY_EXEC_MODE_ALLOW_LIST,
		ExecAllow: []*pb.FilePolicyExecAdmit{{Path: "/usr/bin/python3"}, {Path: "/opt/x", Sha256: "abcd"}},
	}
	if !proto.Equal(req.GetPolicy(), want) {
		t.Fatalf("policy = %v", req.GetPolicy())
	}
	for name, in := range map[string]SetInput{
		"no container": {ExecAllow: []string{"/usr/bin/true"}},
		"empty digest": {Container: "b", ExecAllow: []string{"/usr/bin/true="}},
		"with clear":   {Container: "b", ClearOverride: true, ExecAllow: []string{"/usr/bin/true"}},
		"empty path":   {Container: "b", ExecAllow: []string{""}},
	} {
		if _, err := BuildSetRequest(in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRenderEvent_UnlistedFileShowsTheInode(t *testing.T) {
	got := RenderEvent(&pb.FilePolicyEvent{Container: "b", Op: pb.FilePolicyOp_FILE_POLICY_OP_MMAP, Inode: 42})
	if !strings.Contains(got, "mmap (unlisted file, inode 42)") {
		t.Fatalf("event = %q", got)
	}
}
