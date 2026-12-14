package runlog

import (
	"strings"
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func TestWriteBoxHook(t *testing.T) {
	for name, tc := range map[string]struct {
		resp *pb.GetBoxHookResponse
		want string
	}{
		"present":       {&pb.GetBoxHookResponse{Status: pb.BoxHookStatus_BOX_HOOK_STATUS_PRESENT, Version: "0.152.1", Sha256: "ab"}, "box:     alice\nstatus:  present\nversion: 0.152.1\nsha256:  ab\n"},
		"not installed": {&pb.GetBoxHookResponse{Status: pb.BoxHookStatus_BOX_HOOK_STATUS_NOT_INSTALLED}, "box:     alice\nstatus:  not_installed\n"},
		"newer daemon":  {&pb.GetBoxHookResponse{Status: 99}, "box:     alice\nstatus:  99\n"},
	} {
		var b strings.Builder
		if err := WriteBoxHook(&b, "alice", tc.resp); err != nil {
			t.Fatal(err)
		}
		if b.String() != tc.want {
			t.Errorf("%s:\n%q\nwant\n%q", name, b.String(), tc.want)
		}
	}
}
