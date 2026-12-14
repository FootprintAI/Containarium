package cmd

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

type fakeBoxHookAPI struct {
	asked string
	err   error
}

func (f *fakeBoxHookAPI) GetBoxHook(username string) (*pb.GetBoxHookResponse, error) {
	f.asked = username
	return &pb.GetBoxHookResponse{Status: pb.BoxHookStatus_BOX_HOOK_STATUS_PRESENT, Version: "0.152.1"}, f.err
}

func TestCodeHook(t *testing.T) {
	f := &fakeBoxHookAPI{}
	var out bytes.Buffer
	if err := codeHook(f, "alice", &out); err != nil {
		t.Fatal(err)
	}
	if f.asked != "alice" || !strings.Contains(out.String(), "version: 0.152.1") {
		t.Fatalf("asked %q, printed %q", f.asked, out.String())
	}
	f.err = errors.New("boom")
	if err := codeHook(f, "alice", &out); err == nil || !strings.Contains(err.Error(), "alice") {
		t.Fatalf("error = %v, want it to name the box", err)
	}
}
