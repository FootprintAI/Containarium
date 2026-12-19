package cmd

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

type fakeBoxHookRefreshAPI struct {
	got *pb.RefreshBoxHookRequest
	err error
}

func (f *fakeBoxHookRefreshAPI) RefreshBoxHook(req *pb.RefreshBoxHookRequest) (*pb.RefreshBoxHookResponse, error) {
	f.got = req
	return &pb.RefreshBoxHookResponse{
		Before: &pb.GetBoxHookResponse{Status: pb.BoxHookStatus_BOX_HOOK_STATUS_PRESENT, Version: "0.150.2"},
		After:  &pb.GetBoxHookResponse{Status: pb.BoxHookStatus_BOX_HOOK_STATUS_PRESENT, Version: "0.152.1"},
	}, f.err
}

func TestCodeHookRefresh(t *testing.T) {
	req := &pb.RefreshBoxHookRequest{Username: "alice", Release: "v0.152.1", Sha256: "ab"}
	var out bytes.Buffer
	api := &fakeBoxHookRefreshAPI{}
	if err := codeHookRefresh(api, req, &out); err != nil {
		t.Fatal(err)
	}
	if want := "box:     alice\nbefore:  present 0.150.2\nafter:   present 0.152.1\n"; out.String() != want {
		t.Fatalf("out = %q, want %q", out.String(), want)
	}
	if api.got != req {
		t.Fatalf("request = %v", api.got)
	}
	err := codeHookRefresh(&fakeBoxHookRefreshAPI{err: errors.New("refused")}, req, &out)
	if err == nil || !strings.Contains(err.Error(), "alice") || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("err = %v", err)
	}
}
