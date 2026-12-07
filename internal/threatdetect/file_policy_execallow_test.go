package threatdetect

import (
	"context"
	"strings"
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func TestValidateFilePolicy_ExecAllowList(t *testing.T) {
	list := pb.FilePolicyExecMode_FILE_POLICY_EXEC_MODE_ALLOW_LIST
	one := []*pb.FilePolicyExecAdmit{{Path: "/usr/bin/true", Sha256: strings.Repeat("a", 64)}}
	if err := ValidateFilePolicy(&pb.FilePolicy{ExecMode: list, ExecAllow: one}); err != nil {
		t.Fatalf("a valid list was refused: %v", err)
	}
	for name, p := range map[string]*pb.FilePolicy{
		"empty list":     {ExecMode: list},
		"list, no mode":  {ExecAllow: one},
		"relative path":  {ExecMode: list, ExecAllow: []*pb.FilePolicyExecAdmit{{Path: "bin/true"}}},
		"bad digest":     {ExecMode: list, ExecAllow: []*pb.FilePolicyExecAdmit{{Path: "/a", Sha256: "abcd"}}},
		"unknown mode":   {ExecMode: 9},
		"write as entry": {Entries: []*pb.FilePolicyEntry{{Path: "/a", Op: pb.FilePolicyOp_FILE_POLICY_OP_WRITE}}},
	} {
		if err := ValidateFilePolicy(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	s, ctx := NewFilePolicyStore(nil), context.Background()
	policy := &pb.FilePolicy{ExecMode: list, ExecAllow: one}
	if err := s.SetDefault(ctx, policy); err == nil {
		t.Error("an allow list was stored as the backend default")
	}
	if err := s.SetOverride(ctx, "a-box", policy); err != nil {
		t.Fatal(err)
	}
	eff, err := s.Effective(ctx, "a-box")
	if err != nil || eff.GetExecMode() != list || len(eff.GetExecAllow()) != 1 {
		t.Fatalf("effective = %v, %v", eff, err)
	}
	if other, _ := s.Effective(ctx, "another"); other.GetExecMode() != 0 {
		t.Errorf("another box inherited the allow list: %v", other)
	}
}
