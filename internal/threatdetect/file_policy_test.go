package threatdetect

import (
	"context"
	"errors"
	"strings"
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"google.golang.org/protobuf/proto"
)

func entry(path string, op pb.FilePolicyOp, exes ...string) *pb.FilePolicyEntry {
	return &pb.FilePolicyEntry{Path: path, Op: op, AllowedExes: exes}
}

func TestValidateFilePolicy(t *testing.T) {
	long := "/" + strings.Repeat("a", 5000)
	tooMany := &pb.FilePolicy{}
	for i := 0; i <= MaxFilePolicyEntries; i++ {
		tooMany.Entries = append(tooMany.Entries, entry("/f", pb.FilePolicyOp_FILE_POLICY_OP_OPEN))
	}
	tests := []struct {
		name    string
		p       *pb.FilePolicy
		wantErr bool
		tooBig  bool
	}{
		{"nil", nil, true, false},
		{"empty log-only", &pb.FilePolicy{Mode: pb.FilePolicyMode_FILE_POLICY_MODE_LOG_ONLY}, false, false},
		{"unknown mode", &pb.FilePolicy{Mode: 99}, true, false},
		{"valid entry", &pb.FilePolicy{Entries: []*pb.FilePolicyEntry{entry("/home/u/.ssh/id_ed25519", pb.FilePolicyOp_FILE_POLICY_OP_OPEN, "/usr/bin/ssh")}}, false, false},
		{"relative path", &pb.FilePolicy{Entries: []*pb.FilePolicyEntry{entry("etc/shadow", pb.FilePolicyOp_FILE_POLICY_OP_OPEN)}}, true, false},
		{"dot-dot path", &pb.FilePolicy{Entries: []*pb.FilePolicyEntry{entry("/etc/../etc/shadow", pb.FilePolicyOp_FILE_POLICY_OP_OPEN)}}, true, false},
		{"empty path", &pb.FilePolicy{Entries: []*pb.FilePolicyEntry{entry("", pb.FilePolicyOp_FILE_POLICY_OP_OPEN)}}, true, false},
		{"path too long", &pb.FilePolicy{Entries: []*pb.FilePolicyEntry{entry(long, pb.FilePolicyOp_FILE_POLICY_OP_OPEN)}}, true, false},
		{"unspecified op", &pb.FilePolicy{Entries: []*pb.FilePolicyEntry{entry("/f", pb.FilePolicyOp_FILE_POLICY_OP_UNSPECIFIED)}}, true, false},
		{"relative allowed exe", &pb.FilePolicy{Entries: []*pb.FilePolicyEntry{entry("/f", pb.FilePolicyOp_FILE_POLICY_OP_OPEN, "ssh")}}, true, false},
		{"too many entries", tooMany, true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateFilePolicy(tt.p)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if got := errors.Is(err, ErrFilePolicyTooLarge); got != tt.tooBig {
				t.Fatalf("errors.Is(ErrFilePolicyTooLarge) = %v, want %v", got, tt.tooBig)
			}
		})
	}
}

func TestResolveFilePolicy(t *testing.T) {
	backend := &pb.FilePolicy{Mode: pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE, Entries: []*pb.FilePolicyEntry{entry("/a", pb.FilePolicyOp_FILE_POLICY_OP_OPEN)}}
	override := &pb.FilePolicy{Entries: []*pb.FilePolicyEntry{entry("/b", pb.FilePolicyOp_FILE_POLICY_OP_EXEC)}}
	t.Run("built-in is log-only with no entries", func(t *testing.T) {
		got := ResolveFilePolicy(nil, nil)
		if got.GetMode() != pb.FilePolicyMode_FILE_POLICY_MODE_LOG_ONLY || len(got.GetEntries()) != 0 {
			t.Fatalf("got %v", got)
		}
	})
	t.Run("unspecified mode never resolves to enforce", func(t *testing.T) {
		got := ResolveFilePolicy(nil, &pb.FilePolicy{Entries: backend.Entries})
		if got.GetMode() != pb.FilePolicyMode_FILE_POLICY_MODE_LOG_ONLY {
			t.Fatalf("mode = %v, want LOG_ONLY", got.GetMode())
		}
	})
	t.Run("backend default applies with no override", func(t *testing.T) {
		if got := ResolveFilePolicy(nil, backend); !proto.Equal(got, backend) {
			t.Fatalf("got %v", got)
		}
	})
	t.Run("override entries replace, unset mode inherits", func(t *testing.T) {
		got := ResolveFilePolicy(override, backend)
		if got.GetMode() != pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE || len(got.GetEntries()) != 1 || got.GetEntries()[0].GetPath() != "/b" {
			t.Fatalf("got %v", got)
		}
	})
	t.Run("override mode wins", func(t *testing.T) {
		o := &pb.FilePolicy{Mode: pb.FilePolicyMode_FILE_POLICY_MODE_LOG_ONLY}
		got := ResolveFilePolicy(o, backend)
		if got.GetMode() != pb.FilePolicyMode_FILE_POLICY_MODE_LOG_ONLY || len(got.GetEntries()) != 1 || got.GetEntries()[0].GetPath() != "/a" {
			t.Fatalf("got %v", got)
		}
	})
	t.Run("resolve does not alias its inputs", func(t *testing.T) {
		got := ResolveFilePolicy(nil, backend)
		got.Entries[0].Path = "/mutated"
		if backend.Entries[0].Path != "/a" {
			t.Fatal("ResolveFilePolicy returned a reference into the stored policy")
		}
	})
}

func TestFilePolicyStore(t *testing.T) {
	ctx := context.Background()
	s := NewFilePolicyStore(nil) // in-memory
	if d, err := s.Default(ctx); err != nil || d != nil {
		t.Fatalf("fresh default = %v, %v", d, err)
	}
	def := &pb.FilePolicy{Mode: pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE, Entries: []*pb.FilePolicyEntry{entry("/a", pb.FilePolicyOp_FILE_POLICY_OP_OPEN)}}
	if err := s.SetDefault(ctx, def); err != nil {
		t.Fatal(err)
	}
	if err := s.SetOverride(ctx, "box1", &pb.FilePolicy{Entries: []*pb.FilePolicyEntry{entry("/b", pb.FilePolicyOp_FILE_POLICY_OP_OPEN)}}); err != nil {
		t.Fatal(err)
	}
	eff, err := s.Effective(ctx, "box1")
	if err != nil || eff.GetEntries()[0].GetPath() != "/b" || eff.GetMode() != pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE {
		t.Fatalf("effective box1 = %v, %v", eff, err)
	}
	if eff, _ := s.Effective(ctx, "other"); eff.GetEntries()[0].GetPath() != "/a" {
		t.Fatalf("effective other = %v", eff)
	}
	if err := s.ClearOverride(ctx, "box1"); err != nil {
		t.Fatal(err)
	}
	if o, _ := s.Override(ctx, "box1"); o != nil {
		t.Fatalf("override survived clear: %v", o)
	}
	if err := s.SetDefault(ctx, &pb.FilePolicy{Entries: []*pb.FilePolicyEntry{entry("rel", pb.FilePolicyOp_FILE_POLICY_OP_OPEN)}}); err == nil {
		t.Fatal("an invalid policy was stored")
	}
	if err := s.SetOverride(ctx, "", def); err == nil {
		t.Fatal("an override without a container was stored")
	}
}
