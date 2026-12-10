package container

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	"github.com/footprintai/containarium/pkg/core/ostype"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// A warning goes into a proto3 string field, which must be valid UTF-8: a
// failing step's output cut at a byte offset must not make the create fail.
func TestStackStepWarning_IsValidUTF8AndOneLine(t *testing.T) {
	out := strings.Repeat("“", 200) + "\xe2" // truncated mid-rune
	cmd := "echo " + strings.Repeat("“", 40) + "\nmore"
	err := errors.New("exit status 1: ..." + out[1:] + "\nsecond line")
	w := stackStepWarning("s", "pre-install", 1, 2, cmd, err)
	if !utf8.ValidString(w) {
		t.Fatalf("warning is not valid UTF-8: %q", w)
	}
	if strings.ContainsAny(w, "\r\n") {
		t.Errorf("warning spans lines: %q", w)
	}
	if _, merr := proto.Marshal(&pb.CreateContainerResponse{Warnings: []string{w}}); merr != nil {
		t.Fatalf("response with the warning does not marshal: %v", merr)
	}
}

// The failing step is the one named: the download is step 8 of 11, and the
// later cleanup step that also matches is reported separately.
func TestInstallPackagesCollect_NamesTheFailedStep(t *testing.T) {
	b := &exitCodeBackend{fail: func(c []string) bool {
		return strings.Contains(strings.Join(c, " "), "android-studio.tar.gz")
	}}
	warnings, _ := NewWithBackend(b).installPackagesCollect("box-container", false, "android-studio", nil, "alice", ostype.Debian)
	if len(warnings) == 0 || !strings.Contains(warnings[0], "step 8 of 11") || !strings.Contains(warnings[0], "wget") {
		t.Errorf("warnings=%v, want the download step named first", warnings)
	}
}

// A failed stack step does not fail the create, but the caller is told which
// step failed (#4171).
func TestInstallPackagesCollect_FailedStackStepIsReported(t *testing.T) {
	b := &exitCodeBackend{fail: func(c []string) bool {
		return strings.Contains(strings.Join(c, " "), "android-studio.tar.gz")
	}}
	warnings, err := NewWithBackend(b).installPackagesCollect("box-container", false, "android-studio", nil, "alice", ostype.Debian)
	if err != nil {
		t.Fatalf("a failed stack step must not fail the create: %v", err)
	}
	if len(warnings) == 0 {
		t.Fatal("no warning for the failed stack step")
	}
	w := strings.Join(warnings, "\n")
	for _, want := range []string{"android-studio", "pre-install step", "exit status 100"} {
		if !strings.Contains(w, want) {
			t.Errorf("warning %q does not mention %q", w, want)
		}
	}
}

func TestInstallPackagesCollect_NoWarningWhenStepsSucceed(t *testing.T) {
	warnings, err := NewWithBackend(&exitCodeBackend{}).installPackagesCollect("box-container", false, "android-studio", nil, "alice", ostype.Debian)
	if err != nil || len(warnings) != 0 {
		t.Fatalf("warnings=%v err=%v", warnings, err)
	}
}
