package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"path"
	"regexp"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/coderun"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// WriteBoxFile (#3548): put one file in a box user's home so a run can read it,
// with no SSH client and no bytes embedded in a `command` run.
//
// "The box user" is the box's owner by default. A write made for a platform
// run (for_run, #3678) on a box with a recorded tool-access level goes to the
// unprivileged run user instead, whose home is private to it: the run executes
// as that user, so it can read the file and no other non-root user on the box
// can. A plain write stays in the owner's home, where an SSH session reads it.
//
// The bytes travel through the container file API, never through a shell, so
// content can never be read as a command. That API writes as root, though, and
// follows symlinks in the path, so it is never aimed at a path the box user
// influences: the file lands in an unguessable root-made staging name, is
// handed to the box user, and the box user's own script moves it into place.
// Whatever the user's directory layout is, the final write can reach only what
// the user could already write. The rename makes the file appear whole or not
// at all, and the checksum is taken over the bytes on the box, before the rename.

const (
	// MaxBoxFileBytes is the largest file WriteBoxFile accepts. Under gRPC's
	// default 4 MiB message cap with room for the JSON/base64 gateway framing.
	MaxBoxFileBytes = coderun.MaxBoxFileBytes
	// DaemonCapBoxFiles: the WriteBoxFile RPC (#3548).
	DaemonCapBoxFiles = "box_files"
	// DaemonCapBoxFilesRunUser: with for_run set, on a box with a recorded
	// tool-access level, WriteBoxFile and WriteBoxFileStream place the file in
	// the unprivileged run user's home, owned by the run user (#3678).
	DaemonCapBoxFilesRunUser = "box_files_run_user"

	boxFileDefaultMode     = "0600"
	boxFileStageDefaultDir = "/tmp"
	// Printed on the script's stderr so the daemon can tell a refusal from a failure.
	boxFileMarkerDir = "CBF_ERR_DIR"
	boxFileMarkerSHA = "CBF_ERR_SHA"
)

var boxFileSHA256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// boxFileWriteFunc is the file API seam: write content at path inside the box.
type boxFileWriteFunc func(box, path string, content []byte, mode string) error

func (s *ContainerServer) boxFileWriteFn() boxFileWriteFunc {
	if s.boxFileWrite != nil {
		return s.boxFileWrite
	}
	if s.manager == nil {
		return nil
	}
	return s.manager.WriteFile
}

// cleanBoxFilePath validates a path relative to the box user's home. It
// demands the canonical spelling rather than cleaning it, so what the caller
// asked for is what is written.
func cleanBoxFilePath(p string) (string, error) { return coderun.CleanHomeRelPath("path", p) }

// WriteBoxFile implements pb.ContainerServiceServer.
func (s *ContainerServer) WriteBoxFile(ctx context.Context, req *pb.WriteBoxFileRequest) (*pb.WriteBoxFileResponse, error) {
	f, err := validateBoxFileTarget(req.GetUsername(), req.GetPath(), req.GetMode(), req.GetSha256(), req.GetForRun())
	if err != nil {
		return nil, err
	}
	if len(req.GetContent()) > MaxBoxFileBytes {
		return nil, status.Errorf(codes.InvalidArgument, "content is %d bytes; the limit is %d", len(req.GetContent()), MaxBoxFileBytes)
	}
	if err := s.authorizeBoxRuns(ctx, req.GetUsername()); err != nil {
		return nil, err
	}
	write := s.boxFileWriteFn()
	if write == nil {
		return nil, status.Error(codes.Unavailable, "no container backend to write a file on")
	}
	got, err := s.placeBoxFile(ctx, f, func(box, stage string) error {
		if err := write(box, stage, req.GetContent(), "0600"); err != nil {
			return status.Errorf(codes.Unavailable, "write %s: %v", req.GetPath(), err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &pb.WriteBoxFileResponse{Path: f.dst, Size: int64(len(req.GetContent())), Sha256: got}, nil
}

// boxFileTarget is a validated write request: who, where, how. forRun marks a
// file for a platform run. user (the OS user the file is placed as, see
// boxFileUser) and dst are set by placeBoxFile once the home directory is
// known.
type boxFileTarget struct {
	username, rel, mode, want string
	forRun                    bool
	user, dst                 string
}

// validateBoxFileTarget checks what WriteBoxFile and WriteBoxFileStream share,
// before the box is touched: the owner, the path, the mode and the checksum.
func validateBoxFileTarget(username, p, mode, want string, forRun bool) (*boxFileTarget, error) {
	if err := validateBoxRunOwner(username); err != nil {
		return nil, err
	}
	rel, err := cleanBoxFilePath(p)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if mode == "" {
		mode = boxFileDefaultMode
	}
	if mode != "0600" && mode != "0400" {
		return nil, status.Error(codes.InvalidArgument, `mode must be "0600" or "0400"`)
	}
	if want != "" && !boxFileSHA256Pattern.MatchString(want) {
		return nil, status.Error(codes.InvalidArgument, "sha256 must be 64 lowercase hex characters")
	}
	return &boxFileTarget{username: username, rel: rel, mode: mode, want: want, forRun: forRun}, nil
}

// placeBoxFile resolves the user and home the file is placed as (see
// boxFileUser), stages the bytes for that user (stageBoxFile) and runs that
// user's placement script; it returns the checksum of the bytes on the box.
// Every failure removes the staging file, so nothing is left at or beside
// f.dst. writeStage returns a status error.
func (s *ContainerServer) placeBoxFile(ctx context.Context, f *boxFileTarget, writeStage func(box, stage string) error) (string, error) {
	rootExec, userExec := s.boxRunExecFn(), s.boxRunStartExecFn()
	if rootExec == nil || userExec == nil {
		return "", status.Error(codes.Unavailable, "no container backend to write a file on")
	}
	box := f.username + "-container"
	user, home, err := s.boxFileUser(ctx, rootExec, userExec, box, f.username, f.forRun)
	if err != nil {
		return "", err
	}
	home = strings.TrimSpace(home)
	if !path.IsAbs(home) || path.Clean(home) != home || strings.ContainsAny(home, "\n\x00") {
		return "", status.Errorf(codes.FailedPrecondition, "the home directory of %s %q is not a plain absolute path", user, home)
	}
	if user == boxRunUnprivilegedUser && boxRunManagedPath(f.rel) {
		return "", status.Errorf(codes.InvalidArgument, "%s is managed by the platform: each run start rewrites it, so a file written there would be lost; choose another path (#3701)", f.rel)
	}
	f.user, f.dst = user, path.Join(home, f.rel)

	stage, removeStage, err := s.stageBoxFile(rootExec, box, f.user, writeStage)
	if err != nil {
		return "", err
	}
	out, err := userExec(box, f.user, boxFilePlaceScript(f.dst, stage, f.want, f.mode))
	if err != nil {
		removeStage()
		switch {
		case strings.Contains(err.Error(), boxFileMarkerSHA):
			return "", status.Errorf(codes.DataLoss, "the bytes on the box do not match sha256 %s; no file was written", f.want)
		case strings.Contains(err.Error(), boxFileMarkerDir):
			return "", status.Errorf(codes.FailedPrecondition, "%s is a directory", f.rel)
		}
		return "", status.Errorf(codes.FailedPrecondition, "place %s: %v", f.rel, err)
	}
	got := strings.TrimSpace(out)
	if !boxFileSHA256Pattern.MatchString(got) {
		return "", status.Errorf(codes.Internal, "the box reported no checksum for %s", f.rel)
	}
	return got, nil
}

// stageBoxFile has writeStage fill a root-made staging file with an unguessable
// name and hands that file to user. It returns the staging path and a function
// that removes it as root, which the caller runs when it fails to place the
// file. A failure here has already removed the staging file. writeStage
// returns a status error.
func (s *ContainerServer) stageBoxFile(rootExec boxScriptFunc, box, user string, writeStage func(box, stage string) error) (stage string, remove func(), err error) {
	stage, err = s.newBoxFileStagePath()
	if err != nil {
		return "", nil, status.Errorf(codes.Internal, "stage name: %v", err)
	}
	remove = func() { _, _ = rootExec(box, "rm -f -- "+shellSingleQuote(stage)) }
	if err := writeStage(box, stage); err != nil {
		remove()
		return "", nil, err
	}
	if _, err := rootExec(box, "chown -- "+shellSingleQuote(user)+" "+shellSingleQuote(stage)); err != nil {
		remove()
		return "", nil, status.Errorf(codes.Unavailable, "hand the staged file to %s: %v", user, err)
	}
	return stage, remove, nil
}

// boxFileUser returns the OS user a file is placed as and that user's home
// (#3678): the box's owner, or, for a write made for a platform run (forRun) on
// a box with a recorded tool-access level, the unprivileged run user the run
// executes as. A write not made for a run is the owner's and reads no level.
// The run user's home is 0700 and the file is placed by the run user itself, so
// the run can read the file and no other non-root user on the box can. The run
// user is created if it does not exist yet (the same idempotent root step a run
// takes), so a file can be written before the box's first run. The level is read
// before anything on the box is changed, and a read error refuses the write
// rather than placing the file where the run cannot read it.
func (s *ContainerServer) boxFileUser(ctx context.Context, rootExec boxScriptFunc, userExec boxRunStartFunc, box, username string, forRun bool) (user, home string, err error) {
	level := ""
	if forRun {
		if level, err = s.boxRunRecordedToolAccess(ctx, username); err != nil {
			return "", "", status.Errorf(codes.Unavailable, "read the tool-access level of %q: %v", username, err)
		}
	}
	if level == "" {
		home, err := resolveBoxRunHome(userExec, box, username)
		return username, home, err
	}
	runHome, err := provisionBoxRunUser(rootExec, box)
	if err != nil {
		return "", "", status.Errorf(codes.Unavailable, "prepare the unprivileged run user on %q: %v", username, err)
	}
	return boxRunUnprivilegedUser, runHome, nil
}

func (s *ContainerServer) newBoxFileStagePath() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	dir := s.boxFileStageDir
	if dir == "" {
		dir = boxFileStageDefaultDir
	}
	return path.Join(dir, ".cbf-"+hex.EncodeToString(b[:])), nil
}

// boxFilePlaceScript runs as the box user: move the staged bytes to dst. umask
// 077 makes new parent directories 0700. The temp file sits beside dst so the
// final rename is atomic; the trap removes it and the staged file on any exit.
func boxFilePlaceScript(dst, stage, want, mode string) string {
	return fmt.Sprintf(`set -eu
umask 077
dst=%s
stage=%s
want=%s
tmp="$dst.cbf.$$"
trap 'rm -f -- "$stage" "$tmp"' EXIT
if [ -d "$dst" ]; then echo %s >&2; exit 3; fi
mkdir -p -- "$(dirname -- "$dst")"
cat -- "$stage" > "$tmp"
got=$(sha256sum -- "$tmp" | cut -d' ' -f1)
if [ -n "$want" ] && [ "$got" != "$want" ]; then echo %s >&2; exit 4; fi
chmod %s -- "$tmp"
mv -fT -- "$tmp" "$dst"
printf '%%s\n' "$got"
`, shellSingleQuote(dst), shellSingleQuote(stage), shellSingleQuote(want), boxFileMarkerDir, boxFileMarkerSHA, mode)
}
