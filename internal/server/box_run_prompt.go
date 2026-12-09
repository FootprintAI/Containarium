package server

import (
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// A run's prompt reaches its engine as a file the engine reads on stdin, never
// as part of the run's command. The command is a single exec argument on its
// way into the box (`sh -c <script>`), which Linux caps at 128 KiB
// (MAX_ARG_STRLEN), so a prompt quoted into it made a large prompt fail at
// start; the run record, which stores the command and is written through a
// script, had the same limit.
//
// The file is written the way WriteBoxFile writes one (box_file_write.go): the
// bytes travel through the container file API, never through a shell, into a
// root-made staging file with an unguessable name, which is handed to the user
// the run executes as; that user's own script moves it into the user's private
// run directory. The root write is never aimed at a path the box user
// influences. The file is 0600 in a 0700 directory, so only the user running
// the engine reads it, and the run's shell unlinks it as soon as it has it
// open (coderun.PromptFileCommand), before the engine starts.

// boxRunPromptPath is where a run's prompt waits for the run's shell to open it.
func boxRunPromptPath(dir, name string) string { return dir + "/" + name + ".prompt" }

// boxRunPromptPlaceScript runs as the run's user under set -e: it makes sure of
// the user's private run directory (boxRunEnsureDirScript, which refuses a
// symlink or another user's directory) and moves the staged prompt into it,
// 0600. The temp file sits beside the destination so the rename is atomic; mv
// -T replaces a symlink at the destination instead of following it. The trap
// removes the staged file and the temp file on any exit.
func boxRunPromptPlaceScript(dir, name, stage string) string {
	q := shellSingleQuote
	return "set -eu\numask 077\n" +
		"stage=" + q(stage) + "\n" +
		"dst=" + q(boxRunPromptPath(dir, name)) + "\n" +
		`tmp="$dst.tmp.$$"
trap 'rm -f -- "$stage" "$tmp"' EXIT
` + boxRunEnsureDirScript(dir) +
		`cat -- "$stage" > "$tmp"
chmod 0600 -- "$tmp"
mv -fT -- "$tmp" "$dst"
`
}

// placeBoxRunPrompt puts prompt at boxRunPromptPath(dir, name), owned by runAs
// and readable by it alone. A failure leaves neither the staged file nor the
// prompt file behind. No error made here holds the prompt.
func (s *ContainerServer) placeBoxRunPrompt(rootExec boxScriptFunc, userExec boxRunStartFunc, box, runAs, dir, name, prompt string) error {
	write := s.boxFileWriteFn()
	if write == nil {
		return status.Error(codes.Unavailable, "no container backend to write the run's prompt on")
	}
	stage, removeStage, err := s.stageBoxFile(rootExec, box, runAs, func(box, stage string) error {
		if err := write(box, stage, []byte(prompt), "0600"); err != nil {
			return status.Errorf(codes.Unavailable, "write the run's prompt: %v", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if _, err := userExec(box, runAs, boxRunPromptPlaceScript(dir, name, stage)); err != nil {
		removeStage()
		return status.Errorf(codes.Unavailable, "place the run's prompt: %v", err)
	}
	return nil
}

// discardBoxRunPrompt removes a run's prompt file after a start that placed it
// failed before the run's own shell could open and unlink it. It runs as the
// run's user, whose directory the file is in, never as root over a path that
// user controls. Best effort: the start's own error is what the caller reports.
func discardBoxRunPrompt(userExec boxRunStartFunc, box, runAs, dir, name string) {
	_, _ = userExec(box, runAs, "rm -f -- "+shellSingleQuote(boxRunPromptPath(dir, name))+"\n")
}
