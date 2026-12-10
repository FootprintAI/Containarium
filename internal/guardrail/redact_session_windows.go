//go:build windows

package guardrail

import (
	"errors"
	"os"
)

// Session-scoped redaction runs where the wrapper and the hook run: inside a
// box, on Linux. On Windows the state's privacy cannot be checked the same
// way, so a session is refused rather than kept somewhere less private.
var errSessionUnsupported = errors.New("guardrail: session-scoped redaction is not supported on windows")

func tryLockSession(*os.File) (bool, error) { return false, errSessionUnsupported }

func unlockSession(f *os.File) { _ = f.Close() }

func checkPrivateSessionDir(string, os.FileInfo) error { return errSessionUnsupported }
