//go:build !linux

package server

import "syscall"

// statCtime is unused off Linux, where openInBox never succeeds.
func statCtime(*syscall.Stat_t) int64 { return 0 }
