//go:build windows

package guardraildropin

import "io/fs"

// fileOwner: Windows has no uid. The daemon is Linux-only; this lets the
// package build there, and the host socket check fails closed.
func fileOwner(fs.FileInfo) (uint32, bool) { return 0, false }
