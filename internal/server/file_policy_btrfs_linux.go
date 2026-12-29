package server

import (
	"fmt"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// boxUnavailableReason says whether the file policy can work in the box whose
// init is pid, from the file system its root is on (#4144). That is asked of
// the box and not of its pool: a "dir" pool can sit on btrfs too.
func boxUnavailableReason(procRoot string, pid int64) (pb.FilePolicyBoxUnavailableReason, error) {
	root := filepath.Join(procRoot, strconv.FormatInt(pid, 10), "root")
	var st unix.Statfs_t
	if err := unix.Statfs(root, &st); err != nil {
		return boxAvailable, fmt.Errorf("statfs the box root: %w", err)
	}
	return reasonForFilesystem(int64(st.Type)), nil //nolint:unconvert // the width differs by architecture
}

func reasonForFilesystem(magic int64) pb.FilePolicyBoxUnavailableReason {
	// Compared as 32 bits: where the field is that narrow the value is negative.
	if uint32(magic) == unix.BTRFS_SUPER_MAGIC { // #nosec G115 -- a 32-bit magic number
		return pb.FilePolicyBoxUnavailableReason_FILE_POLICY_BOX_UNAVAILABLE_REASON_BTRFS
	}
	return boxAvailable
}
