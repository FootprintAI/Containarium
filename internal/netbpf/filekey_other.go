//go:build !linux

package netbpf

import "errors"

// FileIdentityOf needs Linux (statx and mountinfo).
func FileIdentityOf(int, string) (FileIdentity, error) {
	return FileIdentity{}, errors.New("file identities need Linux")
}
