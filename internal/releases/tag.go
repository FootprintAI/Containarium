package releases

import (
	"errors"
	"fmt"
	"strings"

	"github.com/blang/semver/v4"
)

// ErrInvalidTag is what ValidateTag returns, wrapped with the quoted tag.
var ErrInvalidTag = errors.New("invalid release tag")

// maxTagLen is far above any tag this project publishes.
const maxTagLen = 64

// ValidateTag accepts only a release tag as this project publishes them:
// "v" + a semantic version, with an optional pre-release suffix and no build
// metadata. A tag becomes one path segment of a download URL, and a valid one
// always has an order relative to the running version (see CheckDowngrade).
func ValidateTag(tag string) error {
	v, ok := strings.CutPrefix(tag, "v")
	if !ok || len(tag) > maxTagLen || strings.Contains(v, "+") {
		return fmt.Errorf("%w %q", ErrInvalidTag, tag)
	}
	if _, err := semver.Parse(v); err != nil {
		return fmt.Errorf("%w %q", ErrInvalidTag, tag)
	}
	return nil
}

// CheckDowngrade refuses a tag older than the running version unless
// allowDowngrade is set (#3059). Deliberately conservative: it refuses only
// when BOTH versions parse as semver and tag < running. An empty or non-semver
// running version (dev builds) and an unparseable tag are never refused,
// because we cannot tell that they are older. "latest" is a name, not a
// version: the caller resolves it and passes the tag it stands for. Semver ordering applies,
// so a pre-release (v1.2.0-rc1) is older than its release (1.2.0); build
// metadata is ignored. It does not check the tag's format; ValidateTag does.
func CheckDowngrade(running, tag string, allowDowngrade bool) error {
	if allowDowngrade || tag == "latest" {
		return nil
	}
	rv, err1 := semver.ParseTolerant(running)
	tv, err2 := semver.ParseTolerant(tag)
	if err1 != nil || err2 != nil {
		return nil
	}
	if tv.LT(rv) {
		return fmt.Errorf("refusing to downgrade: tag %s is older than the running version %s; pass --allow-downgrade (allow_downgrade) to install it deliberately", tag, running)
	}
	return nil
}
