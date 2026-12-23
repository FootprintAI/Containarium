package server

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// A skill's box has always been named from the skill id alone, so every
// caller that ran the same skill landed in one box, one UID and one
// workspace. A run made on behalf of an org now gets a box of its own: the
// name carries a short, stable digest of the owner. A run with no known
// owner keeps the original name, so existing boxes and every caller that
// names a box without an owner are unchanged.

// ownerBoxSuffixLen is the number of hex digits of the owner digest in a box
// name. Container names are short (63 characters at most), so the owner is
// never spelled out; 40 bits keeps two owners of one skill apart.
const ownerBoxSuffixLen = 10

// ownerBoxMarker separates the skill id from the owner digest.
const ownerBoxMarker = "-o"

// ownerDigest is the stable, name-safe form of an owner id.
func ownerDigest(owner string) string {
	sum := sha256.Sum256([]byte(owner))
	return hex.EncodeToString(sum[:])[:ownerBoxSuffixLen]
}

// boxTenantFor is the box (tenant) name for a skill run by owner. An empty
// owner yields the original per-skill name.
func boxTenantFor(owner, skillID string) string {
	if owner == "" {
		return agentBoxPrefix + skillID
	}
	return agentBoxPrefix + skillID + ownerBoxMarker + ownerDigest(owner)
}

// boxContainerFor is the container name for a skill run by owner.
func boxContainerFor(owner, skillID string) string {
	return boxTenantFor(owner, skillID) + "-container"
}

// isOwnerBoxOf reports whether container is an owner-specific box of skillID.
func isOwnerBoxOf(container, skillID string) bool {
	rest, ok := strings.CutPrefix(container, agentBoxPrefix+skillID+ownerBoxMarker)
	if !ok {
		return false
	}
	digest, ok := strings.CutSuffix(rest, "-container")
	if !ok || len(digest) != ownerBoxSuffixLen {
		return false
	}
	for _, c := range digest {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// skillIDOfBox recovers the skill id from a skill box's container name. The
// whole remainder is tried first, so a skill whose id happens to end like an
// owner suffix is still found; known reports whether an id is in the catalog.
func skillIDOfBox(container string, known func(string) bool) (string, bool) {
	rest, ok := strings.CutPrefix(container, agentBoxPrefix)
	if !ok {
		return "", false
	}
	rest, ok = strings.CutSuffix(rest, "-container")
	if !ok || rest == "" {
		return "", false
	}
	if known(rest) {
		return rest, true
	}
	if i := strings.LastIndex(rest, ownerBoxMarker); i > 0 {
		if id := rest[:i]; known(id) && isOwnerBoxOf(agentBoxPrefix+rest+"-container", id) {
			return id, true
		}
	}
	return "", false
}
