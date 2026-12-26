package server

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/pkg/core/incus"
)

// A skill's box has always been named from the skill id alone, so every
// caller that ran the same skill landed in one box, one UID and one
// workspace. A single-skill run made on behalf of an org now gets a box of
// its own. A run with no owner keeps the original name, so existing boxes
// and every caller that names a box without an owner are unchanged.
//
// The box name is also the tenant name and the login created for the box
// (on the host for the jump account and inside the box), and logins are
// limited to maxBoxTenantLen characters (pkg/core/container isValidUsername).
// An owner box name therefore has a fixed maximum length that does not
// depend on the skill id: a short readable label taken from the skill id and
// a digest of the skill id and the owner. The full skill id and the full
// owner digest are stamped on the box when it is created (incus
// AgentBoxSkillKey / AgentBoxOwnerKey), and every reuse compares them with
// the request: a box whose stamp does not match is refused, never shared.

// maxBoxTenantLen is the longest tenant name (= login) a box can be created
// with.
const maxBoxTenantLen = 32

// ownerBoxLabelLen is how many leading characters of the skill id an owner
// box name carries, for a reader; the stamp, not the label, says which skill
// the box belongs to.
const ownerBoxLabelLen = 8

// ownerBoxDigestLen is the number of hex digits of the skill+owner digest in
// an owner box name.
const ownerBoxDigestLen = 16

// ownerBoxMarker separates the label from the digest.
const ownerBoxMarker = "-o"

// ownerBoxLabel is the readable part of an owner box name: the skill id cut
// to ownerBoxLabelLen characters, without a trailing hyphen. Skills that
// share a label (hello-agent, hello-agent-claude) still get distinct boxes,
// because the digest covers the full skill id, and the stamp names the skill.
func ownerBoxLabel(skillID string) string {
	if len(skillID) > ownerBoxLabelLen {
		skillID = skillID[:ownerBoxLabelLen]
	}
	return strings.TrimRight(skillID, "-")
}

// ownerBoxDigest is the name-safe digest of one (skill, owner) pair.
func ownerBoxDigest(owner, skillID string) string {
	sum := sha256.Sum256([]byte(skillID + "\x00" + owner))
	return hex.EncodeToString(sum[:])[:ownerBoxDigestLen]
}

// ownerStamp is the value stamped on an owner box: the full SHA-256 of the
// owner id, so the stamp identifies the owner without spelling it out.
func ownerStamp(owner string) string {
	sum := sha256.Sum256([]byte(owner))
	return hex.EncodeToString(sum[:])
}

// boxTenantFor is the box (tenant) name for a skill run by owner. An empty
// owner yields the original per-skill name.
func boxTenantFor(owner, skillID string) string {
	if owner == "" {
		return agentBoxPrefix + skillID
	}
	return agentBoxPrefix + ownerBoxLabel(skillID) + ownerBoxMarker + ownerBoxDigest(owner, skillID)
}

// boxContainerFor is the container name for a skill run by owner. With no
// owner it is the skill's shared box.
func boxContainerFor(owner, skillID string) string {
	return boxTenantFor(owner, skillID) + containerSuffix
}

// hasOwnerBoxShapeFor reports whether container is named like an owner box
// of skillID. The name alone does not prove it: see isOwnerBoxOf.
func hasOwnerBoxShapeFor(container, skillID string) bool {
	rest, ok := strings.CutPrefix(container, agentBoxPrefix+ownerBoxLabel(skillID)+ownerBoxMarker)
	if !ok {
		return false
	}
	digest, ok := strings.CutSuffix(rest, containerSuffix)
	if !ok || len(digest) != ownerBoxDigestLen {
		return false
	}
	for _, c := range digest {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// isOwnerBoxOf reports whether info is an owner box of skillID: named like
// one and stamped with that skill and an owner.
func isOwnerBoxOf(info incus.ContainerInfo, skillID string) bool {
	return info.AgentBoxOwner != "" && info.AgentBoxSkill == skillID && hasOwnerBoxShapeFor(info.Name, skillID)
}

// checkBoxOwner fails closed unless the existing box is the one this run
// asked for: an owner box stamped with the same skill and owner, or, for a
// run with no owner, a box with no owner stamp.
func checkBoxOwner(info *incus.ContainerInfo, owner, skillID string) error {
	container := boxContainerFor(owner, skillID)
	if owner == "" {
		if info.AgentBoxOwner != "" {
			return status.Errorf(codes.FailedPrecondition,
				"agent box %q is stamped as an owner box, not the shared box of skill %q; refusing to reuse it", container, skillID)
		}
		return nil
	}
	if info.AgentBoxOwner == "" || info.AgentBoxSkill == "" {
		return status.Errorf(codes.FailedPrecondition,
			"agent box %q exists but carries no owner stamp (%s, %s), so it is not reused for this owner; an operator deletes the box so the next run creates it stamped",
			container, incus.AgentBoxOwnerKey, incus.AgentBoxSkillKey)
	}
	if info.AgentBoxOwner != ownerStamp(owner) || info.AgentBoxSkill != skillID {
		return status.Errorf(codes.FailedPrecondition,
			"agent box %q is stamped for a different owner or skill; refusing to reuse it", container)
	}
	return nil
}

// skillIDOfBox recovers the skill id a skill box belongs to. An owner box
// names its skill by its stamp; any other box by its name
// (agent-<skill>-container). known reports whether an id is in the catalog.
func skillIDOfBox(info incus.ContainerInfo, known func(string) bool) (skillID string, owner bool, ok bool) {
	if info.AgentBoxOwner != "" {
		id := info.AgentBoxSkill
		if id != "" && known(id) && hasOwnerBoxShapeFor(info.Name, id) {
			return id, true, true
		}
		return "", false, false
	}
	rest, ok := strings.CutPrefix(info.Name, agentBoxPrefix)
	if !ok {
		return "", false, false
	}
	rest, ok = strings.CutSuffix(rest, containerSuffix)
	if !ok || rest == "" || !known(rest) {
		return "", false, false
	}
	return rest, false, true
}

// runOwner is the owner a live run's boxes are named for: a live crew run's
// owner, empty included, else the owner a live single-skill run was
// registered with. Both are dropped when the run ends, not by journal age, and
// a reused run id carries only its new run's owner. Empty means the per-skill
// box names.
func (s *AgentSkillServer) runOwner(runID string) string {
	if v, ok := s.crewPeers.Load(runID); ok {
		if set, ok := v.(*crewPeerSet); ok {
			return set.owner
		}
	}
	if s.runs == nil {
		return ""
	}
	info, _ := s.runs.Get(runID)
	return info.Owner
}
