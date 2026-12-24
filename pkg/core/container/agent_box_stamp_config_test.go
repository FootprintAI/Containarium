package container

import (
	"testing"

	"github.com/footprintai/containarium/pkg/core/incus"
)

// TestCreate_AgentBoxStampInCreateConfig: an agent skill's owner box carries
// its skill and owner stamp in the create call's own instance config, so no
// instance exists without it; a box created without an owner has neither key.
func TestCreate_AgentBoxStampInCreateConfig(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	for _, tc := range []struct {
		name, skill, owner string
	}{
		{"owner box", "coder", "0123abcd"},
		{"no owner", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			backend := &stagesBackend{}
			m := NewWithBackend(backend)
			opts := stagesOpts()
			opts.AgentBoxSkill, opts.AgentBoxOwner = tc.skill, tc.owner
			if _, err := m.Create(opts); err != nil {
				t.Fatalf("Create: %v", err)
			}
			cfg := backend.createdConfig.ExtraConfig
			skill, hasSkill := cfg[incus.AgentBoxSkillKey]
			owner, hasOwner := cfg[incus.AgentBoxOwnerKey]
			if tc.owner == "" {
				if hasSkill || hasOwner {
					t.Fatalf("a box with no owner got a stamp: (%q, %q)", skill, owner)
				}
				return
			}
			if skill != tc.skill || owner != tc.owner {
				t.Fatalf("create config stamp = (%q, %q), want (%q, %q)", skill, owner, tc.skill, tc.owner)
			}
		})
	}
}
