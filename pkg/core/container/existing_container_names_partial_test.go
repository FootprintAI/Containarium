package container

import (
	"testing"

	"github.com/footprintai/containarium/pkg/core/incus"
)

// partialListBackend lists every instance name, but its detailed listing
// misses one (a per-instance read failed and was skipped).
type partialListBackend struct {
	*incus.UnavailableBackend
}

func (partialListBackend) GetInstanceNames() ([]string, error) {
	return []string{"alice-container", "bob-container"}, nil
}

func (partialListBackend) ListContainers() ([]incus.ContainerInfo, error) {
	return []incus.ContainerInfo{{Name: "alice-container"}}, nil
}

// A box whose details could not be read still exists: the name snapshot that
// filters /authorized-keys must not drop it, or its login vanishes from a 200
// answer.
func TestExistingContainerNames_KeepsABoxWhoseDetailsCouldNotBeRead(t *testing.T) {
	m := NewWithBackend(partialListBackend{incus.NewUnavailableBackend()})
	names, err := m.ExistingContainerNames()
	if err != nil {
		t.Fatal(err)
	}
	if !names["alice-container"] || !names["bob-container"] {
		t.Errorf("names = %v, want both boxes", names)
	}
}
