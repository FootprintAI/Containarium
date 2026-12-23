package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Podman support makes a box privileged where the daemon allows it, so
// creating does not turn it on unless asked.
func TestCreatePodmanFlagDefaultsOff(t *testing.T) {
	if f := createCmd.Flags().Lookup("podman"); f == nil || f.DefValue != "false" {
		t.Errorf("create --podman default = %v, want false", f)
	}
}

// With Podman off by default, a Docker stack on an LXC box would be created
// without nesting, and Docker inside it could not start a container. Create
// refuses that combination instead of making such a box (#4568).
func TestCheckStackNeedsPodman(t *testing.T) {
	const (
		unspecified = pb.IsolationType_ISOLATION_TYPE_UNSPECIFIED
		lxc         = pb.IsolationType_ISOLATION_TYPE_CONTAINER
		vm          = pb.IsolationType_ISOLATION_TYPE_VM
		ubuntu      = pb.OSType_OS_TYPE_UNSPECIFIED
	)
	tests := []struct {
		name      string
		stack     string
		podman    bool
		isolation pb.IsolationType
		osType    pb.OSType
		refused   bool
	}{
		{"docker stack, default flags", "docker", false, unspecified, ubuntu, true},
		{"gpu-docker stack, explicit container", "gpu-docker", false, lxc, ubuntu, true},
		{"kind-kubeflow stack", "kind-kubeflow", false, unspecified, ubuntu, true},
		{"docker stack with --podman", "docker", true, unspecified, ubuntu, false},
		{"docker stack in a VM", "docker", false, vm, ubuntu, false},
		{"docker stack on Windows (a VM by default)", "docker", false, unspecified, pb.OSType_OS_TYPE_WINDOWS_2022, false},
		{"other stack", "fullstack", false, unspecified, ubuntu, false},
		{"no stack", "", false, unspecified, ubuntu, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkStackNeedsPodman(tt.stack, tt.podman, tt.isolation, tt.osType)
			if (err != nil) != tt.refused {
				t.Fatalf("err = %v, refused want %v", err, tt.refused)
			}
			if err != nil && (!strings.Contains(err.Error(), "--podman") || !strings.Contains(err.Error(), tt.stack)) {
				t.Errorf("error %q must name the stack and --podman", err)
			}
		})
	}
}

// runCreate applies the check before it creates anything.
func TestRunCreate_RefusesDockerStackWithoutPodman(t *testing.T) {
	oKey, oStack, oPodman, oIso, oOS, oServer, oNoKey := sshKeyPath, stackID, enablePodman, isolationStr, osTypeStr, serverAddr, noSSHKey
	t.Cleanup(func() {
		sshKeyPath, stackID, enablePodman, isolationStr, osTypeStr, serverAddr, noSSHKey = oKey, oStack, oPodman, oIso, oOS, oServer, oNoKey
	})
	key := filepath.Join(t.TempDir(), "id.pub")
	if err := os.WriteFile(key, []byte("ssh-ed25519 AAAA test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sshKeyPath, stackID, enablePodman, isolationStr, osTypeStr, noSSHKey = key, "docker", false, "", "", false
	// An address nothing listens on: a create that got past the check would
	// fail on the connection, not with this message.
	serverAddr = "127.0.0.1:1"

	err := runCreate(createCmd, []string{"alice"})
	if err == nil || !strings.Contains(err.Error(), "--podman") || !strings.Contains(err.Error(), `"docker"`) {
		t.Fatalf("err = %v; want a refusal that names the stack and --podman", err)
	}
}

// The create help no longer says every box has Podman.
func TestCreateHelpDoesNotPromisePodman(t *testing.T) {
	long := createCmd.Long
	for _, stale := range []string{"Ubuntu + Podman support", "  - Podman and podman-compose installed\n"} {
		if strings.Contains(long, stale) {
			t.Errorf("create help still says %q", stale)
		}
	}
	if !strings.Contains(long, "--podman") {
		t.Error("create help should say Podman is installed only with --podman")
	}
}
