package mcp

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
)

// runnerCreateAPI records the create the provision_runners tool sends and
// fails it, so the run stops before any SSH or GitHub call.
type runnerCreateAPI struct {
	API
	got []CreateContainerRequest
}

func (f *runnerCreateAPI) ListContainers() (*ListContainersResponse, error) {
	return &ListContainersResponse{}, nil
}

func (f *runnerCreateAPI) GetContainer(string) (*GetContainerResponse, error) {
	return nil, errors.New("container not found")
}

func (f *runnerCreateAPI) CreateContainer(req CreateContainerRequest) (*CreateContainerResponse, error) {
	f.got = append(f.got, req)
	return nil, errors.New("stop here")
}

func writeRunnerTestKey(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "id_rsa"), pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "id_rsa.pub"), ssh.MarshalAuthorizedKey(sshPub), 0o600); err != nil {
		t.Fatal(err)
	}
}

// #4597: runner boxes get Podman only when the caller asks for it.
func TestProvisionRunners_PodmanOnlyWhenAsked(t *testing.T) {
	for _, tc := range []struct {
		name  string
		extra map[string]interface{}
		want  bool
	}{
		{name: "default"},
		{name: "false", extra: map[string]interface{}{"enable_podman": false}},
		{name: "asked", extra: map[string]interface{}{"enable_podman": true}, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeRunnerTestKey(t)
			args := map[string]interface{}{"repo": "owner/repo", "github_pat": "test-token"}
			for k, v := range tc.extra {
				args[k] = v
			}
			api := &runnerCreateAPI{}
			if _, err := handleProvisionRunners(api, args); err != nil {
				t.Fatalf("provision: %v", err)
			}
			if len(api.got) != 1 {
				t.Fatalf("CreateContainer called %d times, want 1", len(api.got))
			}
			if api.got[0].EnablePodman != tc.want {
				t.Errorf("enablePodman = %v, want %v", api.got[0].EnablePodman, tc.want)
			}
		})
	}
}

func TestProvisionRunners_SchemaHasEnablePodman(t *testing.T) {
	for _, tool := range runnerTools() {
		if tool.Name != "provision_runners" {
			continue
		}
		props, _ := tool.InputSchema["properties"].(map[string]interface{})
		if _, ok := props["enable_podman"]; !ok {
			t.Fatal("provision_runners schema has no enable_podman property")
		}
	}
}
