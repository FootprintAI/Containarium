package stacks

import (
	"embed"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

//go:embed *.yaml
var embeddedFS embed.FS

// StackParameter describes an input the stack accepts at install time.
// Parameters are surfaced in the web UI's Create Container dialog and forwarded
// to install scripts as environment variables (CONTAINARIUM_STACK_<NAME>).
type StackParameter struct {
	// Name is the parameter key (e.g., "kubeflow_user"). The env var seen by
	// install scripts is CONTAINARIUM_STACK_<NAME>.
	Name string `yaml:"name" json:"name"`
	// Label is the human-readable label shown in the web UI form.
	Label string `yaml:"label" json:"label"`
	// Description is optional helper text shown below the form field.
	Description string `yaml:"description,omitempty" json:"description,omitempty"`
	// Type is "string", "password", "number", or "boolean". Controls how the
	// web UI renders the field; the value is always sent as a string.
	Type string `yaml:"type" json:"type"`
	// Default is the fallback if the user leaves the field blank.
	Default string `yaml:"default,omitempty" json:"default,omitempty"`
	// Required marks the parameter as mandatory in the web UI form.
	Required bool `yaml:"required,omitempty" json:"required,omitempty"`
}

// Stack represents a pre-configured software stack
type Stack struct {
	ID          string           `yaml:"id" json:"id"`
	Name        string           `yaml:"name" json:"name"`
	Description string           `yaml:"description" json:"description"`
	Icon        string           `yaml:"icon" json:"icon"`
	PreInstall  []string         `yaml:"pre_install" json:"preInstall"`
	Packages    []string         `yaml:"packages" json:"packages"`
	PostInstall []string         `yaml:"post_install" json:"postInstall"`
	Parameters  []StackParameter `yaml:"parameters,omitempty" json:"parameters,omitempty"`
	// RHEL-specific overrides (optional; falls back to default fields if empty)
	RHELPreInstall  []string `yaml:"rhel_pre_install,omitempty" json:"rhelPreInstall,omitempty"`
	RHELPackages    []string `yaml:"rhel_packages,omitempty" json:"rhelPackages,omitempty"`
	RHELPostInstall []string `yaml:"rhel_post_install,omitempty" json:"rhelPostInstall,omitempty"`
}

// GetPreInstallForFamily returns the pre-install commands for the given OS family.
func (s *Stack) GetPreInstallForFamily(family string) []string {
	if family == "rhel" && len(s.RHELPreInstall) > 0 {
		return s.RHELPreInstall
	}
	return s.PreInstall
}

// GetPackagesForFamily returns the packages for the given OS family.
func (s *Stack) GetPackagesForFamily(family string) []string {
	if family == "rhel" && len(s.RHELPackages) > 0 {
		return s.RHELPackages
	}
	return s.Packages
}

// GetPostInstallForFamily returns the post-install commands for the given OS family.
func (s *Stack) GetPostInstallForFamily(family string) []string {
	if family == "rhel" && len(s.RHELPostInstall) > 0 {
		return s.RHELPostInstall
	}
	return s.PostInstall
}

// Config holds the stack configuration
type Config struct {
	BaseScripts []Stack `yaml:"base_scripts" json:"baseScripts"`
	Stacks      []Stack `yaml:"stacks" json:"stacks"`
}

// Manager manages stack definitions
type Manager struct {
	config Config
	mu     sync.RWMutex
}

var (
	defaultManager *Manager
	once           sync.Once
)

// DefaultConfigPaths are the default locations to search for stacks.yaml,
// tried in order before falling back to the embedded catalog.
//
// "./configs/stacks.yaml" used to be listed here and was removed deliberately.
// It resolved only when the process CWD happened to be a repo checkout, so the
// CLI's stack list depended on the directory it was run from — and the repo copy
// had drifted badly from the embedded one (5 stacks missing, and every
// rhel_packages/rhel_pre_install/rhel_post_install override absent, which made
// RHEL installs silently fall back to Debian package names). The embedded catalog
// plus the /etc/containarium override covers every real case; the repo copy is
// gone. See #1131.
// No entry may be relative: this is read at process start-up, including by
// `containariumd box-exec`, which runs as root in a directory the caller chose.
var DefaultConfigPaths = []string{
	"/etc/containarium/stacks.yaml",
}

// New creates a new stack manager
func New() *Manager {
	return &Manager{}
}

// GetDefault returns the default stack manager (singleton)
func GetDefault() *Manager {
	once.Do(func() {
		defaultManager = New()
		// Try to load from default paths
		for _, path := range DefaultConfigPaths {
			if err := defaultManager.LoadFromFile(path); err == nil {
				return
			}
		}
		// If no file found, load embedded default
		_ = defaultManager.LoadEmbedded()
	})
	return defaultManager
}

// LoadFromFile loads stack configuration from a YAML file
func (m *Manager) LoadFromFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("failed to read stacks file: %w", err)
	}

	return m.LoadFromBytes(data)
}

// LoadEmbedded loads the embedded default stacks configuration
func (m *Manager) LoadEmbedded() error {
	data, err := embeddedFS.ReadFile("stacks.yaml")
	if err != nil {
		return fmt.Errorf("failed to read embedded stacks: %w", err)
	}
	return m.LoadFromBytes(data)
}

// LoadFromBytes loads stack configuration from YAML bytes
func (m *Manager) LoadFromBytes(data []byte) error {
	var config Config
	if err := yaml.Unmarshal(data, &config); err != nil {
		return fmt.Errorf("failed to parse stacks YAML: %w", err)
	}

	m.mu.Lock()
	m.config = config
	m.mu.Unlock()

	return nil
}

// GetStack returns a stack by ID
func (m *Manager) GetStack(id string) (*Stack, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	for _, stack := range m.config.Stacks {
		if stack.ID == id {
			return &stack, nil
		}
	}

	return nil, fmt.Errorf("stack not found: %s", id)
}

// GetAllStacks returns all available stacks
func (m *Manager) GetAllStacks() []Stack {
	m.mu.RLock()
	defer m.mu.RUnlock()

	result := make([]Stack, len(m.config.Stacks))
	copy(result, m.config.Stacks)
	return result
}

// GetStackIDs returns all available stack IDs
func (m *Manager) GetStackIDs() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()

	ids := make([]string, len(m.config.Stacks))
	for i, stack := range m.config.Stacks {
		ids[i] = stack.ID
	}
	return ids
}

// CheckStackID is ValidateStackID with an actionable error: an unknown ID is
// reported together with the valid IDs, so a typo can be corrected without
// consulting the docs. The empty ID (no stack) is valid.
func (m *Manager) CheckStackID(id string) error {
	if m.ValidateStackID(id) {
		return nil
	}
	ids := m.GetStackIDs()
	sort.Strings(ids)
	return fmt.Errorf("unknown stack %q; valid stacks: %s", id, strings.Join(ids, ", "))
}

// ValidateStackID checks if a stack ID is valid
func (m *Manager) ValidateStackID(id string) bool {
	if id == "" {
		return true // Empty is valid (no stack selected)
	}
	_, err := m.GetStack(id)
	return err == nil
}

// GetPackagesForStack returns the packages needed for a stack
func (m *Manager) GetPackagesForStack(id string) ([]string, error) {
	stack, err := m.GetStack(id)
	if err != nil {
		return nil, err
	}
	return stack.Packages, nil
}

// GetPreInstallCommands returns the pre-install commands for a stack (run as root before apt-get install)
func (m *Manager) GetPreInstallCommands(id string) ([]string, error) {
	stack, err := m.GetStack(id)
	if err != nil {
		return nil, err
	}
	return stack.PreInstall, nil
}

// GetPostInstallCommands returns the post-install commands for a stack
func (m *Manager) GetPostInstallCommands(id string) ([]string, error) {
	stack, err := m.GetStack(id)
	if err != nil {
		return nil, err
	}
	return stack.PostInstall, nil
}

// GetBaseScript returns a base script by ID
func (m *Manager) GetBaseScript(id string) (*Stack, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	for _, bs := range m.config.BaseScripts {
		if bs.ID == id {
			return &bs, nil
		}
	}

	return nil, fmt.Errorf("base script not found: %s", id)
}

// GetAllBaseScripts returns all base scripts
func (m *Manager) GetAllBaseScripts() []Stack {
	m.mu.RLock()
	defer m.mu.RUnlock()

	result := make([]Stack, len(m.config.BaseScripts))
	copy(result, m.config.BaseScripts)
	return result
}

// GetStackOrBaseScript looks up an ID in both stacks and base_scripts.
// Returns (stack, isBaseScript, error).
func (m *Manager) GetStackOrBaseScript(id string) (*Stack, bool, error) {
	if s, err := m.GetStack(id); err == nil {
		return s, false, nil
	}
	if s, err := m.GetBaseScript(id); err == nil {
		return s, true, nil
	}
	return nil, false, fmt.Errorf("stack or base script not found: %s", id)
}

// nestingStackIDs are the stacks that run Docker inside the box. On an LXC
// container Docker needs security.nesting, which a create requests only with
// the Podman opt-in.
var nestingStackIDs = []string{"docker", "gpu-docker", "kind-kubeflow"}

// NeedsNesting reports whether the stack runs Docker inside the box and so
// needs nesting on an LXC container (#4568). Clients use it to refuse a
// create that asks for such a stack without the Podman opt-in, since the box
// would be created but Docker in it could not start a container.
func NeedsNesting(id string) bool {
	for _, n := range nestingStackIDs {
		if id == n {
			return true
		}
	}
	return false
}
