// Package volume defines the runtime-neutral shared-volume service and the
// existing Incus/CephFS implementation (#384).
//
// The Incus Manager is capability-gated: create/attach are rejected unless
// the host has a `cephfs` Incus storage pool. The Kubernetes box backend
// implements Backend using an operator-selected RWX-capable CSI class.
//
// The Manager shells out to the `incus` CLI (the project's existing
// storage path). The command construction, CSV parsing, and capability
// detection are pure functions; the actual exec requires a live Ceph-backed
// Incus cluster.
package volume

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// ContentTypeFilesystem is the Incus content type of a shared volume.
const ContentTypeFilesystem = "filesystem"

// cephfsDriver is the Incus storage driver that supports concurrent RW.
const cephfsDriver = "cephfs"

// Runner executes `incus <args...>` and returns combined output. Injected
// so tests can supply a fake without a live cluster.
type Runner interface {
	Run(args ...string) (string, error)
}

// Attachment is one container a volume is mounted into.
type Attachment struct {
	Container string
	MountPath string
	ReadOnly  bool
}

// Volume is a CephFS custom filesystem volume.
type Volume struct {
	Name        string
	Pool        string
	SizeBytes   int64
	ContentType string
	Attachments []Attachment
}

// Backend is the runtime-neutral shared-volume service used by the gRPC
// surface. tenant scopes volumes on backends whose storage is namespaced.
type Backend interface {
	SharedVolumesSupported(ctx context.Context, tenant string) (pool string, ok bool, detail string)
	CreateVolume(ctx context.Context, tenant, name string, sizeBytes int64, pool string) (*Volume, error)
	ListVolumes(ctx context.Context, tenant, pool string) ([]Volume, error)
	GetVolume(ctx context.Context, tenant, name, pool string) (*Volume, error)
	DeleteVolume(ctx context.Context, tenant, name, pool string, force bool) error
	AttachVolume(ctx context.Context, tenant, name, pool, container, mountPath string, readOnly bool) error
	DetachVolume(ctx context.Context, tenant, name, container string) error
}

// Manager orchestrates volume lifecycle over the incus CLI.
type Manager struct {
	run Runner
}

// NewManager constructs a Manager.
func NewManager(r Runner) *Manager { return &Manager{run: r} }

// Tenant scoping of Incus shared volumes (#4565).
//
// Incus custom volumes are host-wide, so the tenant is carried in two places:
//
//   - the stored name is "<tenant>.<name>". Neither part may contain ".", so a
//     stored name splits at its only dot and no two (tenant, name) pairs give
//     the same stored name. Tenant names may contain "-" and "_" (and may end
//     in "-"), which is why the separator is a character neither part may hold
//     rather than a run of dashes;
//   - the volume carries the config key OwnerConfigKey = tenant, written at
//     create. A volume is the tenant's only when both agree. A volume made
//     before scoping (or by hand) has no key, so it belongs to no tenant even
//     when its name happens to have the "<tenant>.<name>" shape: nothing is
//     adopted by name alone. An operator hands one over explicitly by renaming
//     it and setting the key (see the changelog).
const (
	// tenantSep separates the tenant from the visible name in a stored name.
	tenantSep = "."
	// OwnerConfigKey is the Incus volume config key that records the owning
	// tenant.
	OwnerConfigKey = "user.containarium.tenant"
	// maxStoredName keeps "vol-<stored>" within Incus's 64-character device
	// name limit (and the stored name within the volume name limit).
	maxStoredName = 64 - len("vol-")
)

var (
	// ErrInvalidName marks a tenant or volume name that cannot be scoped. The
	// gRPC layer answers it with InvalidArgument.
	ErrInvalidName = errors.New("invalid shared volume name")
	// ErrNotFound marks a volume the tenant does not own (absent, another
	// tenant's, or unowned). The gRPC layer answers it with NotFound.
	ErrNotFound = errors.New("shared volume not found")

	tenantRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)
	nameRe   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?$`)
)

// IncusBackend adapts the existing CephFS Manager to the runtime-neutral
// shared-volume service. Each volume is stored as "<tenant>.<name>" with
// OwnerConfigKey set, and a tenant only sees and acts on its own.
type IncusBackend struct{ Manager *Manager }

// StoredName returns the Incus volume name for tenant's volume name, or an
// error wrapping ErrInvalidName.
func StoredName(tenant, name string) (string, error) {
	if !tenantRe.MatchString(tenant) {
		return "", fmt.Errorf("%w: tenant %q cannot own shared volumes (letters, digits, '-' and '_' only, starting with a letter or digit)", ErrInvalidName, tenant)
	}
	if !nameRe.MatchString(name) {
		return "", fmt.Errorf("%w: volume name %q must be letters, digits, '-' and '_', starting and ending with a letter or digit", ErrInvalidName, name)
	}
	sn := tenant + tenantSep + name
	if len(sn) > maxStoredName {
		return "", fmt.Errorf("%w: volume name %q is too long (tenant and name together at most %d characters)", ErrInvalidName, name, maxStoredName-len(tenantSep))
	}
	return sn, nil
}

// splitStoredName is StoredName's inverse; ok is false for a name StoredName
// cannot produce.
func splitStoredName(stored string) (tenant, name string, ok bool) {
	tenant, name, found := strings.Cut(stored, tenantSep)
	if !found || len(stored) > maxStoredName || !tenantRe.MatchString(tenant) || !nameRe.MatchString(name) {
		return "", "", false
	}
	return tenant, name, true
}

// ownedName returns the tenant-visible name of v, or false when v is not
// tenant's: its name does not split to tenant, or OwnerConfigKey is absent or
// names someone else.
func ownedName(tenant string, v storedVolume) (string, bool) {
	if v.Type != "custom" {
		return "", false
	}
	t, n, ok := splitStoredName(v.Name)
	if !ok || t != tenant || v.Config[OwnerConfigKey] != tenant {
		return "", false
	}
	return n, true
}

// owned returns tenant's volume name, looked up in pool, as stored. The
// lookup's own error is returned as is; a volume tenant does not own is
// ErrNotFound.
func (b IncusBackend) owned(tenant, name, pool string) (*Volume, string, error) {
	sn, err := StoredName(tenant, name)
	if err != nil {
		return nil, "", err
	}
	vols, p, err := b.Manager.listStored(pool)
	if err != nil {
		return nil, "", err
	}
	for _, v := range vols {
		if v.Name != sn {
			continue
		}
		if _, ok := ownedName(tenant, v); ok {
			return v.toVolume(name, p), sn, nil
		}
	}
	return nil, "", fmt.Errorf("%w: %q", ErrNotFound, name)
}

func (b IncusBackend) SharedVolumesSupported(_ context.Context, _ string) (string, bool, string) {
	return b.Manager.SharedVolumesSupported()
}

func (b IncusBackend) CreateVolume(_ context.Context, tenant, name string, sizeBytes int64, pool string) (*Volume, error) {
	sn, err := StoredName(tenant, name)
	if err != nil {
		return nil, err
	}
	v, err := b.Manager.create(sn, sizeBytes, pool, OwnerConfigKey+"="+tenant)
	if err != nil {
		return nil, err
	}
	v.Name = name
	return v, nil
}

func (b IncusBackend) ListVolumes(_ context.Context, tenant, pool string) ([]Volume, error) {
	if !tenantRe.MatchString(tenant) {
		return nil, fmt.Errorf("%w: tenant %q cannot own shared volumes", ErrInvalidName, tenant)
	}
	vols, p, err := b.Manager.listStored(pool)
	if err != nil {
		return nil, err
	}
	var out []Volume
	for _, v := range vols {
		if n, ok := ownedName(tenant, v); ok {
			out = append(out, *v.toVolume(n, p))
		}
	}
	return out, nil
}

func (b IncusBackend) GetVolume(_ context.Context, tenant, name, pool string) (*Volume, error) {
	v, _, err := b.owned(tenant, name, pool)
	return v, err
}

func (b IncusBackend) DeleteVolume(_ context.Context, tenant, name, pool string, force bool) error {
	v, sn, err := b.owned(tenant, name, pool)
	if err != nil {
		return err
	}
	return b.Manager.Delete(sn, v.Pool, force)
}

func (b IncusBackend) AttachVolume(_ context.Context, tenant, name, pool, container, mountPath string, readOnly bool) error {
	v, sn, err := b.owned(tenant, name, pool)
	if err != nil {
		return err
	}
	return b.Manager.Attach(sn, v.Pool, container, mountPath, readOnly)
}

// DetachVolume removes tenant's volume from container. It needs no ownership
// lookup: the caller's own box is the one changed (the server checks that),
// and it only loses a mount. It removes whichever disk device mounts the
// volume, so a mount made before scoping (device "vol-<old name>", renamed by
// an operator since) is found as well as "vol-<stored name>".
func (b IncusBackend) DetachVolume(_ context.Context, tenant, name, container string) error {
	sn, err := StoredName(tenant, name)
	if err != nil {
		return err
	}
	return b.Manager.DetachSource(sn, container)
}

// CephfsPools returns the names of cephfs-backed storage pools on this host.
func (m *Manager) CephfsPools() ([]string, error) {
	out, err := m.run.Run("storage", "list", "--format", "csv")
	if err != nil {
		return nil, fmt.Errorf("list storage pools: %w", err)
	}
	return parseCephfsPools(out), nil
}

// SharedVolumesSupported reports whether this host can serve shared volumes
// (a cephfs pool exists), returning the first such pool and a human detail.
func (m *Manager) SharedVolumesSupported() (pool string, ok bool, detail string) {
	pools, err := m.CephfsPools()
	if err != nil {
		return "", false, fmt.Sprintf("could not query storage pools: %v", err)
	}
	if len(pools) == 0 {
		return "", false, "no CephFS storage pool on this backend; shared (multi-writer) volumes require an Incus cluster on Ceph"
	}
	return pools[0], true, "CephFS pool: " + pools[0]
}

// resolvePool returns the pool to operate on: the requested one if given,
// else the detected default cephfs pool. Errors when shared volumes are
// unsupported — the capability gate.
func (m *Manager) resolvePool(requested string) (string, error) {
	if requested != "" {
		return requested, nil
	}
	pool, ok, detail := m.SharedVolumesSupported()
	if !ok {
		return "", fmt.Errorf("%s", detail)
	}
	return pool, nil
}

// Create provisions a CephFS custom filesystem volume with a quota.
func (m *Manager) Create(name string, sizeBytes int64, pool string) (*Volume, error) {
	return m.create(name, sizeBytes, pool)
}

// create is Create with extra "key=value" volume config.
func (m *Manager) create(name string, sizeBytes int64, pool string, config ...string) (*Volume, error) {
	if name == "" {
		return nil, fmt.Errorf("volume name is required")
	}
	if sizeBytes <= 0 {
		return nil, fmt.Errorf("size_bytes must be > 0 (a shared scratch space needs a quota)")
	}
	p, err := m.resolvePool(pool)
	if err != nil {
		return nil, err
	}
	if _, err := m.run.Run(append(createVolumeArgs(p, name, sizeBytes), config...)...); err != nil {
		return nil, fmt.Errorf("create volume: %w", err)
	}
	return &Volume{Name: name, Pool: p, SizeBytes: sizeBytes, ContentType: ContentTypeFilesystem}, nil
}

// List returns the custom volumes in the pool (or detected default).
func (m *Manager) List(pool string) ([]Volume, error) {
	p, err := m.resolvePool(pool)
	if err != nil {
		return nil, err
	}
	out, err := m.run.Run("storage", "volume", "list", p, "--format", "csv")
	if err != nil {
		return nil, fmt.Errorf("list volumes: %w", err)
	}
	return parseVolumeList(out, p), nil
}

// storedVolume is one entry of `incus storage volume list <pool> --format
// json`: the fields tenant scoping reads.
type storedVolume struct {
	Name        string            `json:"name"`
	Type        string            `json:"type"`
	ContentType string            `json:"content_type"`
	Config      map[string]string `json:"config"`
	UsedBy      []string          `json:"used_by"`
}

// toVolume returns v under the visible name, in pool.
func (v storedVolume) toVolume(name, pool string) *Volume {
	out := &Volume{Name: name, Pool: pool, ContentType: v.ContentType}
	if out.ContentType == "" {
		out.ContentType = ContentTypeFilesystem
	}
	if q, err := strconv.ParseInt(v.Config["size"], 10, 64); err == nil {
		out.SizeBytes = q
	}
	return out
}

// listStored returns every volume in the pool (or detected default) with its
// config, and the pool it read.
func (m *Manager) listStored(pool string) ([]storedVolume, string, error) {
	p, err := m.resolvePool(pool)
	if err != nil {
		return nil, "", err
	}
	out, err := m.run.Run("storage", "volume", "list", p, "--format", "json")
	if err != nil {
		return nil, "", fmt.Errorf("list volumes: %w", err)
	}
	var vols []storedVolume
	if err := json.Unmarshal([]byte(out), &vols); err != nil {
		return nil, "", fmt.Errorf("list volumes: parse incus output: %w", err)
	}
	return vols, p, nil
}

// Get returns a single volume by name.
func (m *Manager) Get(name, pool string) (*Volume, error) {
	if name == "" {
		return nil, fmt.Errorf("volume name is required")
	}
	vols, err := m.List(pool)
	if err != nil {
		return nil, err
	}
	for i := range vols {
		if vols[i].Name == name {
			return &vols[i], nil
		}
	}
	return nil, fmt.Errorf("volume %q not found", name)
}

// Delete removes a volume. Without force it refuses while the volume is
// still attached (Incus also refuses, but we surface a clearer error).
func (m *Manager) Delete(name, pool string, force bool) error {
	if name == "" {
		return fmt.Errorf("volume name is required")
	}
	p, err := m.resolvePool(pool)
	if err != nil {
		return err
	}
	if !force {
		if v, err := m.Get(name, p); err == nil && len(v.Attachments) > 0 {
			return fmt.Errorf("volume %q is still attached to %d container(s); detach first or pass force", name, len(v.Attachments))
		}
	}
	if _, err := m.run.Run("storage", "volume", "delete", p, name); err != nil {
		return fmt.Errorf("delete volume: %w", err)
	}
	return nil
}

// Attach mounts a volume into a container. Read-write by default; multiple
// containers may attach the same volume RW concurrently (CephFS coordinates).
func (m *Manager) Attach(volume, pool, container, mountPath string, readOnly bool) error {
	if volume == "" || container == "" || mountPath == "" {
		return fmt.Errorf("volume, container, and mount_path are required")
	}
	p, err := m.resolvePool(pool)
	if err != nil {
		return err
	}
	if _, err := m.run.Run(attachArgs(container, DeviceName(volume), p, volume, mountPath, readOnly)...); err != nil {
		return fmt.Errorf("attach volume: %w", err)
	}
	return nil
}

// Detach removes a volume's mount from a container.
func (m *Manager) Detach(volume, container string) error {
	if volume == "" || container == "" {
		return fmt.Errorf("volume and container are required")
	}
	if _, err := m.run.Run("config", "device", "remove", container, DeviceName(volume)); err != nil {
		return fmt.Errorf("detach volume: %w", err)
	}
	return nil
}

// instanceDevices is the part of `incus query /1.0/instances/<name>` that
// DetachSource reads: the instance's own devices.
type instanceDevices struct {
	Devices map[string]map[string]string `json:"devices"`
}

// DetachSource removes every disk device of container that mounts the custom
// volume named source, whatever the device is called: a mount made before
// tenant scoping is "vol-<old name>" even after the volume was renamed. When
// the instance cannot be read it falls back to the deterministic device name.
func (m *Manager) DetachSource(source, container string) error {
	if source == "" || container == "" {
		return fmt.Errorf("volume and container are required")
	}
	out, err := m.run.Run("query", "/1.0/instances/"+container)
	if err != nil {
		return m.Detach(source, container)
	}
	var inst instanceDevices
	if err := json.Unmarshal([]byte(out), &inst); err != nil {
		return m.Detach(source, container)
	}
	var devices []string
	for name, d := range inst.Devices {
		if d["type"] == "disk" && d["pool"] != "" && d["source"] == source {
			devices = append(devices, name)
		}
	}
	if len(devices) == 0 {
		return fmt.Errorf("%w: volume is not attached to %q", ErrNotFound, container)
	}
	sort.Strings(devices)
	for _, dev := range devices {
		if _, err := m.run.Run("config", "device", "remove", container, dev); err != nil {
			return fmt.Errorf("detach volume: %w", err)
		}
	}
	return nil
}

// --- pure helpers (unit-tested) ---

// createVolumeArgs builds the `incus storage volume create` argv. The
// `size=` config maps to ceph.quota.max_bytes for a cephfs volume.
func createVolumeArgs(pool, name string, sizeBytes int64) []string {
	return []string{"storage", "volume", "create", pool, name, "size=" + strconv.FormatInt(sizeBytes, 10)}
}

// attachArgs builds the `incus config device add` argv that mounts a
// custom volume into a container as a disk device.
func attachArgs(container, device, pool, volume, mountPath string, readOnly bool) []string {
	args := []string{
		"config", "device", "add", container, device, "disk",
		"pool=" + pool,
		"source=" + volume,
		"path=" + mountPath,
	}
	if readOnly {
		args = append(args, "readonly=true")
	}
	return args
}

// DeviceName is the deterministic Incus device name used for a volume's
// mount, so Attach/Detach agree without extra bookkeeping.
func DeviceName(volume string) string {
	return "vol-" + volume
}

// parseCephfsPools extracts cephfs pool names from `incus storage list
// --format csv` output. The CSV has no header; column 0 is the pool name,
// column 1 the driver.
func parseCephfsPools(csv string) []string {
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(csv), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Split(line, ",")
		if len(fields) >= 2 && strings.TrimSpace(fields[1]) == cephfsDriver {
			out = append(out, strings.TrimSpace(fields[0]))
		}
	}
	return out
}

// parseVolumeList extracts custom volumes from `incus storage volume list
// <pool> --format csv`. The CSV has no header; columns are
// TYPE,NAME,DESCRIPTION,CONTENT-TYPE,USED-BY. Only custom volumes are
// returned. Size and attachments are not parsed here (they need a
// per-volume `storage volume show`); callers treat them as best-effort.
func parseVolumeList(csv, pool string) []Volume {
	var out []Volume
	for _, line := range strings.Split(strings.TrimSpace(csv), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Split(line, ",")
		if len(fields) < 2 || strings.TrimSpace(fields[0]) != "custom" {
			continue
		}
		v := Volume{Name: strings.TrimSpace(fields[1]), Pool: pool, ContentType: ContentTypeFilesystem}
		if len(fields) >= 4 && strings.TrimSpace(fields[3]) != "" {
			v.ContentType = strings.TrimSpace(fields[3])
		}
		out = append(out, v)
	}
	return out
}
