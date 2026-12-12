package container

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"path"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/ostype"
)

// cgroupWrapperScript returns a bash wrapper script that intercepts run/create
// subcommands and injects --memory/--cpus flags from the LXC container's live
// cgroup v2 limits. This ensures nested Docker/Podman containers see the
// correct resource limits instead of the physical host's resources.
//
// For Docker, the OCI runtime wrapper (see ociRuntimeScript) catches all
// container creation including Docker Compose v2. The CLI wrapper is kept as
// a compatible belt-and-suspenders layer.
func cgroupWrapperScript(realBinary string) string {
	return fmt.Sprintf(`#!/bin/bash
# Containarium: cgroup-limit-aware wrapper for nested containers.
# Injects --memory and --cpus from LXC cgroup v2 limits so that
# nested containers see the correct resource constraints.
# NOTE: Docker Compose v2 uses the Docker API directly and bypasses this wrapper.
REAL=%s

case "${1:-}" in
  run|create)
    # Skip injection if user already set the flag
    for a in "$@"; do
      case "$a" in --memory=*|--memory|-m=*|-m) HAS_MEM=1;; esac
      case "$a" in --cpus=*|--cpus) HAS_CPU=1;; esac
    done

    INJECT=""

    # Memory: read /sys/fs/cgroup/memory.max (bytes, or "max")
    if [ -z "${HAS_MEM:-}" ] && [ -r /sys/fs/cgroup/memory.max ]; then
      MEM=$(cat /sys/fs/cgroup/memory.max)
      [ "$MEM" != "max" ] && [ "$MEM" -gt 0 ] 2>/dev/null && INJECT="--memory=$MEM"
    fi

    # CPU: read /sys/fs/cgroup/cpu.max ("$QUOTA $PERIOD" or "max $PERIOD")
    if [ -z "${HAS_CPU:-}" ] && [ -r /sys/fs/cgroup/cpu.max ]; then
      read -r QUOTA PERIOD < /sys/fs/cgroup/cpu.max
      if [ "$QUOTA" != "max" ] && [ "$PERIOD" -gt 0 ] 2>/dev/null; then
        CPUS=$(awk "BEGIN {printf \"%%.2f\", $QUOTA/$PERIOD}")
        INJECT="$INJECT --cpus=$CPUS"
      fi
    fi

    if [ -n "$INJECT" ]; then
      SUB="$1"; shift
      exec $REAL "$SUB" $INJECT "$@"
    fi
    ;;
esac
exec $REAL "$@"
`, realBinary)
}

// ociRuntimeScript returns a bash script that acts as a custom OCI runtime.
// It wraps the real runc binary and injects cgroup resource limits from the
// LXC container's cgroup v2 into the OCI spec's config.json on "create".
// This catches ALL container creation paths including Docker Compose v2,
// which bypasses the CLI wrapper by using the Docker Engine API directly.
//
// The script is installed at /usr/local/bin/containarium-runtime and registered
// as Docker's default runtime via daemon.json.
func ociRuntimeScript() string {
	return `#!/bin/bash
# Containarium OCI runtime wrapper.
# Intercepts "runc create" to inject cgroup limits from LXC into OCI config.json
# and bind-mount LXCFS-backed /proc files so tools like "free" see correct values.
# This catches all container creation paths including Docker Compose v2.
REAL_RUNC=/usr/bin/runc

# Docker/containerd invokes runc with global options before the subcommand:
#   runc --root ... --log ... create --bundle /path ...
# Scan all args to find the "create" subcommand.
IS_CREATE=false
BUNDLE=""
ARGS=("$@")
for ((i=0; i<${#ARGS[@]}; i++)); do
  if [ "${ARGS[$i]}" = "create" ]; then
    IS_CREATE=true
  fi
  if [ "${ARGS[$i]}" = "--bundle" ] && [ $((i+1)) -lt ${#ARGS[@]} ]; then
    BUNDLE="${ARGS[$((i+1))]}"
  fi
done

if $IS_CREATE; then
  CONFIG="${BUNDLE:-.}/config.json"

  if [ -f "$CONFIG" ] && command -v jq >/dev/null 2>&1; then
    MODIFIED=false

    # Read LXC memory limit
    if [ -r /sys/fs/cgroup/memory.max ]; then
      LXC_MEM=$(cat /sys/fs/cgroup/memory.max)
      if [ "$LXC_MEM" != "max" ] && [ "$LXC_MEM" -gt 0 ] 2>/dev/null; then
        # Check if OCI spec has no memory limit (0, null, or absent)
        OCI_MEM=$(jq -r '.linux.resources.memory.limit // 0' "$CONFIG" 2>/dev/null)
        if [ "$OCI_MEM" = "0" ] || [ "$OCI_MEM" = "null" ] || [ -z "$OCI_MEM" ]; then
          jq --argjson limit "$LXC_MEM" \
            '.linux.resources.memory.limit = $limit' "$CONFIG" > "${CONFIG}.tmp" \
            && mv "${CONFIG}.tmp" "$CONFIG"
          MODIFIED=true
        fi
      fi
    fi

    # Read LXC CPU limit
    if [ -r /sys/fs/cgroup/cpu.max ]; then
      read -r QUOTA PERIOD < /sys/fs/cgroup/cpu.max
      if [ "$QUOTA" != "max" ] && [ "$PERIOD" -gt 0 ] 2>/dev/null; then
        # Check if OCI spec has no CPU quota (0, null, or absent)
        OCI_QUOTA=$(jq -r '.linux.resources.cpu.quota // 0' "$CONFIG" 2>/dev/null)
        if [ "$OCI_QUOTA" = "0" ] || [ "$OCI_QUOTA" = "null" ] || [ -z "$OCI_QUOTA" ]; then
          jq --argjson quota "$QUOTA" --argjson period "$PERIOD" \
            '.linux.resources.cpu.quota = $quota | .linux.resources.cpu.period = $period' \
            "$CONFIG" > "${CONFIG}.tmp" \
            && mv "${CONFIG}.tmp" "$CONFIG"
          MODIFIED=true
        fi
      fi
    fi

    # Inject LXCFS bind mounts so /proc/meminfo, /proc/cpuinfo, etc. inside
    # Docker containers reflect the LXC cgroup limits (makes "free" correct).
    # Only inject if LXCFS is mounted (detected via /proc/meminfo mount type).
    if mount | grep -q 'lxcfs on /proc/meminfo'; then
      LXCFS_MOUNTS='[
        {"destination":"/proc/meminfo","type":"bind","source":"/proc/meminfo","options":["bind","ro"]},
        {"destination":"/proc/cpuinfo","type":"bind","source":"/proc/cpuinfo","options":["bind","ro"]},
        {"destination":"/proc/stat","type":"bind","source":"/proc/stat","options":["bind","ro"]},
        {"destination":"/proc/uptime","type":"bind","source":"/proc/uptime","options":["bind","ro"]},
        {"destination":"/proc/loadavg","type":"bind","source":"/proc/loadavg","options":["bind","ro"]},
        {"destination":"/proc/diskstats","type":"bind","source":"/proc/diskstats","options":["bind","ro"]},
        {"destination":"/proc/swaps","type":"bind","source":"/proc/swaps","options":["bind","ro"]}
      ]'
      jq --argjson lxcfs "$LXCFS_MOUNTS" '.mounts += $lxcfs' "$CONFIG" > "${CONFIG}.tmp" \
        && mv "${CONFIG}.tmp" "$CONFIG"
      MODIFIED=true
    fi
  fi
fi

exec $REAL_RUNC "$@"
`
}

const (
	ociRuntimeName   = "containarium"
	ociRuntimePath   = "/usr/local/bin/containarium-runtime"
	dockerDaemonJSON = "/etc/docker/daemon.json"
)

// dockerRuntimeVersion names the daemon settings a Docker restart is meant
// to load: our runtime as the default, at our path. The runtime script is
// not part of it, because Docker runs the script by path and a new one needs
// no restart. A release that changes either setting gets a new version, and
// with it one new restart in a box that did not converge on the old one.
const dockerRuntimeVersion = ociRuntimeName + "@" + ociRuntimePath

// dockerRestartStampKey is the instance config key holding a
// dockerRestartStamp (#4135). An operator can unset it
// (`incus config unset <box> user.containarium.docker_runtime_restart`) to
// allow one more restart. Defined in incus, which counts it as a posture
// marker rather than ownership.
const dockerRestartStampKey = incus.DockerRuntimeRestartKey

// dockerRestartStamp records that Docker in a box was restarted successfully
// to load dockerRuntimeVersion. While it matches and the daemon still does
// not report the runtime, the box is not restarted again: something other
// than our settings decides what that daemon loads, and restarting it on
// every daemon start stops the tenant's containers each time (#4068). It is
// removed once the daemon reports the runtime.
type dockerRestartStamp struct {
	RuntimeVersion string    `json:"runtime_version"`
	RestartedAt    time.Time `json:"restarted_at"`
}

// dockerProbeSeconds bounds `docker info` inside the box (coreutils
// `timeout`), so a daemon that accepts the connection and never answers does
// not leave a CLI process behind. dockerProbeDeadline bounds the wait on our
// side, exec round trip included; a var so tests can shorten it. Either
// limit reached counts as no answer.
const dockerProbeSeconds = 10

var dockerProbeDeadline = (dockerProbeSeconds + 5) * time.Second

// upgradeCgroupWrappersWorkers is how many boxes the startup pass works on
// at once, so one slow box does not hold up the rest.
const upgradeCgroupWrappersWorkers = 4

// installDockerOCIRuntime installs the containarium OCI runtime wrapper and
// registers it as Docker's default runtime via daemon.json. This ensures all
// Docker container creation paths (CLI, Compose v2, API) have cgroup limits
// injected from the LXC container.
//
// It runs in every box at daemon startup, so each step acts only on a
// difference: restarting Docker stops the tenant's containers (#4068).
func (m *Manager) installDockerOCIRuntime(containerName string) error {
	if err := m.ensureJQ(containerName); err != nil {
		return err
	}
	if err := m.ensureOCIRuntimeScript(containerName); err != nil {
		return err
	}
	configChanged, err := m.ensureDockerDaemonConfig(containerName)
	if err != nil {
		return fmt.Errorf("failed to configure daemon.json: %w", err)
	}

	// Whether to restart is decided by what the running daemon has loaded,
	// not by whether the files changed: an earlier run may have written them
	// and then failed to restart Docker.
	loaded, answered := m.dockerRuntimeLoaded(containerName)
	if loaded {
		m.clearDockerRestartStamp(containerName)
		return nil
	}
	// With no answer and nothing newly written, leave Docker alone (stopped
	// or busy), unless its unit failed.
	if !answered && !configChanged {
		_, _, code, err := m.incus.ExecWithExitCode(containerName, []string{"systemctl", "is-failed", "--quiet", "docker"})
		if err != nil {
			return fmt.Errorf("failed to check the docker unit: %w", err)
		}
		if code != 0 {
			return nil
		}
	}

	// A restart for this runtime version already succeeded and did not
	// bring the runtime up: do not repeat it on every start (#4135).
	stamp, err := m.readDockerRestartStamp(containerName)
	if err != nil {
		return err
	}
	if stamp.RuntimeVersion == dockerRuntimeVersion {
		return fmt.Errorf("docker still does not report the %s runtime after its restart at %s; not restarting it again (unset %s to allow one more)",
			ociRuntimeName, stamp.RestartedAt.Format(time.RFC3339), dockerRestartStampKey)
	}

	if err := m.incus.Exec(containerName, []string{"systemctl", "restart", "docker"}); err != nil {
		return fmt.Errorf("failed to restart docker: %w", err)
	}
	raw, err := json.Marshal(dockerRestartStamp{RuntimeVersion: dockerRuntimeVersion, RestartedAt: time.Now().UTC()})
	if err != nil {
		return err
	}
	if err := m.incus.SetConfig(containerName, dockerRestartStampKey, string(raw)); err != nil {
		return fmt.Errorf("restarted docker but could not record it: %w", err)
	}
	return nil
}

// readDockerRestartStamp returns the box's stamp, or the zero stamp when it
// has none. A value that does not parse is treated as none, so a hand-edited
// key cannot block the restart for good.
func (m *Manager) readDockerRestartStamp(containerName string) (dockerRestartStamp, error) {
	cfg, _, err := m.incus.GetRawInstance(containerName)
	if err != nil {
		return dockerRestartStamp{}, fmt.Errorf("failed to read the docker restart stamp: %w", err)
	}
	var stamp dockerRestartStamp
	if raw, ok := cfg[dockerRestartStampKey]; ok && json.Unmarshal([]byte(raw), &stamp) != nil {
		return dockerRestartStamp{}, nil
	}
	return stamp, nil
}

// clearDockerRestartStamp removes the stamp from a box whose Docker reports
// the runtime, so a later regression there gets one restart again.
// Best-effort: a stamp left behind only withholds that one restart.
func (m *Manager) clearDockerRestartStamp(containerName string) {
	cfg, _, err := m.incus.GetRawInstance(containerName)
	if err != nil {
		log.Printf("Warning: could not read the docker restart stamp of %q: %v", containerName, err)
		return
	}
	if _, ok := cfg[dockerRestartStampKey]; !ok {
		return
	}
	if err := m.incus.UnsetConfig(containerName, dockerRestartStampKey); err != nil {
		log.Printf("Warning: could not clear the docker restart stamp of %q: %v", containerName, err)
	}
}

// ensureJQ installs jq, which the runtime script needs, if it is missing.
func (m *Manager) ensureJQ(containerName string) error {
	_, _, code, err := m.incus.ExecWithExitCode(containerName, []string{"sh", "-c", "command -v jq"})
	if err != nil {
		return fmt.Errorf("failed to check for jq: %w", err)
	}
	if code == 0 {
		return nil
	}
	// Detect OS family from container labels
	jqInstallCmd := []string{"apt-get", "install", "-y", "jq"}
	if info, err := m.incus.GetContainer(containerName); err == nil {
		if osLabel, ok := info.Labels[ostype.OSTypeLabelKey]; ok && ostype.FamilyFromLabel(osLabel) == ostype.RHEL {
			jqInstallCmd = []string{"dnf", "install", "-y", "jq"}
		}
	}
	if err := m.incus.Exec(containerName, jqInstallCmd); err != nil {
		return fmt.Errorf("failed to install jq: %w", err)
	}
	return nil
}

// ensureOCIRuntimeScript writes the runtime script unless the box already has
// this version of it, executable. Docker runs it by path for each new
// container, so replacing it needs no restart.
func (m *Manager) ensureOCIRuntimeScript(containerName string) error {
	script := ociRuntimeScript()
	if current, err := m.incus.ReadFile(containerName, ociRuntimePath); err == nil && string(current) == script {
		executable, err := m.isExecutable(containerName, ociRuntimePath)
		if err != nil {
			return err
		}
		if executable {
			return nil
		}
	}
	if err := m.incus.WriteFile(containerName, ociRuntimePath, []byte(script), "0755"); err != nil {
		return fmt.Errorf("failed to write OCI runtime script: %w", err)
	}
	return nil
}

// ensureDockerDaemonConfig registers the runtime in daemon.json and reports
// whether the file had to be written. A file that exists but cannot be read
// or parsed is an error, so the tenant's settings are never overwritten.
func (m *Manager) ensureDockerDaemonConfig(containerName string) (bool, error) {
	_, _, code, err := m.incus.ExecWithExitCode(containerName, []string{"test", "-e", dockerDaemonJSON})
	if err != nil {
		return false, err
	}
	var current []byte
	if code == 0 {
		if current, err = m.incus.ReadFile(containerName, dockerDaemonJSON); err != nil {
			return false, err
		}
	}
	merged, changed, err := mergeDockerRuntimeConfig(current)
	if err != nil || !changed {
		return false, err
	}
	// Write beside the target and rename, so Docker never reads half a file.
	tmp := dockerDaemonJSON + ".tmp"
	if err := m.incus.Exec(containerName, []string{"mkdir", "-p", path.Dir(dockerDaemonJSON)}); err != nil {
		return false, err
	}
	if err := m.incus.WriteFile(containerName, tmp, merged, "0644"); err != nil {
		return false, err
	}
	if err := m.incus.Exec(containerName, []string{"mv", "-f", tmp, dockerDaemonJSON}); err != nil {
		return false, err
	}
	return true, nil
}

// mergeDockerRuntimeConfig sets our runtime as the default in a daemon.json
// document, keeping every other setting. changed is false when the document
// already says so. The tenant's keys are unknown, hence the raw messages.
func mergeDockerRuntimeConfig(current []byte) (merged []byte, changed bool, err error) {
	var root, runtimes, entry map[string]json.RawMessage
	parse := func(data []byte, into *map[string]json.RawMessage) error {
		if len(bytes.TrimSpace(data)) > 0 {
			if err := json.Unmarshal(data, into); err != nil {
				return fmt.Errorf("invalid daemon.json: %w", err)
			}
		}
		if *into == nil {
			*into = map[string]json.RawMessage{}
		}
		return nil
	}
	if err := parse(current, &root); err != nil {
		return nil, false, err
	}
	if err := parse(root["runtimes"], &runtimes); err != nil {
		return nil, false, err
	}
	if err := parse(runtimes[ociRuntimeName], &entry); err != nil {
		return nil, false, err
	}

	set := func(m map[string]json.RawMessage, key, value string) {
		var have string
		if json.Unmarshal(m[key], &have) == nil && have == value {
			return
		}
		m[key] = json.RawMessage(strconv.Quote(value))
		changed = true
	}
	set(root, "default-runtime", ociRuntimeName)
	set(entry, "path", ociRuntimePath)
	if !changed {
		return current, false, nil
	}

	if runtimes[ociRuntimeName], err = json.Marshal(entry); err != nil {
		return nil, false, err
	}
	if root["runtimes"], err = json.Marshal(runtimes); err != nil {
		return nil, false, err
	}
	if merged, err = json.MarshalIndent(root, "", "  "); err != nil {
		return nil, false, err
	}
	return append(merged, '\n'), true, nil
}

// dockerInfo is the part of `docker info` that shows which runtimes the
// running daemon has loaded.
type dockerInfo struct {
	DefaultRuntime string
	Runtimes       map[string]struct {
		Path string `json:"path"`
	}
}

// dockerProbeResult is what one `docker info` exec returned.
type dockerProbeResult struct {
	out string
	err error
}

// dockerRuntimeLoaded asks the running Docker daemon whether our runtime is
// its default. answered is false when no daemon replied within the probe
// limits, or the command failed; some CLI versions exit 0 with no server
// fields in that case.
func (m *Manager) dockerRuntimeLoaded(containerName string) (loaded, answered bool) {
	cmd := []string{"timeout", "-k", "2", strconv.Itoa(dockerProbeSeconds), "/usr/bin/docker", "info", "--format", "{{json .}}"}
	// Buffered, so the exec goroutine can finish after we stop waiting.
	done := make(chan dockerProbeResult, 1)
	go func() {
		out, _, err := m.incus.ExecWithOutput(containerName, cmd)
		done <- dockerProbeResult{out: out, err: err}
	}()
	timer := time.NewTimer(dockerProbeDeadline)
	defer timer.Stop()

	var res dockerProbeResult
	select {
	case res = <-done:
	case <-timer.C:
		log.Printf("Warning: docker in %q did not answer within %s; treating it as no answer", containerName, dockerProbeDeadline)
		return false, false
	}
	var info dockerInfo
	if res.err != nil || json.Unmarshal([]byte(res.out), &info) != nil || info.DefaultRuntime == "" {
		return false, false
	}
	return info.DefaultRuntime == ociRuntimeName && info.Runtimes[ociRuntimeName].Path == ociRuntimePath, true
}

// isExecutable runs `test -x` in the box and reads its exit status. err is
// set only when the test could not be run.
func (m *Manager) isExecutable(containerName, path string) (bool, error) {
	_, _, code, err := m.incus.ExecWithExitCode(containerName, []string{"test", "-x", path})
	if err != nil {
		return false, fmt.Errorf("failed to check %s: %w", path, err)
	}
	return code == 0, nil
}

// installCgroupWrappers installs wrapper scripts at /usr/local/bin/ that
// intercept podman/docker CLI calls and inject cgroup resource limits.
func (m *Manager) installCgroupWrappers(containerName string, podman bool, docker bool) error {
	type wrapper struct {
		realBinary  string
		wrapperPath string
	}

	var wrappers []wrapper
	if podman {
		wrappers = append(wrappers, wrapper{"/usr/bin/podman", "/usr/local/bin/podman"})
	}
	if docker {
		wrappers = append(wrappers, wrapper{"/usr/bin/docker", "/usr/local/bin/docker"})
	}

	for _, w := range wrappers {
		// Only install if the real binary exists
		installed, err := m.isExecutable(containerName, w.realBinary)
		if err != nil {
			return err
		}
		if !installed {
			continue
		}

		script := cgroupWrapperScript(w.realBinary)
		if err := m.incus.WriteFile(containerName, w.wrapperPath, []byte(script), "0755"); err != nil {
			return fmt.Errorf("failed to write cgroup wrapper %s: %w", w.wrapperPath, err)
		}
	}

	return nil
}

// UpgradeCgroupWrappers installs cgroup wrapper scripts on all running user
// containers. This is intended to be called on daemon startup to retrofit
// existing containers that were created before the wrapper feature existed.
// It is idempotent: the CLI wrappers are overwritten in place, and Docker is
// restarted only when its daemon is not already running with the OCI runtime
// (and at most once per runtime version when it does not converge). Boxes
// are worked on concurrently, so one slow box does not delay the others.
func (m *Manager) UpgradeCgroupWrappers() (int, error) {
	containers, err := m.incus.ListContainers()
	if err != nil {
		return 0, fmt.Errorf("failed to list containers: %w", err)
	}

	names := make(chan string)
	var (
		wg    sync.WaitGroup
		count atomic.Int64
	)
	for range upgradeCgroupWrappersWorkers {
		wg.Go(func() {
			for name := range names {
				if m.upgradeBoxCgroupWrappers(name) {
					count.Add(1)
				}
			}
		})
	}
	for _, c := range containers {
		if c.Role.IsCoreRole() || c.State != "Running" {
			continue
		}
		names <- c.Name
	}
	close(names)
	wg.Wait()

	return int(count.Load()), nil
}

// upgradeBoxCgroupWrappers is UpgradeCgroupWrappers for one box. It reports
// whether the CLI wrappers were installed; a failed Docker runtime step is
// logged.
func (m *Manager) upgradeBoxCgroupWrappers(name string) bool {
	// Try both podman and docker; installCgroupWrappers checks test -x internally
	if err := m.installCgroupWrappers(name, true, true); err != nil {
		log.Printf("Warning: failed to install cgroup wrappers on %q: %v", name, err)
		return false
	}

	// Install OCI runtime for containers with Docker (catches Compose v2)
	hasDocker, err := m.isExecutable(name, "/usr/bin/docker")
	if err != nil {
		log.Printf("Warning: failed to install OCI runtime on %q: %v", name, err)
	} else if hasDocker {
		if err := m.installDockerOCIRuntime(name); err != nil {
			log.Printf("Warning: failed to install OCI runtime on %q: %v", name, err)
		}
	}
	return true
}
