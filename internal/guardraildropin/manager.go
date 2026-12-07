package guardraildropin

import (
	"context"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// DefaultCheckInterval is the period of the coverage check.
const DefaultCheckInterval = 5 * time.Minute

// ErrBoxNotFound is returned for a username with no box on this daemon.
var ErrBoxNotFound = errors.New("box not found")

// ErrHookBinaryNotStatic is the hook binary the daemon would pin into a box
// not being a static Linux executable (#3823). It is permanent until the
// operator builds the daemon static or names a static binary with
// --guardrail-hook-binary, so callers can report it as a precondition instead
// of an internal error. Errors that wrap it may name a host path; say only that
// this sentinel occurred to anyone but the daemon's own log.
var ErrHookBinaryNotStatic = errors.New("the hook binary is not a static Linux executable")

// Options are the daemon's knobs; zero values take the defaults.
type Options struct {
	CheckInterval    time.Duration
	MinClientVersion string
	HookTimeout      time.Duration
	StampGrace       time.Duration
	// ExecTimeout bounds each command the daemon runs inside a box.
	ExecTimeout time.Duration
	// EngineUnit is the systemd unit of the detector engine in the box.
	// The daemon installs no engine (#3952). A name is a unit the operator
	// provides, which the coverage check requires to be active. Empty or
	// EngineNone: no unit to check. The retired value "builtin" is read
	// as empty.
	EngineUnit string
	// EngineAddr is the engine's address inside the box, passed to every
	// hook as --engine: unix://<absolute path>, an absolute socket path, or
	// a loopback host:port. Empty follows EngineUnit: DefaultEngineAddr
	// when a unit is named, otherwise none. With no address the guardrails
	// are not configured: the hook denies every tool call and the box
	// reports NOT_COVERED_ENGINE_NOT_CONFIGURED.
	EngineAddr string
	// EngineHostSocket switches to a shared engine per tenant per host (#4065):
	// an absolute path with one "{tenant}" naming the host socket of that
	// tenant's engine, for example /run/containarium-engines/{tenant}.sock.
	// Each box of the tenant gets a proxy socket to it at HostEngineBoxSocket,
	// and the hook is pointed there. EngineUnit must be empty and EngineAddr
	// empty or that box socket. A box with no usable tenant label, or whose
	// tenant's socket is not on the host, is reported not covered.
	EngineHostSocket string
	// HookBinary is the host path of the CLI binary copied into boxes.
	// Empty means the daemon's own executable, which carries the same
	// command tree and is by construction the daemon's version. Either way
	// the file must be a statically linked Linux binary: a box has its own
	// libc, which need not be the host's.
	HookBinary string
	// WrapFailedCommands adds --wrap-failed-commands to the PreToolUse
	// hook's args in the drop-in (#3851). Off by default, like the flag.
	// Changing it changes the rendered drop-in, so boxes installed under
	// the other setting read as stale and are repaired.
	WrapFailedCommands bool
}

// EngineNone as Options.EngineUnit or Options.EngineAddr means "no engine
// service": no unit to check, no address to pass.
const EngineNone = "none"

func (o Options) withDefaults() Options {
	if o.CheckInterval <= 0 {
		o.CheckInterval = DefaultCheckInterval
	}
	if o.MinClientVersion == "" {
		o.MinClientVersion = DefaultMinClientVersion
	}
	if o.HookTimeout <= 0 {
		o.HookTimeout = DefaultHookTimeout
	}
	if o.ExecTimeout <= 0 {
		o.ExecTimeout = DefaultExecTimeout
	}
	if o.StampGrace <= 0 {
		o.StampGrace = DefaultStampGrace
	}
	switch o.EngineUnit {
	case EngineNone, legacyEngineBuiltin:
		o.EngineUnit = ""
	}
	switch o.EngineAddr {
	case "":
		if o.EngineHostSocket != "" {
			o.EngineAddr = "unix://" + HostEngineBoxSocket
		} else if o.EngineUnit != "" {
			o.EngineAddr = DefaultEngineAddr
		}
	case EngineNone:
		o.EngineAddr = ""
	}
	return o
}

// Instances is the slice of the Incus client the manager needs besides Box.
type Instances interface {
	ListContainers() ([]incus.ContainerInfo, error)
	GetRawInstance(name string) (map[string]string, string, error)
	SetConfig(containerName, key, value string) error
	UnsetConfig(containerName, key string) error
}

// BoxCoverage is one box's switch and last check.
type BoxCoverage struct {
	Username string
	Enabled  bool
	// EngineNotConfigured: the daemon names no engine, so in any box that
	// has the hooks they deny every tool call once they run (coverage says
	// whether they do). Known without a check.
	EngineNotConfigured bool
	Result
}

// Manager owns the per-box switch, the install and removal of the drop-in,
// and the periodic coverage check. The switch is the box's
// incus.GuardrailHookKey, so it survives a daemon restart and moves with
// the box; results are in memory and rebuilt by the next check.
//
// The check execs as root and reads. It writes nothing into the box, and
// nothing into the box's config unless it had to install again. Auto-sleep
// reads the last-start stamp and recorded network traffic only, so a check
// is not activity and never wakes a box.
type Manager struct {
	inst     Instances
	checker  *checker
	interval time.Duration

	// devices and hostSocket are set in shared-engine mode (Options.EngineHostSocket):
	// the Incus client that attaches a tenant's engine to a box, and the host socket
	// template. hostSocketOK is the host-side test of a tenant's socket; tests replace it.
	devices      engineDevices
	hostSocket   string
	hostSocketOK func(path string) error

	// boxMu holds one lock per box: enable, start and the periodic check
	// of one box run one at a time, and a slow box holds up no other.
	// Switching off takes no lock at all (see SetEnabled).
	boxMu sync.Map // container name -> *sync.Mutex

	mu      sync.Mutex
	results map[string]Result // container name -> last check
	// retiring tracks boxes whose retired engine unit could not be removed:
	// when to try again, and the last error logged (Manager.retireUnit).
	retiring map[string]*retireState

	stopCh   chan struct{}
	done     chan struct{}
	stopOnce sync.Once
}

// NewManager builds a manager over the daemon's Incus client.
func NewManager(inst Instances, box Box, opts Options) (*Manager, error) {
	return newManager(inst, box, opts, func() (io.ReadSeekCloser, error) { return openHookBinary(opts.HookBinary) })
}

// openHookBinary opens the binary to pin and refuses one that is not a
// static Linux executable. The daemon's own executable is opened through
// /proc/self/exe, which is the running file even after the path on disk was
// replaced by an upgrade that has not restarted the daemon yet.
func openHookBinary(path string) (io.ReadSeekCloser, error) {
	if path == "" {
		path = "/proc/self/exe"
		if _, err := os.Stat(path); err != nil {
			if path, err = os.Executable(); err != nil {
				return nil, err
			}
		}
	}
	f, err := os.Open(path) // #nosec G304 -- operator-configured path or the daemon's own executable
	if err != nil {
		return nil, err
	}
	if err := requireStaticELF(f); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("hook binary %s: %w; build the daemon with CGO_ENABLED=0 or name a static containarium binary with --guardrail-hook-binary", path, err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// requireStaticELF accepts only an ELF executable with no program
// interpreter, which is what CGO_ENABLED=0 produces. A dynamically linked
// binary needs the loader and libc of the machine it was built for.
func requireStaticELF(r io.ReaderAt) error {
	f, err := elf.NewFile(r)
	if err != nil {
		return fmt.Errorf("%w: not a Linux ELF executable", ErrHookBinaryNotStatic)
	}
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP {
			return fmt.Errorf("%w: dynamically linked, so it may not start on a box's libc", ErrHookBinaryNotStatic)
		}
	}
	return nil
}

// CheckHookBinary reports whether the binary the daemon would pin (path, or
// the daemon's own executable when path is empty) can be pinned into a box. The
// manager opens it only when a box is switched on, so without this a daemon
// that can never install the hook would say so only on the first enable. The
// daemon calls it at startup to warn the operator.
func CheckHookBinary(path string) error {
	f, err := openHookBinary(path)
	if err != nil {
		return err
	}
	return f.Close()
}

func newManager(inst Instances, box Box, opts Options, open openBinary) (*Manager, error) {
	if opts.EngineUnit == legacyEngineBuiltin {
		log.Printf("[guardrail-hook] WARNING: --guardrail-hook-engine-unit=%s is retired (#3952): the daemon no longer installs an engine and removes the old unit from boxes; guardrails are not configured until an engine is named", legacyEngineBuiltin)
	}
	opts = opts.withDefaults()
	var devices engineDevices
	if opts.EngineHostSocket != "" {
		if err := checkHostSocketTemplate(opts.EngineHostSocket); err != nil {
			return nil, err
		}
		if opts.EngineUnit != "" {
			return nil, fmt.Errorf("an engine unit (%q) and a host engine socket cannot both be set: the engine runs on the host, not in the box", opts.EngineUnit)
		}
		if want := "unix://" + HostEngineBoxSocket; opts.EngineAddr != want {
			return nil, fmt.Errorf("with a host engine socket the hook's engine address is the box socket %s, not %q", want, opts.EngineAddr)
		}
		d, ok := inst.(engineDevices)
		if !ok {
			return nil, fmt.Errorf("a host engine socket needs an Incus client that can attach devices")
		}
		devices = d
	}
	if opts.EngineAddr == "" {
		log.Printf("[guardrail-hook] guardrails not configured: no engine address, so in boxes that have the hook switched on it denies every tool call once it runs; a box whose client is too old or whose hooks are not firing may be unguarded instead (see coverage)")
	}
	c, err := newChecker(box, opts, open)
	if err != nil {
		return nil, err
	}
	return &Manager{inst: inst, checker: c, interval: opts.CheckInterval, results: map[string]Result{}, retiring: map[string]*retireState{},
		devices: devices, hostSocket: opts.EngineHostSocket, hostSocketOK: hostSocketOK,
		stopCh: make(chan struct{}), done: make(chan struct{})}, nil
}

// Start runs the periodic check until ctx is done or Stop is called.
func (m *Manager) Start(ctx context.Context) {
	go func() {
		defer close(m.done)
		t := time.NewTicker(m.interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-m.stopCh:
				return
			case <-t.C:
				m.tick()
			}
		}
	}()
}

// Stop ends the loop and waits for a check in flight.
func (m *Manager) Stop() {
	m.stopOnce.Do(func() { close(m.stopCh) })
	<-m.done
}

func containerName(username string) string { return username + "-container" }

func usernameOf(container string) string { return strings.TrimSuffix(container, "-container") }

const stateRunning = "Running"

// tick checks every running box whose switch is set. Boxes that never had
// the feature on are not touched at all.
func (m *Manager) tick() {
	boxes, err := m.inst.ListContainers()
	if err != nil {
		log.Printf("[guardrail-hook] list boxes: %v", err)
		return
	}
	present := make(map[string]bool, len(boxes))
	for _, b := range boxes {
		present[b.Name] = true
		if b.Role.IsCoreRole() || b.GuardrailHook == incus.GuardrailHookOff || b.State != stateRunning {
			continue
		}
		m.reconcile(b.Name, false)
	}
	// A deleted box keeps no retry state.
	m.mu.Lock()
	for name := range m.retiring {
		if !present[name] {
			delete(m.retiring, name)
		}
	}
	m.mu.Unlock()
	m.checker.mu.Lock()
	var gone []string
	for name := range m.checker.rechecks {
		if !present[name] {
			gone = append(gone, name)
		}
	}
	m.checker.mu.Unlock()
	for _, name := range gone {
		m.checker.forgetRecheck(name)
	}
}

// BoxStarted applies the switch to a box that has just started: install
// while it is on, or finish a removal owed from when the box was stopped.
func (m *Manager) BoxStarted(username string) {
	m.reconcile(containerName(username), true)
}

func (m *Manager) lockBox(container string) func() {
	mu, _ := m.boxMu.LoadOrStore(container, &sync.Mutex{})
	mu.(*sync.Mutex).Lock()
	return mu.(*sync.Mutex).Unlock
}

// state reads a box's switch and what the daemon last installed there.
func (m *Manager) state(container string) (incus.GuardrailHookSwitch, installed, error) {
	cfg, _, err := m.inst.GetRawInstance(container)
	if err != nil {
		return "", installed{}, err
	}
	return incus.GuardrailHookSwitch(cfg[incus.GuardrailHookKey]), parseInstalled(cfg[incus.GuardrailHookInstalledKey]), nil
}

// reconcile brings one running box in line with its switch. installFirst is
// for moments the daemon expects to write (enable, start): install, then
// check. Without it (the periodic check) the order is check, then repair:
//
//   - files an earlier daemon version or earlier flags installed are
//     replaced and checked again, and only that second result is kept. An
//     upgrade is not tampering;
//   - anything else that is missing or changed is recorded as found, then
//     put back, so the report is not lost to the repair.
func (m *Manager) reconcile(container string, installFirst bool) {
	defer m.lockBox(container)()
	// Read the switch again under the lock; the list may be stale.
	sw, prev, err := m.state(container)
	if err != nil {
		log.Printf("[guardrail-hook] read %q: %v", container, err)
		return
	}
	user := usernameOf(container)
	switch sw {
	case incus.GuardrailHookOn:
		if !m.attachEngine(container) {
			return
		}
		if installFirst {
			if !m.install(container, user, prev) {
				return
			}
			if _, prev, err = m.state(container); err != nil {
				return
			}
		}
		r := m.checker.check(container, user, prev)
		switch {
		case r.stale:
			log.Printf("[guardrail-hook] %q: %s; updating", container, r.Detail)
			if !m.install(container, user, prev) {
				return
			}
			if _, prev, err = m.state(container); err != nil {
				return
			}
			r = m.checker.check(container, user, prev)
			m.setResult(container, r)
		case r.repair && !installFirst:
			m.setResult(container, r)
			log.Printf("[guardrail-hook] %q: %s; installing again", container, r.Detail)
			m.install(container, user, prev)
		default:
			m.setResult(container, r)
		}
		if r.retiredUnit {
			m.retireUnit(container)
		} else if r.retiredUnitGone {
			m.forgetRetire(container)
		}
	case incus.GuardrailHookRemoving:
		if err := m.finishRemoval(container); err != nil {
			log.Printf("[guardrail-hook] %v (will retry)", err)
		}
	}
}

// retireState is a box whose retired engine unit could not be removed.
type retireState struct {
	next    time.Time
	delay   time.Duration
	lastErr string
}

// maxRetireBackoff caps the wait between attempts to remove a retired
// engine unit that keeps failing (or the check interval, if longer).
const maxRetireBackoff = time.Hour

// retireUnit removes the retired built-in engine's unit from a box (#3952).
// Only the removal runs: no reinstall, no drop-in write. After a failure
// the next attempt waits one check interval, doubling up to
// maxRetireBackoff, and the failure is logged once per box and again only
// when the error changes. Success clears the wait and the note on the
// stored result.
func (m *Manager) retireUnit(container string) {
	now := m.checker.clock()
	m.mu.Lock()
	st := m.retiring[container]
	m.mu.Unlock()
	if st != nil && now.Before(st.next) {
		return
	}
	err := m.checker.removeLegacyEngine(container)
	m.mu.Lock()
	defer m.mu.Unlock()
	if err == nil {
		log.Printf("[guardrail-hook] %q: removed the retired built-in engine unit", container)
		delete(m.retiring, container)
		// Clear the note only on the stored result that carries it: in the
		// repair branch an install that failed after the check has stored
		// its own result, which stays.
		if cur, ok := m.results[container]; ok && cur.retiredUnit {
			cur.Detail = strings.TrimSuffix(cur.Detail, retiredUnitNote)
			cur.retiredUnit = false
			m.results[container] = cur
		}
		return
	}
	if st == nil {
		st = &retireState{delay: m.interval}
		m.retiring[container] = st
	} else {
		st.delay = min(2*st.delay, max(maxRetireBackoff, m.interval))
	}
	st.next = now.Add(st.delay)
	if msg := err.Error(); msg != st.lastErr {
		st.lastErr = msg
		log.Printf("[guardrail-hook] %q: cannot remove the retired built-in engine unit (it cannot start; trying again with backoff): %v", container, err)
	}
}

// forgetRetire drops a box's retry state, once its check looked for the
// retired unit and found none (removed by someone else, say). A check that
// did not look (failed, stale) keeps the state and its backoff.
func (m *Manager) forgetRetire(container string) {
	m.mu.Lock()
	delete(m.retiring, container)
	m.mu.Unlock()
}

// install installs into a box and records what it installed on the box's
// config. On failure the stored result says why, as not installed. It
// reports whether the box now has the drop-in.
func (m *Manager) install(container, user string, prev installed) bool {
	err := m.checker.install(container, user)
	if err != nil {
		log.Printf("[guardrail-hook] install: %v", err)
		m.setResult(container, Result{Coverage: pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_NOT_INSTALLED,
			Detail: "the daemon could not install the drop-in: " + err.Error(), CheckedAt: m.checker.clock()})
		return false
	}
	if cur, cerr := m.checker.current(); cerr == nil && cur != prev {
		if err := m.inst.SetConfig(container, incus.GuardrailHookInstalledKey, cur.String()); err != nil {
			log.Printf("[guardrail-hook] record install on %q: %v", container, err)
		}
	}
	// Switching off does not wait for this lock. If it happened while the
	// files were being written, take them out again: its own removal may
	// have run before the write.
	if sw, _, err := m.state(container); err == nil && sw != incus.GuardrailHookOn {
		if err := m.checker.remove(container); err != nil {
			log.Printf("[guardrail-hook] %v (will retry)", err)
		}
		return false
	}
	return true
}

// finishRemoval removes the files from a running box and clears the switch.
func (m *Manager) finishRemoval(container string) error {
	if err := m.checker.remove(container); err != nil {
		return err
	}
	if m.devices != nil {
		if err := m.devices.RemoveDevice(container, EngineDeviceName); err != nil {
			return fmt.Errorf("remove the engine device from %q: %w", container, err)
		}
		// Incus leaves the listening socket file behind when the device goes.
		// A dead socket is harmless without the hook, but it would read as a
		// live engine to anyone looking, so it goes too.
		if err := m.checker.run.mustRun(container, "rm", "-f", "--", HostEngineBoxSocket); err != nil {
			log.Printf("[guardrail-hook] remove the stale engine socket from %q: %v", container, err)
		}
	}
	m.mu.Lock()
	delete(m.results, container)
	delete(m.retiring, container)
	m.mu.Unlock()
	if err := m.inst.UnsetConfig(container, incus.GuardrailHookInstalledKey); err != nil {
		return err
	}
	return m.inst.UnsetConfig(container, incus.GuardrailHookKey)
}

func (m *Manager) setResult(container string, r Result) {
	m.mu.Lock()
	m.results[container] = r
	m.mu.Unlock()
}

func (m *Manager) find(username string) (*incus.ContainerInfo, error) {
	boxes, err := m.inst.ListContainers()
	if err != nil {
		return nil, err
	}
	for i := range boxes {
		if boxes[i].Name == containerName(username) && !boxes[i].Role.IsCoreRole() {
			return &boxes[i], nil
		}
	}
	return nil, ErrBoxNotFound
}

// SetEnabled turns the feature on or off for one box and applies it now if
// the box is running. Off on a stopped box records the removal as owed; it
// is done when the box next starts.
//
// Off is the break-glass and takes no lock: it must not wait behind a
// coverage check of this box or any other. A check or install in flight
// re-reads the switch after it writes and undoes its own write (install).
func (m *Manager) SetEnabled(username string, enabled bool) (BoxCoverage, error) {
	b, err := m.find(username)
	if err != nil {
		return BoxCoverage{}, err
	}
	running := b.State == stateRunning
	if enabled {
		// Fail before flipping the switch if there is no binary to pin.
		if _, err := m.checker.binarySHA(); err != nil {
			return BoxCoverage{}, err
		}
		if err := m.inst.SetConfig(b.Name, incus.GuardrailHookKey, string(incus.GuardrailHookOn)); err != nil {
			return BoxCoverage{}, err
		}
		if running {
			m.reconcile(b.Name, true)
		}
		return m.Coverage(username)
	}
	if b.GuardrailHook == incus.GuardrailHookOff {
		return m.Coverage(username)
	}
	// Mark first: if the removal below fails, the periodic check retries it.
	if err := m.inst.SetConfig(b.Name, incus.GuardrailHookKey, string(incus.GuardrailHookRemoving)); err != nil {
		return BoxCoverage{}, err
	}
	if running {
		if err := m.finishRemoval(b.Name); err != nil {
			return BoxCoverage{}, err
		}
	}
	return m.Coverage(username)
}

// Coverage is one box's switch and last result.
func (m *Manager) Coverage(username string) (BoxCoverage, error) {
	b, err := m.find(username)
	if err != nil {
		return BoxCoverage{}, err
	}
	return m.coverageOf(b), nil
}

func (m *Manager) coverageOf(b *incus.ContainerInfo) BoxCoverage {
	out := BoxCoverage{Username: usernameOf(b.Name), Enabled: b.GuardrailHook == incus.GuardrailHookOn,
		EngineNotConfigured: m.checker.opts.EngineAddr == ""}
	m.mu.Lock()
	last, checked := m.results[b.Name]
	m.mu.Unlock()
	switch {
	case b.GuardrailHook == incus.GuardrailHookRemoving:
		out.Result = Result{Coverage: pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_FEATURE_OFF,
			Detail: "the feature is off; the drop-in is removed when the box next runs"}
	case !out.Enabled:
		out.Result = Result{Coverage: pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_FEATURE_OFF, Detail: "the feature is off for this box"}
	case (b.State != stateRunning || !checked) && m.checker.opts.EngineAddr == "":
		// Known without looking into the box: the daemon names no engine.
		out.Result = Result{Coverage: pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_ENGINE_NOT_CONFIGURED, Detail: notConfiguredUncheckedDetail}
	case b.State != stateRunning:
		out.Result = Result{Coverage: pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_UNKNOWN, Detail: "the box is not running; stopped boxes are not checked"}
	case !checked:
		out.Result = Result{Coverage: pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_UNKNOWN, Detail: "not checked yet"}
	default:
		out.Result = last
	}
	return out
}

// List is every box whose switch is on, by username.
func (m *Manager) List() ([]BoxCoverage, error) {
	boxes, err := m.inst.ListContainers()
	if err != nil {
		return nil, err
	}
	var out []BoxCoverage
	for i := range boxes {
		if boxes[i].Role.IsCoreRole() || boxes[i].GuardrailHook != incus.GuardrailHookOn {
			continue
		}
		out = append(out, m.coverageOf(&boxes[i]))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out, nil
}

// attachEngine makes sure a box whose hook is on can reach its tenant's
// engine, in shared-engine mode (#4065): the socket directory in the box, then
// the proxy device from the box to the tenant's host socket. It runs on every
// pass, so a device that was removed or changed comes back. It reports false,
// with the box recorded as not covered and why, when it cannot: the box has no
// usable tenant, the tenant's engine is not on the host, or the device could
// not be attached. In per-box mode it does nothing.
func (m *Manager) attachEngine(container string) bool {
	if m.devices == nil {
		return true
	}
	notCovered := func(format string, a ...any) bool {
		detail := fmt.Sprintf(format, a...)
		log.Printf("[guardrail-hook] %q: %s", container, detail)
		m.setResult(container, Result{Coverage: pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_ENGINE_NOT_RUNNING,
			Detail: detail, CheckedAt: m.checker.clock()})
		return false
	}
	cfg, _, err := m.inst.GetRawInstance(container)
	if err != nil {
		return notCovered("read the box's tenant: %v", err)
	}
	host, err := tenantEngineSocket(m.hostSocket, cfg[incus.TenantLabelKey])
	if err != nil {
		return notCovered("the box has no usable tenant, so its engine cannot be chosen: %v", err)
	}
	if err := m.hostSocketOK(host); err != nil {
		return notCovered("the tenant's engine socket %s is not usable on the host: %v", host, err)
	}
	if err := m.checker.run.mustRun(container, "mkdir", "-p", "-m", "0755", path.Dir(HostEngineBoxSocket)); err != nil {
		return notCovered("create the engine socket directory in the box: %v", err)
	}
	if err := m.devices.EnsureProxyDevice(container, EngineDeviceName, incus.ProxyDevice{Listen: HostEngineBoxSocket, Connect: host}); err != nil {
		return notCovered("attach the tenant's engine to the box: %v", err)
	}
	return true
}
