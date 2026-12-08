//go:build !containarium_client

package server

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/footprintai/containarium/internal/audit"
	"github.com/footprintai/containarium/internal/netbpf"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

type fakeWafKernel struct {
	unsupported bool
	hbErr       error
	beat        uint64
	enabled     bool
	steer       map[netbpf.WAFSteerKey]netbpf.WAFSteerEntry
	senders     map[int]netbpf.WAFSender
	// onDelete observes the moment a destination is unflagged, onSetSender the
	// moment a veth starts being steered.
	onDelete    func()
	onSetSender func(ifindex int)
}

func newFakeWafKernel() *fakeWafKernel {
	return &fakeWafKernel{steer: map[netbpf.WAFSteerKey]netbpf.WAFSteerEntry{}, senders: map[int]netbpf.WAFSender{}}
}

func (k *fakeWafKernel) SupportsWAFSteering() bool { return !k.unsupported }
func (k *fakeWafKernel) WAFHeartbeatError() error  { return k.hbErr }
func (k *fakeWafKernel) EnableWAFSteering() error  { k.enabled = true; return nil }
func (k *fakeWafKernel) SetWAFSteer(e netbpf.WAFSteerEntry) error {
	k.steer[e.Key()] = e
	return nil
}
func (k *fakeWafKernel) DeleteWAFSteer(key netbpf.WAFSteerKey) error {
	if k.onDelete != nil {
		k.onDelete()
	}
	delete(k.steer, key)
	return nil
}
func (k *fakeWafKernel) SetWAFSender(ifindex int, s netbpf.WAFSender) error {
	if k.onSetSender != nil {
		k.onSetSender(ifindex)
	}
	k.senders[ifindex] = s
	return nil
}
func (k *fakeWafKernel) DeleteWAFSender(ifindex int) error { delete(k.senders, ifindex); return nil }
func (k *fakeWafKernel) LastWAFHeartbeat() (uint64, error) { return k.beat, nil }

type fakeWafHost struct {
	ensureErr error
	onEnsure  func()
	installed bool
	removes   int
	pinned    map[string]string // veth -> MAC
	offBridge map[string]bool
}

func (h *fakeWafHost) Ensure(ctx context.Context) error {
	if h.onEnsure != nil {
		h.onEnsure()
	}
	if err := ctx.Err(); err != nil {
		return err // as a host command run under a cancelled context fails
	}
	if h.ensureErr != nil {
		return h.ensureErr
	}
	h.installed = true
	return nil
}
func (h *fakeWafHost) Remove(context.Context) error {
	h.installed = false
	h.removes++
	return nil
}
func (h *fakeWafHost) Bridge(veth string) (int, [6]byte, error) {
	if h.offBridge[veth] {
		return 0, [6]byte{}, errors.New("not a bridge port")
	}
	return 3, [6]byte{2, 0, 0, 0, 0, 1}, nil
}
func (h *fakeWafHost) PinMAC(_ context.Context, veth string, mac net.HardwareAddr) error {
	h.pinned[veth] = mac.String()
	return nil
}

type wafSteerHarness struct {
	t      *testing.T
	s      *wafSteerer
	store  WafPolicyStore
	kernel *fakeWafKernel
	host   *fakeWafHost
	path   string
	now    time.Time
	audits []*audit.AuditEntry
	boxes  []wafBox
}

const wafTestBeatBase = uint64(1_000_000_000_000)

func testWafBox(name, tenant string, tenantID uint32, last byte) wafBox {
	return wafBox{
		Name: name, Tenant: tenant, TenantID: tenantID,
		Addr: [4]byte{10, 0, 0, last}, HasAddr: true, Running: true,
		Ifindex: int(last), Veth: "veth-" + name, MAC: "00:16:3e:00:00:" + string("0123456789abcdef"[last>>4]) + string("0123456789abcdef"[last&15]),
	}
}

func newWafSteerHarness(t *testing.T, hostArmed bool) *wafSteerHarness {
	t.Helper()
	h := &wafSteerHarness{
		t: t, store: NewMemWafPolicyStore(), kernel: newFakeWafKernel(),
		host: &fakeWafHost{pinned: map[string]string{}, offBridge: map[string]bool{}},
		path: filepath.Join(t.TempDir(), "waf", "steer-set.json"),
		now:  time.Unix(1_700_000_000, 0),
		boxes: []wafBox{
			testWafBox("a-client", "alice", 7, 2),
			testWafBox("a-server", "alice", 7, 3),
			testWafBox("b-server", "bob", 8, 4),
		},
	}
	h.s = newWafSteerer(wafSteererConfig{
		Policies:  func() WafPolicyStore { return h.store },
		HostArmed: hostArmed,
		SetPath:   h.path,
		Host:      h.host,
		Record: func(_ context.Context, e *audit.AuditEntry) error {
			h.audits = append(h.audits, e)
			return nil
		},
		Now:       func() time.Time { return h.now },
		Monotonic: func() uint64 { return wafTestBeatBase + uint64(h.now.Unix()-1_700_000_000)*uint64(time.Second) }, // #nosec G115 -- the test clock only moves forward
	})
	h.s.attach(h.kernel)
	return h
}

// pass advances the clock and reconciles, with the WAF process alive.
func (h *wafSteerHarness) pass() {
	h.t.Helper()
	h.now = h.now.Add(10 * time.Second)
	h.beat()
	h.s.Reconcile(context.Background(), h.boxes)
}

func (h *wafSteerHarness) beat() { h.kernel.beat = h.s.cfg.Monotonic() }

func (h *wafSteerHarness) set(p *pb.TenantWafPolicy) {
	h.t.Helper()
	if err := h.store.Set(context.Background(), p); err != nil {
		h.t.Fatal(err)
	}
}

func (h *wafSteerHarness) delete(tenant string) {
	h.t.Helper()
	if err := h.store.Delete(context.Background(), tenant); err != nil {
		h.t.Fatal(err)
	}
}

func (h *wafSteerHarness) steerSet() *pb.WafSteerSet {
	h.t.Helper()
	data, err := os.ReadFile(h.path)
	if err != nil {
		h.t.Fatalf("steer set: %v", err)
	}
	msg := &pb.WafSteerSet{}
	if err := protojson.Unmarshal(data, msg); err != nil {
		h.t.Fatalf("steer set: %v", err)
	}
	return msg
}

// flagged lists the kernel entries as "last-octet:port[+block][+closed]".
func (h *wafSteerHarness) flagged() []string {
	var out []string
	for _, e := range h.kernel.steer {
		s := itoa(int(e.Addr[3])) + ":" + itoa(int(e.Port)) + "/t" + itoa(int(e.TenantID))
		if e.Block {
			s += "+block"
		}
		if e.FailClosed {
			s += "+closed"
		}
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

func (h *wafSteerHarness) senders() []int {
	var out []int
	for i := range h.kernel.senders {
		out = append(out, i)
	}
	slices.Sort(out)
	return out
}

func (h *wafSteerHarness) state(tenant string) pb.WafPlaneState {
	h.t.Helper()
	p, err := h.store.Get(context.Background(), tenant)
	if err != nil && !errors.Is(err, ErrWafPolicyNotFound) {
		h.t.Fatal(err)
	}
	return h.s.State(tenant, p)
}

func wafInHostPolicy(tenant string, mode pb.WafMode, failure pb.WafFailureMode, ports ...uint32) *pb.TenantWafPolicy {
	return &pb.TenantWafPolicy{Tenant: tenant, Mode: mode, FailureMode: failure, IntraTenantPorts: ports, ParanoiaLevel: 1}
}

const (
	wafOpen   = pb.WafFailureMode_WAF_FAILURE_MODE_OPEN
	wafClosed = pb.WafFailureMode_WAF_FAILURE_MODE_CLOSED
	wafBlock  = pb.WafMode_WAF_MODE_BLOCK
	wafDetect = pb.WafMode_WAF_MODE_DETECT
)

func TestWafSteer_NoPolicyTouchesNothing(t *testing.T) {
	h := newWafSteerHarness(t, true)
	// A policy that asks for the ingress only is not an in-host opt-in.
	h.set(&pb.TenantWafPolicy{Tenant: "alice", Mode: wafBlock, FailureMode: wafOpen, Ingress: true, ParanoiaLevel: 1})
	h.pass()
	h.pass()
	if h.kernel.enabled || len(h.kernel.steer) != 0 || len(h.kernel.senders) != 0 || h.host.installed || h.host.removes != 0 || len(h.host.pinned) != 0 {
		t.Errorf("kernel=%+v host=%+v, want untouched", h.kernel, h.host)
	}
	if _, err := os.Stat(h.path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a steer set was written: %v", err)
	}
}

func TestWafSteer_SteersOnlyTheOptedInTenantOnItsPorts(t *testing.T) {
	h := newWafSteerHarness(t, true)
	h.set(wafInHostPolicy("alice", wafBlock, wafOpen, 8080))
	h.pass()

	// The process reads the file once a second, so on the first pass the file
	// is in place and nothing is flagged yet.
	set := h.steerSet()
	if !set.GetHostArmed() || len(set.GetTenants()) != 1 || set.GetTenants()[0].GetPolicy().GetTenant() != "alice" {
		t.Fatalf("steer set = %v", set)
	}
	if want := []string{"10.0.0.2", "10.0.0.3"}; !slices.Equal(set.GetTenants()[0].GetAddresses(), want) {
		t.Errorf("addresses = %v, want %v", set.GetTenants()[0].GetAddresses(), want)
	}
	if got := h.flagged(); len(got) != 0 {
		t.Errorf("flagged before the process can have read the file: %v", got)
	}
	if got := h.state("alice"); got != pb.WafPlaneState_WAF_PLANE_STATE_NOT_APPLIED {
		t.Errorf("state = %v, want NOT_APPLIED", got)
	}

	h.pass()
	want := []string{"2:0/t7+block", "2:8080/t7+block", "3:0/t7+block", "3:8080/t7+block"}
	if got := h.flagged(); !slices.Equal(got, want) {
		t.Errorf("flagged = %v, want %v", got, want)
	}
	if got := h.senders(); !slices.Equal(got, []int{2, 3}) {
		t.Errorf("senders = %v, want alice's veths", got)
	}
	if got := h.kernel.senders[2]; got.BridgeIfindex != 3 || got.BoxMAC != [6]byte{0, 0x16, 0x3e, 0, 0, 2} {
		t.Errorf("sender = %+v", got)
	}
	if len(h.host.pinned) != 2 || h.host.pinned["veth-a-client"] != "00:16:3e:00:00:02" {
		t.Errorf("pinned = %v", h.host.pinned)
	}
	if !h.kernel.enabled || !h.host.installed {
		t.Errorf("enabled=%v plumbing=%v", h.kernel.enabled, h.host.installed)
	}
	if got := h.state("alice"); got != pb.WafPlaneState_WAF_PLANE_STATE_APPLIED {
		t.Errorf("state = %v, want APPLIED", got)
	}
	if len(h.audits) != 0 {
		t.Errorf("audit rows on a healthy host: %v", h.audits)
	}
}

// Fail-closed destinations are flagged at once: the process refusing a
// connection it does not know yet is the failure mode asked for. The host
// switch caps block to detect, and detect never drops.
func TestWafSteer_FailureModeAndHostSwitch(t *testing.T) {
	for name, c := range map[string]struct {
		armed  bool
		policy *pb.TenantWafPolicy
		want   []string // after one pass, then after two
		later  []string
	}{
		"block closed, armed": {true, wafInHostPolicy("alice", wafBlock, wafClosed, 80),
			[]string{"2:0/t7+block+closed", "2:80/t7+block+closed", "3:0/t7+block+closed", "3:80/t7+block+closed"},
			[]string{"2:0/t7+block+closed", "2:80/t7+block+closed", "3:0/t7+block+closed", "3:80/t7+block+closed"}},
		"block closed, not armed": {false, wafInHostPolicy("alice", wafBlock, wafClosed, 80),
			nil, []string{"2:0/t7", "2:80/t7", "3:0/t7", "3:80/t7"}},
		"detect closed": {true, wafInHostPolicy("alice", wafDetect, wafClosed, 80),
			nil, []string{"2:0/t7", "2:80/t7", "3:0/t7", "3:80/t7"}},
		"off": {true, wafInHostPolicy("alice", pb.WafMode_WAF_MODE_OFF, wafClosed, 80), nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			h := newWafSteerHarness(t, c.armed)
			h.set(c.policy)
			h.pass()
			if got := h.flagged(); !slices.Equal(got, c.want) {
				t.Errorf("first pass: %v, want %v", got, c.want)
			}
			h.pass()
			if got := h.flagged(); !slices.Equal(got, c.later) {
				t.Errorf("second pass: %v, want %v", got, c.later)
			}
		})
	}
}

func TestWafSteer_RemovingAPolicyRemovesSteering(t *testing.T) {
	for name, remove := range map[string]func(*wafSteerHarness){
		"deleted":    func(h *wafSteerHarness) { h.delete("alice") },
		"mode off":   func(h *wafSteerHarness) { h.set(wafInHostPolicy("alice", pb.WafMode_WAF_MODE_OFF, wafOpen, 8080)) },
		"ports gone": func(h *wafSteerHarness) { h.set(wafInHostPolicy("alice", wafBlock, wafClosed)) },
		"boxes gone": func(h *wafSteerHarness) { h.boxes = h.boxes[2:] },
	} {
		t.Run(name, func(t *testing.T) {
			h := newWafSteerHarness(t, true)
			h.set(wafInHostPolicy("alice", wafBlock, wafClosed, 8080))
			h.pass()
			h.pass()
			if len(h.kernel.steer) == 0 {
				t.Fatal("setup: nothing flagged")
			}
			// Unflagged in the kernel before the process forgets the
			// destination, or it would refuse what is still steered to it.
			var listedAtDelete []int
			h.kernel.onDelete = func() {
				n := 0
				for _, st := range h.steerSet().GetTenants() {
					n += len(st.GetAddresses())
				}
				listedAtDelete = append(listedAtDelete, n)
			}
			remove(h)
			h.pass()
			if got := h.flagged(); len(got) != 0 {
				t.Errorf("still flagged: %v", got)
			}
			if got := h.senders(); len(got) != 0 {
				t.Errorf("senders left: %v", got)
			}
			if len(listedAtDelete) == 0 || listedAtDelete[0] != 2 {
				t.Errorf("addresses listed when unflagging: %v, want the old set of 2", listedAtDelete)
			}
			// Connections already steered still need the nft rule and route.
			if !h.host.installed {
				t.Error("the host plumbing was removed under established connections")
			}
		})
	}
}

func TestWafSteer_RemovingOnePortKeepsTheOthers(t *testing.T) {
	h := newWafSteerHarness(t, true)
	h.set(wafInHostPolicy("alice", wafDetect, wafOpen, 80, 8080))
	h.pass()
	h.pass()
	h.set(wafInHostPolicy("alice", wafDetect, wafOpen, 8080))
	h.pass()
	if want := []string{"2:0/t7", "2:8080/t7", "3:0/t7", "3:8080/t7"}; !slices.Equal(h.flagged(), want) {
		t.Errorf("flagged = %v, want %v", h.flagged(), want)
	}
}

// Without the host plumbing a redirected frame would be routed on to the box
// uninspected, so no veth may be steered: the failure mode decides.
func TestWafSteer_PlumbingFailureSteersNothing(t *testing.T) {
	h := newWafSteerHarness(t, true)
	h.host.ensureErr = errors.New("nft: command not found")
	h.set(wafInHostPolicy("alice", wafBlock, wafClosed, 8080))
	h.pass()
	h.pass()
	if got := h.senders(); len(got) != 0 {
		t.Errorf("senders = %v, want none", got)
	}
	if len(h.flagged()) != 4 {
		t.Errorf("fail-closed destinations = %v, want them flagged", h.flagged())
	}
	if got := h.state("alice"); got != pb.WafPlaneState_WAF_PLANE_STATE_DEGRADED {
		t.Errorf("state = %v, want DEGRADED", got)
	}
	h.pass()
	if len(h.audits) != 1 || h.audits[0].Action != auditActionWafDegraded || h.audits[0].ResourceID != "alice" ||
		!strings.Contains(h.audits[0].Detail, "intra_tenant") || !strings.Contains(h.audits[0].Detail, "nft") {
		t.Errorf("audits = %+v, want one waf_degraded for alice", h.audits)
	}
}

func TestWafSteer_BoxThatCannotBeSteeredDegrades(t *testing.T) {
	for name, breakBox := range map[string]func(*wafSteerHarness){
		"no MAC":             func(h *wafSteerHarness) { h.boxes[0].MAC = "" },
		"duplicate MAC":      func(h *wafSteerHarness) { h.boxes[2].MAC = h.boxes[0].MAC },
		"not on a bridge":    func(h *wafSteerHarness) { h.host.offBridge["veth-a-client"] = true },
		"no veth":            func(h *wafSteerHarness) { h.boxes[0].Ifindex = 0 },
		"no host-known addr": func(h *wafSteerHarness) { h.boxes[0].HasAddr, h.boxes[0].Addr = false, [4]byte{} },
	} {
		t.Run(name, func(t *testing.T) {
			h := newWafSteerHarness(t, true)
			breakBox(h)
			h.set(wafInHostPolicy("alice", wafDetect, wafOpen, 8080))
			h.pass()
			h.pass()
			if got := h.state("alice"); got != pb.WafPlaneState_WAF_PLANE_STATE_DEGRADED {
				t.Errorf("state = %v, want DEGRADED", got)
			}
			if name != "no host-known addr" {
				if got := h.senders(); !slices.Equal(got, []int{3}) {
					t.Errorf("senders = %v, want only the healthy box", got)
				}
			}
		})
	}
	// A stopped box sends nothing and is not a problem.
	h := newWafSteerHarness(t, true)
	h.boxes[0].Running, h.boxes[0].Ifindex, h.boxes[0].Veth = false, 0, ""
	h.set(wafInHostPolicy("alice", wafDetect, wafOpen, 8080))
	h.pass()
	h.pass()
	if got := h.state("alice"); got != pb.WafPlaneState_WAF_PLANE_STATE_APPLIED {
		t.Errorf("stopped box: state = %v, want APPLIED", got)
	}
}

// If the process cannot be given the list, flagging a destination would only
// get its connections refused.
func TestWafSteer_UnwritableSteerSet(t *testing.T) {
	for name, failure := range map[string]pb.WafFailureMode{"open": wafOpen, "closed": wafClosed} {
		t.Run(name, func(t *testing.T) {
			h := newWafSteerHarness(t, true)
			if err := os.WriteFile(filepath.Dir(h.path), []byte("not a directory"), 0o600); err != nil {
				t.Fatal(err)
			}
			h.set(wafInHostPolicy("alice", wafBlock, failure, 8080))
			h.pass()
			h.pass()
			if want := map[bool]int{true: 4, false: 0}[failure == wafClosed]; len(h.flagged()) != want {
				t.Errorf("flagged = %v, want %d entries", h.flagged(), want)
			}
			if got := h.state("alice"); got != pb.WafPlaneState_WAF_PLANE_STATE_DEGRADED {
				t.Errorf("state = %v, want DEGRADED", got)
			}
		})
	}
}

func TestWafSteer_RewritesALostSteerSet(t *testing.T) {
	h := newWafSteerHarness(t, true)
	h.set(wafInHostPolicy("alice", wafDetect, wafOpen, 8080))
	h.pass()
	if err := os.Remove(h.path); err != nil {
		t.Fatal(err)
	}
	h.pass()
	if len(h.steerSet().GetTenants()) != 1 {
		t.Errorf("steer set = %v", h.steerSet())
	}
}

func TestWafSteer_State(t *testing.T) {
	h := newWafSteerHarness(t, true)
	p := wafInHostPolicy("alice", wafDetect, wafOpen, 8080)
	h.set(p)
	if got := h.state("alice"); got != pb.WafPlaneState_WAF_PLANE_STATE_NOT_APPLIED {
		t.Errorf("before a pass: %v", got)
	}
	h.pass()
	h.pass()
	h.now = h.now.Add(netbpf.WAFHeartbeatStale + time.Second) // no beat since
	if got := h.state("alice"); got != pb.WafPlaneState_WAF_PLANE_STATE_DEGRADED {
		t.Errorf("stale heartbeat: %v", got)
	}
	h.kernel.beat = 0 // stopped cleanly
	if got := h.state("alice"); got != pb.WafPlaneState_WAF_PLANE_STATE_DEGRADED {
		t.Errorf("stopped: %v", got)
	}
	h.beat()
	if got := h.state("alice"); got != pb.WafPlaneState_WAF_PLANE_STATE_APPLIED {
		t.Errorf("beating again: %v", got)
	}
	h.set(wafInHostPolicy("alice", wafDetect, wafOpen, 9090))
	if got := h.state("alice"); got != pb.WafPlaneState_WAF_PLANE_STATE_NOT_APPLIED {
		t.Errorf("policy changed since the pass: %v", got)
	}

	h.kernel.hbErr = errors.New("is bpffs mounted?")
	h.pass()
	h.pass()
	if got := h.state("alice"); got != pb.WafPlaneState_WAF_PLANE_STATE_DEGRADED {
		t.Errorf("heartbeat map not shared: %v", got)
	}

	h.s.detach()
	if got := h.state("alice"); got != pb.WafPlaneState_WAF_PLANE_STATE_UNAVAILABLE {
		t.Errorf("enforcer stopped: %v", got)
	}

	old := newWafSteerHarness(t, true)
	old.kernel.unsupported = true
	old.set(p)
	old.pass()
	if got := old.state("alice"); got != pb.WafPlaneState_WAF_PLANE_STATE_UNAVAILABLE {
		t.Errorf("object without steering: %v", got)
	}
	if old.host.installed || len(old.kernel.steer) != 0 {
		t.Error("an object without steering got plumbing or entries")
	}
}

// A process that is down is reported once, but not while it is only waiting for
// the steer set the daemon has just written.
func TestWafSteer_DeadProcessIsAuditedOnce(t *testing.T) {
	h := newWafSteerHarness(t, true)
	h.set(wafInHostPolicy("alice", wafDetect, wafOpen, 8080))
	reconcile := func() {
		h.now = h.now.Add(10 * time.Second)
		h.s.Reconcile(context.Background(), h.boxes)
	}
	reconcile()
	if len(h.audits) != 0 {
		t.Fatalf("audited on the first pass: %+v", h.audits)
	}
	reconcile()
	reconcile()
	if len(h.audits) != 1 || !strings.Contains(h.audits[0].Detail, "waf serve") {
		t.Fatalf("audits = %+v, want one", h.audits)
	}
}

// A policy store that cannot be read says nothing about the policies.
func TestWafSteer_StoreErrorKeepsLastRead(t *testing.T) {
	h := newWafSteerHarness(t, true)
	h.set(wafInHostPolicy("alice", wafBlock, wafClosed, 8080))
	h.pass()
	good := h.store
	h.store = nil // not installed
	h.pass()
	if len(h.flagged()) != 4 {
		t.Errorf("flagged = %v, want them kept", h.flagged())
	}
	h.store = good

	fresh := newWafSteerHarness(t, true)
	fresh.store = nil
	fresh.pass()
	if fresh.host.installed || len(fresh.kernel.steer) != 0 || fresh.host.removes != 0 {
		t.Error("acted on policies it never read")
	}
}

// A previous run's plumbing and steer set are removed once, and only if there
// was one.
func TestWafSteer_CleansUpAPreviousRun(t *testing.T) {
	h := newWafSteerHarness(t, true)
	if err := os.MkdirAll(filepath.Dir(h.path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.path, []byte(`{"hostArmed":true,"tenants":[{"policy":{"tenant":"alice"}}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	h.pass()
	h.pass()
	if h.host.removes != 1 || len(h.steerSet().GetTenants()) != 0 {
		t.Errorf("removes=%d set=%v", h.host.removes, h.steerSet())
	}
}

func TestWafSteer_CloseRemovesWhatItInstalled(t *testing.T) {
	h := newWafSteerHarness(t, true)
	h.set(wafInHostPolicy("alice", wafDetect, wafOpen, 8080))
	h.pass()
	h.s.detach()
	h.s.close(context.Background())
	if h.host.installed || len(h.steerSet().GetTenants()) != 0 {
		t.Errorf("installed=%v set=%v", h.host.installed, h.steerSet())
	}

	idle := newWafSteerHarness(t, true)
	idle.pass()
	idle.s.detach()
	idle.s.close(context.Background())
	if idle.host.removes != 0 {
		t.Error("ran host commands on a host that never steered")
	}
}

// The enforcer hands the steerer every tenant box with what the host knows
// about it: the tagged address, never an untagged one, and the veth facts.
func TestWafBoxesFromViews(t *testing.T) {
	e := &NetworkPolicyEnforcer{
		vethCache:         map[string]vethInfo{"a": {veth: "veth-a", nic: hostNIC{HWAddr: "00:16:3e:00:00:02"}}},
		ipTenantInstalled: map[[4]byte]uint32{{10, 0, 0, 2}: 7},
	}
	got := e.wafBoxes([]containerView{
		{Name: "a", Tenant: "alice", TenantID: 7, HostIP: [4]byte{10, 0, 0, 2}, HasHostIP: true, Running: true, HasVeth: true, Ifindex: 11},
		// Its tag failed to install, or the address is only guest-reported.
		{Name: "b", Tenant: "alice", TenantID: 7, HostIP: [4]byte{10, 0, 0, 3}, HasHostIP: true, Running: true},
		{Name: "core", ValidateOnly: true, Running: true},
	})
	want := []wafBox{
		{Name: "a", Tenant: "alice", TenantID: 7, Addr: [4]byte{10, 0, 0, 2}, HasAddr: true, Running: true, Ifindex: 11, Veth: "veth-a", MAC: "00:16:3e:00:00:02"},
		{Name: "b", Tenant: "alice", TenantID: 7, Running: true},
	}
	if !slices.Equal(got, want) {
		t.Errorf("boxes = %+v\nwant    %+v", got, want)
	}
}

// A box whose address the host stops knowing sends unvalidated frames. Under
// block the program refuses those by the destinations' block flag, which
// therefore has to stay, whatever the failure mode (#4093).
func TestWafSteer_UnknownSenderLeavesTheBlockFlagInPlace(t *testing.T) {
	h := newWafSteerHarness(t, true)
	h.set(wafInHostPolicy("alice", wafBlock, wafOpen, 8080))
	h.pass()
	h.pass()
	h.boxes[0].HasAddr, h.boxes[0].Addr = false, [4]byte{}
	h.pass()
	if want := []string{"3:0/t7+block", "3:8080/t7+block"}; !slices.Equal(h.flagged(), want) {
		t.Errorf("flagged = %v, want %v", h.flagged(), want)
	}
	if got := h.senders(); !slices.Equal(got, []int{3}) {
		t.Errorf("senders = %v, want only the box whose address is known", got)
	}
}

// A destination whose address the host stops knowing keeps refusing what a
// closed tenant must refuse: its entries stay under the last known address,
// which is not given to the proxy (#4093).
func TestWafSteer_DestinationWhoseAddressIsLost(t *testing.T) {
	lose := func(h *wafSteerHarness) { h.boxes[1].HasAddr, h.boxes[1].Addr = false, [4]byte{} }
	start := func(t *testing.T, failure pb.WafFailureMode) *wafSteerHarness {
		t.Helper()
		h := newWafSteerHarness(t, true)
		h.set(wafInHostPolicy("alice", wafBlock, failure, 8080))
		h.pass()
		h.pass()
		return h
	}
	closedBoth := []string{"2:0/t7+block+closed", "2:8080/t7+block+closed", "3:0/t7+block+closed", "3:8080/t7+block+closed"}
	closedClient := closedBoth[:2]

	t.Run("closed keeps it flagged", func(t *testing.T) {
		h := start(t, wafClosed)
		lose(h)
		h.pass()
		h.pass()
		if got := h.flagged(); !slices.Equal(got, closedBoth) {
			t.Errorf("flagged = %v, want %v", got, closedBoth)
		}
		if want := []string{"10.0.0.2"}; !slices.Equal(h.steerSet().GetTenants()[0].GetAddresses(), want) {
			t.Errorf("the proxy is given %v, want %v", h.steerSet().GetTenants()[0].GetAddresses(), want)
		}
		if got := h.state("alice"); got != pb.WafPlaneState_WAF_PLANE_STATE_DEGRADED {
			t.Errorf("state = %v, want DEGRADED", got)
		}
	})
	t.Run("open lets it go", func(t *testing.T) {
		h := start(t, wafOpen)
		lose(h)
		h.pass()
		if want := []string{"2:0/t7+block", "2:8080/t7+block"}; !slices.Equal(h.flagged(), want) {
			t.Errorf("flagged = %v, want %v", h.flagged(), want)
		}
	})
	for name, gone := range map[string]func(*wafSteerHarness){
		"stopped": func(h *wafSteerHarness) { lose(h); h.boxes[1].Running = false },
		"deleted": func(h *wafSteerHarness) { h.boxes = []wafBox{h.boxes[0], h.boxes[2]} },
		"address now another box's": func(h *wafSteerHarness) {
			lose(h)
			h.boxes[2].Addr = [4]byte{10, 0, 0, 3}
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := start(t, wafClosed)
			gone(h)
			h.pass()
			if got := h.flagged(); !slices.Equal(got, closedClient) {
				t.Errorf("flagged = %v, want %v", got, closedClient)
			}
		})
	}
}

// When a pass cannot look at the boxes, what was installed may name an address
// another tenant's box now has. Nothing is left for the proxy to dial; closed
// destinations stay flagged with no sender, so they are refused (#4093).
func TestWafSteer_Withdraw(t *testing.T) {
	h := newWafSteerHarness(t, true)
	h.set(wafInHostPolicy("alice", wafBlock, wafClosed, 8080))
	h.set(wafInHostPolicy("bob", wafBlock, wafOpen, 8080))
	h.pass()
	h.pass()
	closed := []string{"2:0/t7+block+closed", "2:8080/t7+block+closed", "3:0/t7+block+closed", "3:8080/t7+block+closed"}
	all := append(slices.Clone(closed), "4:0/t8+block", "4:8080/t8+block")
	if got := h.flagged(); !slices.Equal(got, all) {
		t.Fatalf("setup: flagged = %v, want %v", got, all)
	}

	for range 2 {
		h.s.Withdraw(context.Background(), errors.New("list containers: boom"))
	}
	if got := h.flagged(); !slices.Equal(got, closed) {
		t.Errorf("flagged = %v, want only the closed destinations %v", got, closed)
	}
	if got := h.senders(); len(got) != 0 {
		t.Errorf("senders = %v, want none", got)
	}
	// Both tenants stay listed, with no address, so the proxy refuses the next
	// request on an open connection instead of forwarding it.
	set := h.steerSet()
	if len(set.GetTenants()) != 2 {
		t.Fatalf("steer set = %v", set)
	}
	for _, st := range set.GetTenants() {
		if len(st.GetAddresses()) != 0 {
			t.Errorf("the proxy may still dial %v", st.GetAddresses())
		}
	}
	for _, tenant := range []string{"alice", "bob"} {
		if got := h.state(tenant); got != pb.WafPlaneState_WAF_PLANE_STATE_DEGRADED {
			t.Errorf("%s state = %v, want DEGRADED", tenant, got)
		}
	}
	if len(h.audits) != 2 || !strings.Contains(h.audits[0].Detail, "boom") {
		t.Errorf("audits = %+v, want one per tenant naming the failure", h.audits)
	}

	h.pass()
	h.pass()
	if got := h.flagged(); !slices.Equal(got, all) {
		t.Errorf("recovered: flagged = %v, want %v", got, all)
	}
	if got := h.senders(); !slices.Equal(got, []int{2, 3, 4}) {
		t.Errorf("recovered: senders = %v", got)
	}

	idle := newWafSteerHarness(t, true)
	idle.s.Withdraw(context.Background(), errors.New("boom"))
	if idle.host.installed || idle.host.removes != 0 {
		t.Error("touched a host that never steered")
	}
}

// A box's sender entry is what gets its connections to the proxy, which
// accepts only boxes in the steer set: the file comes first (#4093).
func TestWafSteer_SteerSetIsWrittenBeforeTheSender(t *testing.T) {
	h := newWafSteerHarness(t, true)
	h.set(wafInHostPolicy("alice", wafDetect, wafOpen, 8080))
	checked := 0
	h.kernel.onSetSender = func(ifindex int) {
		checked++
		want := "10.0.0." + itoa(ifindex) // testWafBox uses one number for both
		if !slices.Contains(h.steerSet().GetTenants()[0].GetAddresses(), want) {
			t.Errorf("sender %d set while the steer set lacks %s", ifindex, want)
		}
	}
	h.pass()
	h.boxes = append(h.boxes, testWafBox("a-new", "alice", 7, 5))
	h.pass()
	if checked != 3 {
		t.Errorf("%d sender writes, want 3", checked)
	}
}
