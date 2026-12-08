//go:build !containarium_client

package server

// The daemon's half of the in-host (box-to-box) WAF (#4084, Tier 3 of #662).
// It is part of the network-policy enforcer's reconcile pass and converges:
//
//   - the steer-set file `containarium waf serve` reads,
//   - the host plumbing a diverted frame needs (nft TPROXY rule, fwmark rule,
//     local route), and a static bridge FDB entry per steered box,
//   - the kernel maps netpolicy_ingress steers by.
//
// A destination is unflagged before it leaves the steer set, and flagged only
// once the process has had time to read it. A box is in the set before its veth
// is steered. Without the plumbing no veth is given to the program, so the
// tenant's failure mode decides.
//
// The programs can outlive the daemon (#4099): they stay attached across a stop
// or restart while anything is steered, with the steer set and the plumbing left
// in place. The next daemon fills maps of its own, and its programs replace the
// earlier ones only once handoverReady says every destination that fails closed
// is flagged in them.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/footprintai/containarium/internal/audit"
	"github.com/footprintai/containarium/internal/netbpf"
	"github.com/footprintai/containarium/internal/wafpolicy"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// wafSteerSettle is how long a steer set has to have been in place before a
// destination that fails open is flagged. The process rereads it every second.
const wafSteerSettle = 2 * time.Second

// wafSteerHost is the host networking the steered frames need.
type wafSteerHost interface {
	// Ensure installs the nft rule, fwmark rule and route; Remove takes them
	// away. Neither names a tenant.
	Ensure(ctx context.Context) error
	Remove(ctx context.Context) error
	// Bridge is the bridge a veth is a port of.
	Bridge(veth string) (ifindex int, mac [6]byte, err error)
	// PinMAC makes the bridge keep mac on veth: redirected frames skip the
	// port, so the bridge would otherwise forget it and flood the replies.
	PinMAC(ctx context.Context, veth string, mac net.HardwareAddr) error
}

var _ wafSteering = (*wafSteerer)(nil)

type wafSteererConfig struct {
	// Policies returns nil while the policy store is not installed.
	Policies  func() WafPolicyStore
	HostArmed bool
	SetPath   string
	Host      wafSteerHost
	// Record writes an audit row; nil without an audit store.
	Record func(context.Context, *audit.AuditEntry) error
	Now    func() time.Time
	// Monotonic is CLOCK_MONOTONIC in nanoseconds, the heartbeat's clock.
	Monotonic func() uint64
}

type wafSteerer struct {
	cfg wafSteererConfig

	// Only touched by Reconcile and close, which run on one goroutine.
	policies  map[string]*pb.TenantWafPolicy // last good read; nil = never read
	installed map[netbpf.WAFSteerKey]netbpf.WAFSteerEntry
	listed    map[netbpf.WAFSteerKey]time.Time // since when the steer set has had it
	senders   map[int]netbpf.WAFSender
	boxes     []wafBox           // of the last pass
	lastAddr  map[string][4]byte // running box -> the last address the host knew
	written   *pb.WafSteerSet
	writtenAt time.Time // first write of this run
	// active: this process installed steering, so connections may be on it.
	active  bool
	cleaned bool
	// converged: this run's maps flag every destination that fails closed,
	// those of earlier included.
	converged bool
	// earlier is what an earlier daemon's steer set listed for tenants failing
	// closed, and what its refused file says it refused besides, address to
	// tenant, read once before this run first writes either. An address stays here, and refused, until a box holds it or its
	// tenant stops failing closed: the box that had it may be one this run does
	// not know yet.
	earlier     map[[4]byte]string
	earlierRead bool
	// refusedWritten is the content of the refused file as last written.
	refusedWritten *string
	logged         string
	audited        map[string]string // tenant -> reason last audited

	// mu guards what State reads, and the kernel handle against detach.
	mu     sync.Mutex
	kernel wafSteerKernel
	last   *wafSteerSnapshot
}

// wafSteerSnapshot is what the last pass did.
type wafSteerSnapshot struct {
	policies map[string]*pb.TenantWafPolicy
	problems map[string]string // tenant -> why it is degraded
	pending  map[string]bool   // tenant -> destinations not flagged yet
}

func newWafSteerer(cfg wafSteererConfig) *wafSteerer {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Monotonic == nil {
		cfg.Monotonic = monotonicNowNs
	}
	return &wafSteerer{
		cfg:       cfg,
		installed: map[netbpf.WAFSteerKey]netbpf.WAFSteerEntry{},
		listed:    map[netbpf.WAFSteerKey]time.Time{},
		senders:   map[int]netbpf.WAFSender{},
		lastAddr:  map[string][4]byte{},
		audited:   map[string]string{},
	}
}

// attach hands the steerer the loaded BPF object.
func (s *wafSteerer) attach(k wafSteerKernel) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.kernel = k
}

// detach forgets the object, before it is closed.
func (s *wafSteerer) detach() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.kernel, s.last = nil, nil
}

func (s *wafSteerer) loadedKernel() wafSteerKernel {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.kernel
}

// State is the intra-tenant plane's state for a tenant whose stored policy is p.
func (s *wafSteerer) State(tenant string, p *pb.TenantWafPolicy) pb.WafPlaneState {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.kernel == nil || !s.kernel.SupportsWAFSteering():
		return pb.WafPlaneState_WAF_PLANE_STATE_UNAVAILABLE
	case s.last == nil || !proto.Equal(s.last.policies[tenant], p):
		return pb.WafPlaneState_WAF_PLANE_STATE_NOT_APPLIED
	case s.last.problems[tenant] != "" || !s.alive(s.kernel):
		return pb.WafPlaneState_WAF_PLANE_STATE_DEGRADED
	case s.last.pending[tenant]:
		return pb.WafPlaneState_WAF_PLANE_STATE_NOT_APPLIED
	}
	return pb.WafPlaneState_WAF_PLANE_STATE_APPLIED
}

// alive reads the heartbeat the way the program does.
func (s *wafSteerer) alive(k wafSteerKernel) bool {
	last, err := k.LastWAFHeartbeat()
	if err != nil || last == 0 {
		return false
	}
	now := s.cfg.Monotonic()
	return now < last || now-last <= uint64(netbpf.WAFHeartbeatStale) // #nosec G115 -- a positive constant
}

// wafInHostTenants are the policies that ask for box-to-box inspection.
func (s *wafSteerer) wafInHostTenants() []*pb.TenantWafPolicy {
	var out []*pb.TenantWafPolicy
	for _, tenant := range slices.Sorted(maps.Keys(s.policies)) {
		p := s.policies[tenant]
		if len(p.GetIntraTenantPorts()) > 0 &&
			wafpolicy.EffectiveMode(p.GetMode(), s.cfg.HostArmed) != pb.WafMode_WAF_MODE_OFF {
			out = append(out, p)
		}
	}
	return out
}

func (s *wafSteerer) readPolicies(ctx context.Context) error {
	store := s.cfg.Policies()
	if store == nil {
		return errors.New("WAF policy store is not installed")
	}
	list, err := store.List(ctx)
	if err != nil {
		return fmt.Errorf("list waf policies: %w", err)
	}
	policies := make(map[string]*pb.TenantWafPolicy, len(list))
	for _, p := range list {
		policies[p.GetTenant()] = p
	}
	s.policies = policies
	return nil
}

// logOnce logs a line when it differs from the last one.
func (s *wafSteerer) logOnce(msg string) {
	if msg != s.logged {
		s.logged = msg
		if msg != "" {
			log.Printf("[waf] in-host: %s", msg)
		}
	}
}

// Reconcile converges the host with the stored policies and the tenant boxes.
func (s *wafSteerer) Reconcile(ctx context.Context, boxes []wafBox) {
	s.boxes = boxes
	s.converge(ctx, boxes, "")
}

// Withdraw is for a pass that could not list the boxes: an installed address
// may be another tenant's box by now. It converges as if the host knew no
// address: nothing is left for the process to dial and no veth is steered, so
// new connections go direct, except to a closed tenant's last known
// destinations, which stay flagged and are refused.
func (s *wafSteerer) Withdraw(ctx context.Context, cause error) {
	if !s.active {
		return
	}
	blind := slices.Clone(s.boxes)
	for i := range blind {
		blind[i].Addr, blind[i].HasAddr = [4]byte{}, false
	}
	s.converge(ctx, blind, "steering withdrawn, the enforcer cannot list the boxes: "+cause.Error())
}

// lostDestinations remembers each box's address and returns the running boxes
// the host has stopped knowing one for, under the last it knew, unless another
// box has that address now.
func (s *wafSteerer) lostDestinations(boxes []wafBox) []wafBox {
	held := map[[4]byte]bool{}
	running := map[string]bool{}
	for _, b := range boxes {
		if b.HasAddr {
			held[b.Addr] = true
			s.lastAddr[b.Name] = b.Addr
		}
		running[b.Name] = b.Running
	}
	maps.DeleteFunc(s.lastAddr, func(name string, _ [4]byte) bool { return !running[name] })
	var lost []wafBox
	for _, b := range boxes {
		if a, ok := s.lastAddr[b.Name]; ok && !b.HasAddr && !held[a] {
			b.Addr, b.HasAddr = a, true
			lost = append(lost, b)
		}
	}
	return lost
}

// converge is one pass; withdrawn says why the boxes' addresses were dropped.
func (s *wafSteerer) converge(ctx context.Context, boxes []wafBox, withdrawn string) {
	k := s.loadedKernel()
	// A cancelled pass is the daemon stopping. Its host commands fail, and
	// taking that for missing plumbing would unsteer every box just before the
	// programs are left to decide by this state (#4099).
	if k == nil || ctx.Err() != nil {
		return
	}
	readErr := s.readPolicies(ctx)
	if s.policies == nil {
		// Nothing was ever read: leave things as they are rather than guess.
		s.logOnce(fmt.Sprintf("not reconciling: %v", readErr))
		return
	}
	want := s.wafInHostTenants()
	lost := s.lostDestinations(boxes)
	if !k.SupportsWAFSteering() {
		if len(want) > 0 {
			s.logOnce("the loaded BPF object cannot steer to the WAF (rebuild netpolicy.bpf.o); no box-to-box traffic is inspected, including for tenants failing closed")
		}
		s.converged = true // waiting would not make this object steer
		return
	}
	if len(want) == 0 && !s.active {
		s.converged = true
		s.cleanUpPreviousRun(ctx)
		s.publish(want, map[string]string{}, map[string]bool{})
		return
	}

	desired, owner := wafSteerEntries(want, boxes, s.cfg.HostArmed)
	// A closed tenant goes on refusing what it can no longer have inspected.
	// The address is not given to the process, and without its ip_tenant tag
	// the program drops rather than steers.
	lostEntries, lostOwner := wafSteerEntries(want, lost, s.cfg.HostArmed)
	for key, e := range lostEntries {
		if e.FailClosed {
			desired[key], owner[key] = e, lostOwner[key]
		}
	}
	earlierEntries, earlierOwner := s.earlierClosed(want, boxes)
	for key, e := range earlierEntries {
		if _, ok := desired[key]; !ok {
			desired[key], owner[key] = e, earlierOwner[key]
		}
	}
	problems := map[string]string{}
	var general []string
	if withdrawn != "" {
		general = append(general, withdrawn)
	}

	// Unflag first: removing a policy removes steering even if the rest fails.
	for key := range s.installed {
		if _, keep := desired[key]; keep {
			continue
		}
		if err := k.DeleteWAFSteer(key); err != nil {
			general = append(general, err.Error())
			continue
		}
		delete(s.installed, key)
	}
	for key := range s.listed {
		if _, keep := desired[key]; !keep {
			delete(s.listed, key)
		}
	}

	s.active = true // from here there is host state to remove
	plumbingErr := s.cfg.Host.Ensure(ctx)
	if ctx.Err() != nil {
		return
	}
	if plumbingErr != nil {
		general = append(general, "host plumbing: "+plumbingErr.Error())
	}
	// The set first: the process has to know a box before its veth is steered.
	now := s.cfg.Now()
	set := wafSteerSetMessage(want, boxes, s.cfg.HostArmed)
	listedSince := now
	if at, ok := s.resumeSteerSet(set); ok {
		listedSince = at
	}
	fileErr := s.writeSteerSet(set)
	// What is refused without being in the set, for the next daemon.
	refused := maps.Clone(s.earlier)
	for key, e := range lostEntries {
		if e.FailClosed {
			refused[key.Addr] = lostOwner[key]
		}
	}
	if err := s.writeRefused(refused); err != nil {
		general = append(general, "refused addresses: "+err.Error())
	}
	if fileErr != nil {
		general = append(general, "steer set: "+fileErr.Error())
	}
	s.convergeSenders(ctx, k, want, boxes, plumbingErr == nil, problems)
	if ctx.Err() != nil {
		return
	}

	pending := map[string]bool{}
	for key, e := range desired {
		if _, ok := s.listed[key]; !ok && fileErr == nil {
			s.listed[key] = listedSince
		}
		_, have := s.installed[key]
		since, listed := s.listed[key]
		// Refusing what the process does not know yet is failing closed, so
		// those are flagged at once.
		if !have && !e.FailClosed && (!listed || now.Sub(since) < wafSteerSettle) {
			pending[owner[key]] = true
			continue
		}
		if have && s.installed[key] == e {
			continue
		}
		if err := k.SetWAFSteer(e); err != nil {
			general = append(general, err.Error())
			continue
		}
		s.installed[key] = e
	}
	closedFlagged := true
	if len(s.installed) > 0 {
		if err := k.EnableWAFSteering(); err != nil {
			general = append(general, err.Error())
			closedFlagged = false
		}
	}
	for key, e := range desired {
		if e.FailClosed && s.installed[key] != e {
			closedFlagged = false
		}
	}
	s.converged = s.converged || closedFlagged

	if err := k.WAFHeartbeatError(); err != nil {
		general = append(general, "the program cannot see the WAF process: "+err.Error())
	} else if len(want) > 0 && !s.writtenAt.IsZero() && now.Sub(s.writtenAt) >= netbpf.WAFHeartbeatStale && !s.alive(k) {
		// The process waits for the first steer set before it beats.
		general = append(general, "no heartbeat from the WAF process (`containarium waf serve`)")
	}
	slices.Sort(general)
	general = slices.Compact(general)
	for _, p := range want {
		reasons := general
		if own := problems[p.GetTenant()]; own != "" {
			reasons = append(slices.Clone(general), own)
		}
		if len(reasons) > 0 {
			problems[p.GetTenant()] = strings.Join(reasons, "; ")
		}
	}
	if readErr != nil {
		s.logOnce(fmt.Sprintf("using the last good read of the policies: %v", readErr))
	}
	s.report(ctx, want, problems)
	s.publish(want, problems, pending)
}

// wafSteerEntries is what should be flagged: every box of an opted-in tenant on
// each of its ports, and the port-0 entry that covers packets whose port cannot
// be read. owner names each entry's tenant.
func wafSteerEntries(want []*pb.TenantWafPolicy, boxes []wafBox, armed bool) (map[netbpf.WAFSteerKey]netbpf.WAFSteerEntry, map[netbpf.WAFSteerKey]string) {
	entries := map[netbpf.WAFSteerKey]netbpf.WAFSteerEntry{}
	owner := map[netbpf.WAFSteerKey]string{}
	for _, p := range want {
		block := wafpolicy.EffectiveMode(p.GetMode(), armed) == pb.WafMode_WAF_MODE_BLOCK
		closed := block && p.GetFailureMode() == pb.WafFailureMode_WAF_FAILURE_MODE_CLOSED
		for _, b := range boxes {
			if b.Tenant != p.GetTenant() || !b.HasAddr {
				continue
			}
			for _, port := range append([]uint32{0}, p.GetIntraTenantPorts()...) {
				e := netbpf.WAFSteerEntry{
					Addr: b.Addr, Port: uint16(port), TenantID: b.TenantID, // #nosec G115 -- stored ports are 0-65535
					Block: block, FailClosed: closed,
				}
				entries[e.Key()] = e
				owner[e.Key()] = b.Tenant
			}
		}
	}
	return entries, owner
}

// convergeSenders gives the program the veths it may steer from, pinning each
// box's MAC on its port first. A running box that cannot be steered, or whose
// own address the host does not know, is a problem of its tenant.
func (s *wafSteerer) convergeSenders(ctx context.Context, k wafSteerKernel, want []*pb.TenantWafPolicy, boxes []wafBox, plumbed bool, problems map[string]string) {
	opted := map[string]bool{}
	for _, p := range want {
		opted[p.GetTenant()] = true
	}
	macUses := map[string]int{}
	for _, b := range boxes {
		if b.Running && b.MAC != "" {
			macUses[strings.ToLower(b.MAC)]++
		}
	}
	cannot := map[string][]string{}
	desired := map[int]bool{}
	for _, b := range boxes {
		if !opted[b.Tenant] || !b.Running {
			continue
		}
		fail := func(why string) { cannot[b.Tenant] = append(cannot[b.Tenant], b.Name+": "+why) }
		if !b.HasAddr {
			fail("the host knows no address for it")
			continue
		}
		if !plumbed {
			continue
		}
		mac, err := net.ParseMAC(b.MAC)
		switch {
		case b.Ifindex == 0 || b.Veth == "":
			fail("no host veth")
			continue
		case err != nil || len(mac) != 6:
			fail("no configured MAC")
			continue
		case macUses[strings.ToLower(b.MAC)] > 1:
			fail("its MAC is configured on another box")
			continue
		}
		bridge, bridgeMAC, err := s.cfg.Host.Bridge(b.Veth)
		if err != nil {
			fail(err.Error())
			continue
		}
		sender := netbpf.WAFSender{BridgeIfindex: bridge, BridgeMAC: bridgeMAC, BoxMAC: [6]byte(mac)}
		if have, ok := s.senders[b.Ifindex]; !ok || have != sender {
			if err := s.cfg.Host.PinMAC(ctx, b.Veth, mac); err != nil {
				fail(err.Error())
				continue
			}
			if err := k.SetWAFSender(b.Ifindex, sender); err != nil {
				fail(err.Error())
				continue
			}
			s.senders[b.Ifindex] = sender
		}
		desired[b.Ifindex] = true
	}
	if ctx.Err() != nil {
		return // a cancelled PinMAC is no reason to stop steering a box
	}
	for ifindex := range s.senders {
		if desired[ifindex] {
			continue
		}
		if err := k.DeleteWAFSender(ifindex); err != nil {
			log.Printf("[waf] in-host: %v", err)
			continue
		}
		delete(s.senders, ifindex)
	}
	for tenant, boxes := range cannot {
		slices.Sort(boxes)
		problems[tenant] = "cannot steer " + strings.Join(boxes, ", ")
	}
}

// wafSteerSetMessage lists every box of the opted-in tenants, sorted.
func wafSteerSetMessage(want []*pb.TenantWafPolicy, boxes []wafBox, armed bool) *pb.WafSteerSet {
	msg := &pb.WafSteerSet{HostArmed: armed}
	for _, p := range want {
		t := &pb.WafSteerTenant{Policy: p}
		for _, b := range boxes {
			if b.Tenant == p.GetTenant() && b.HasAddr {
				t.Addresses = append(t.Addresses, netip.AddrFrom4(b.Addr).String())
			}
		}
		slices.Sort(t.Addresses)
		t.Addresses = slices.Compact(t.Addresses)
		msg.Tenants = append(msg.Tenants, t)
	}
	return msg
}

// earlierClosed is what this run goes on refusing because an earlier daemon did
// (#4099): the addresses its steer set listed for tenants that still fail
// closed and that no box of this pass holds. Like a lost destination, such an
// address is not given to the process. An address of a tenant with no box in
// this pass cannot be flagged, for want of her id, and need not be: it waits.
func (s *wafSteerer) earlierClosed(want []*pb.TenantWafPolicy, boxes []wafBox) (map[netbpf.WAFSteerKey]netbpf.WAFSteerEntry, map[netbpf.WAFSteerKey]string) {
	if !s.earlierRead {
		s.earlierRead = true
		s.earlier = map[[4]byte]string{}
		if prev, _, err := readWafSteerSet(s.cfg.SetPath); err == nil {
			for _, t := range prev.GetTenants() {
				p := t.GetPolicy()
				if wafpolicy.EffectiveMode(p.GetMode(), prev.GetHostArmed()) != pb.WafMode_WAF_MODE_BLOCK ||
					p.GetFailureMode() != pb.WafFailureMode_WAF_FAILURE_MODE_CLOSED {
					continue
				}
				for _, a := range t.GetAddresses() {
					if addr, err := netip.ParseAddr(a); err == nil && addr.Is4() {
						s.earlier[addr.As4()] = p.GetTenant()
					}
				}
			}
		}
		for _, r := range readWafRefused(wafRefusedPath(s.cfg.SetPath)) {
			if addr, err := netip.ParseAddr(r.Address); err == nil && addr.Is4() {
				s.earlier[addr.As4()] = r.Tenant
			}
		}
	}
	closed := map[string]bool{}
	for _, p := range want {
		closed[p.GetTenant()] = wafpolicy.EffectiveMode(p.GetMode(), s.cfg.HostArmed) == pb.WafMode_WAF_MODE_BLOCK &&
			p.GetFailureMode() == pb.WafFailureMode_WAF_FAILURE_MODE_CLOSED
	}
	held := map[[4]byte]bool{}
	ids := map[string]uint32{}
	for _, b := range boxes {
		if b.HasAddr {
			held[b.Addr] = true
		}
		ids[b.Tenant] = b.TenantID
	}
	var ghosts []wafBox
	for addr, tenant := range s.earlier {
		switch id, known := ids[tenant]; {
		case !closed[tenant] || held[addr]:
			delete(s.earlier, addr)
		case !known:
			// No box of the tenant on this run's programs: nothing of hers
			// can reach the address through them. A box of hers this pass
			// could not describe keeps the earlier program on its veth. The
			// address is kept, for the pass that knows one.
		default:
			ghosts = append(ghosts, wafBox{Tenant: tenant, TenantID: id, Addr: addr, HasAddr: true})
		}
	}
	return wafSteerEntries(want, ghosts, s.cfg.HostArmed)
}

// The refused file, beside the steer set: the addresses this daemon refuses for
// tenants failing closed without listing them in the set, because the host
// does not know which box has them now. The process never reads it. It is what
// lets the next daemon go on refusing them (#4099).
type wafRefusedFile struct {
	Refused []wafRefusedAddress `json:"refused"`
}

type wafRefusedAddress struct {
	Tenant  string `json:"tenant"`
	Address string `json:"address"`
}

func wafRefusedPath(setPath string) string {
	return filepath.Join(filepath.Dir(setPath), "refused.json")
}

// readWafRefused returns nothing for a file that is absent or unreadable.
func readWafRefused(path string) []wafRefusedAddress {
	data, err := os.ReadFile(path) // #nosec G304 -- beside the daemon's own steer-set path
	if err != nil {
		return nil
	}
	var f wafRefusedFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil
	}
	return f.Refused
}

// writeRefused replaces the file when its content changes, and removes it when
// nothing is refused.
func (s *wafSteerer) writeRefused(refused map[[4]byte]string) error {
	f := wafRefusedFile{}
	for addr, tenant := range refused {
		f.Refused = append(f.Refused, wafRefusedAddress{Tenant: tenant, Address: netip.AddrFrom4(addr).String()})
	}
	slices.SortFunc(f.Refused, func(a, b wafRefusedAddress) int { return strings.Compare(a.Address, b.Address) })
	data, err := json.Marshal(f)
	if err != nil {
		return err
	}
	path, content := wafRefusedPath(s.cfg.SetPath), string(data)
	if s.refusedWritten != nil && *s.refusedWritten == content {
		return nil
	}
	if len(f.Refused) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	} else if err := writeFileByRename(path, data); err != nil {
		return err
	}
	s.refusedWritten = &content
	return nil
}

// writeFileByRename replaces path in one step, mode 0640.
func writeFileByRename(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".waf-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // gone already after the rename
	_, werr := tmp.Write(data)
	if err := errors.Join(werr, tmp.Chmod(0o640), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// readWafSteerSet reads a steer-set file and when it was written.
func readWafSteerSet(path string) (*pb.WafSteerSet, time.Time, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, time.Time{}, err
	}
	data, err := os.ReadFile(path) // #nosec G304 -- the daemon's own steer-set path
	if err != nil {
		return nil, time.Time{}, err
	}
	msg := &pb.WafSteerSet{}
	if err := protojson.Unmarshal(data, msg); err != nil {
		return nil, time.Time{}, err
	}
	return msg, info.ModTime(), nil
}

// resumeSteerSet is for a run's first write: when an earlier daemon left
// exactly this set, the process has had it since then, and nothing in it has to
// settle again.
func (s *wafSteerer) resumeSteerSet(msg *pb.WafSteerSet) (time.Time, bool) {
	if s.written != nil {
		return time.Time{}, false
	}
	prev, at, err := readWafSteerSet(s.cfg.SetPath)
	if err != nil || !proto.Equal(prev, msg) {
		return time.Time{}, false
	}
	s.written, s.writtenAt = prev, at
	return at, true
}

// steering reports whether this run has flagged anything: whether a stop has
// steering to leave in place.
func (s *wafSteerer) steering() bool { return len(s.installed) > 0 }

// handoverReady reports whether this run's programs may replace an earlier
// daemon's: this run has flagged every destination that fails closed, with
// every address the earlier one listed or refused for such a tenant that has a
// box in this run, or the earlier one left no steering. Its steer set tells, and one that cannot be read counts as
// steering.
func (s *wafSteerer) handoverReady() bool {
	if s.converged {
		return true
	}
	prev, _, err := readWafSteerSet(s.cfg.SetPath)
	if errors.Is(err, fs.ErrNotExist) {
		return true
	}
	return err == nil && len(prev.GetTenants()) == 0
}

// writeSteerSet replaces the file by rename when its content changes or it is
// gone.
func (s *wafSteerer) writeSteerSet(msg *pb.WafSteerSet) error {
	if s.written != nil && proto.Equal(s.written, msg) {
		if _, err := os.Stat(s.cfg.SetPath); err == nil {
			return nil
		}
	}
	data, err := protojson.Marshal(msg)
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.cfg.SetPath)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".steer-set-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // gone already after the rename
	_, werr := tmp.Write(data)
	if err := errors.Join(werr, tmp.Chmod(0o640), tmp.Close()); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), s.cfg.SetPath); err != nil {
		return err
	}
	s.written = proto.Clone(msg).(*pb.WafSteerSet)
	if s.writtenAt.IsZero() {
		s.writtenAt = s.cfg.Now()
	}
	return nil
}

// cleanUpPreviousRun removes what an earlier daemon left, told by its steer set.
// A program of that daemon's that is still attached is replaced later in this
// pass by one with nothing flagged.
func (s *wafSteerer) cleanUpPreviousRun(ctx context.Context) {
	if s.cleaned {
		return
	}
	if _, err := os.Stat(s.cfg.SetPath); errors.Is(err, fs.ErrNotExist) {
		s.cleaned = true
		return
	}
	if err := errors.Join(s.writeSteerSet(&pb.WafSteerSet{HostArmed: s.cfg.HostArmed}), s.writeRefused(nil), s.cfg.Host.Remove(ctx)); err != nil {
		s.logOnce("cleaning up after a previous run: " + err.Error())
		return
	}
	s.cleaned = true
}

// wafInTenantDegradedDetail is the audit detail of a degraded tenant.
type wafInTenantDegradedDetail struct {
	Plane  string `json:"plane"`
	Reason string `json:"reason"`
}

// report logs and audits each tenant's problem when it changes.
func (s *wafSteerer) report(ctx context.Context, want []*pb.TenantWafPolicy, problems map[string]string) {
	for _, p := range want {
		tenant := p.GetTenant()
		reason := problems[tenant]
		if reason == s.audited[tenant] {
			continue
		}
		s.audited[tenant] = reason
		if reason == "" {
			log.Printf("[waf] in-host: tenant %q recovered", tenant)
			continue
		}
		log.Printf("[waf] in-host: tenant %q is degraded: %s", tenant, reason)
		if s.cfg.Record == nil {
			continue
		}
		detail, err := json.Marshal(wafInTenantDegradedDetail{Plane: "intra_tenant", Reason: reason})
		if err != nil {
			log.Printf("[waf] audit degraded: %v", err)
			continue
		}
		actx, cancel := context.WithTimeout(ctx, 5*time.Second)
		err = s.cfg.Record(actx, &audit.AuditEntry{
			Username: "_system", Action: auditActionWafDegraded, ResourceType: "waf_policy",
			ResourceID: tenant, Detail: string(detail),
		})
		cancel()
		if err != nil {
			log.Printf("[waf] audit degraded: %v", err)
		}
	}
}

func (s *wafSteerer) publish(want []*pb.TenantWafPolicy, problems map[string]string, pending map[string]bool) {
	snap := &wafSteerSnapshot{policies: maps.Clone(s.policies), problems: problems, pending: pending}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.kernel != nil {
		s.last = snap
	}
}

// close removes the plumbing, after the programs that used it are detached. Not
// called for a stop that leaves them attached.
func (s *wafSteerer) close(ctx context.Context) {
	if !s.active {
		return
	}
	if err := errors.Join(s.writeSteerSet(&pb.WafSteerSet{HostArmed: s.cfg.HostArmed}), s.writeRefused(nil), s.cfg.Host.Remove(ctx)); err != nil {
		log.Printf("[waf] in-host: removing steering: %v", err)
	}
}
