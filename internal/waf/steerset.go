package waf

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/netip"
	"os"
	"time"

	"github.com/corazawaf/coraza/v3"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/footprintai/containarium/internal/wafpolicy"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// maxSteerFileBytes bounds the steer set file. It holds addresses and policies
// of the boxes on one host.
const maxSteerFileBytes = 4 << 20

// SteerSet says which destinations the proxy accepts and how each is inspected.
// It is not modified once installed with Server.SetSteerSet.
type SteerSet struct {
	byAddr map[netip.Addr]*tenant
}

type tenant struct {
	name string
	// mode is the effective mode: the policy's, capped by the host.
	mode pb.WafMode
	// failClosed refuses what cannot be inspected. Only a blocking tenant
	// refuses anything: detect never does.
	failClosed bool
	paranoia   uint32
	excluded   []uint32
	ports      map[uint16]bool
	// engine is nil when the mode is off or the rules failed to load.
	engine coraza.WAF
}

// NewSteerSet validates msg.
func NewSteerSet(msg *pb.WafSteerSet) (*SteerSet, error) {
	set := &SteerSet{byAddr: map[netip.Addr]*tenant{}}
	names := map[string]bool{}
	for i, st := range msg.GetTenants() {
		p, err := wafpolicy.Normalize(st.GetPolicy())
		if err != nil {
			return nil, fmt.Errorf("tenants[%d]: %w", i, err)
		}
		if names[p.GetTenant()] {
			return nil, fmt.Errorf("tenant %q is listed twice", p.GetTenant())
		}
		names[p.GetTenant()] = true
		mode := wafpolicy.EffectiveMode(p.GetMode(), msg.GetHostArmed())
		t := &tenant{
			name:       p.GetTenant(),
			mode:       mode,
			failClosed: mode == pb.WafMode_WAF_MODE_BLOCK && p.GetFailureMode() == pb.WafFailureMode_WAF_FAILURE_MODE_CLOSED,
			paranoia:   p.GetParanoiaLevel(),
			excluded:   p.GetExcludedRuleIds(),
			ports:      map[uint16]bool{},
		}
		for _, port := range p.GetIntraTenantPorts() {
			t.ports[uint16(port)] = true // #nosec G115 -- Normalize limits ports to 1-65535
		}
		for _, s := range st.GetAddresses() {
			a, err := netip.ParseAddr(s)
			if err != nil || !a.Is4() {
				return nil, fmt.Errorf("tenant %q: %q is not an IPv4 address", t.name, s)
			}
			if other, ok := set.byAddr[a]; ok && other != t {
				return nil, fmt.Errorf("address %s belongs to both %q and %q", a, other.name, t.name)
			}
			set.byAddr[a] = t
		}
	}
	return set, nil
}

// ParseSteerSet reads the protojson form of a WafSteerSet.
func ParseSteerSet(data []byte) (*SteerSet, error) {
	msg := &pb.WafSteerSet{}
	if err := protojson.Unmarshal(data, msg); err != nil {
		return nil, fmt.Errorf("steer set: %w", err)
	}
	return NewSteerSet(msg)
}

// lookup returns the tenant whose flagged destination dst is.
func (s *SteerSet) lookup(dst netip.AddrPort) (*tenant, bool) {
	if s == nil {
		return nil, false
	}
	t := s.byAddr[dst.Addr()]
	if t == nil || !t.ports[dst.Port()] {
		return nil, false
	}
	return t, true
}

// owner is the name of the tenant holding a, or "".
func (s *SteerSet) owner(a netip.Addr) string {
	if s == nil || s.byAddr[a] == nil {
		return ""
	}
	return s.byAddr[a].name
}

// WatchSteerFile installs the steer set in path, and again whenever the file's
// content changes, until ctx is done. A missing or invalid file leaves the last
// good set in place; before the first good one every connection is refused.
func (s *Server) WatchSteerFile(ctx context.Context, path string, interval time.Duration) {
	var last []byte
	lastProblem := ""
	problem := func(msg string) {
		if msg != lastProblem {
			log.Printf("[waf] steer set %q: %s", path, msg)
			lastProblem = msg
		}
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		data, err := readSteerFile(path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			problem("not there yet; keeping the current set")
		case err != nil:
			problem(err.Error())
		case last == nil || !bytes.Equal(data, last):
			last = data
			set, err := ParseSteerSet(data)
			if err != nil {
				problem("rejected, keeping the current set: " + err.Error())
				break
			}
			lastProblem = ""
			if err := s.SetSteerSet(set); err != nil {
				problem(err.Error())
			}
			log.Printf("[waf] steer set %q loaded: %d box addresses", path, len(set.byAddr))
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func readSteerFile(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- operator-chosen flag value
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxSteerFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxSteerFileBytes {
		return nil, fmt.Errorf("larger than %d bytes", maxSteerFileBytes)
	}
	return data, nil
}
