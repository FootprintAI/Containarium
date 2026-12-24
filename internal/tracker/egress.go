package tracker

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

// A connection's base URL is chosen by the tenant, but the daemon makes the
// request, from a network the tenant cannot otherwise reach. EgressPolicy
// limits those requests to public addresses, plus what the operator lists.

// EgressAllowEnv names the operator's allow-list: comma-separated hostnames,
// IP addresses or CIDRs of self-managed trackers on non-public addresses.
const EgressAllowEnv = "CONTAINARIUM_TRACKER_ALLOWED_HOSTS"

// ErrEgressRefused is returned for a destination the policy does not allow.
// Its text never carries the resolved address: that would let a tenant use
// the daemon to look up internal names.
var ErrEgressRefused = errors.New("tracker host is not a public address; an operator can allow it with " + EgressAllowEnv)

// EgressPolicy decides where tracker requests may go. The zero value allows
// public addresses only.
type EgressPolicy struct {
	hosts map[string]bool
	nets  []netip.Prefix
}

// nonPublic lists ranges netip's predicates do not cover.
var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // carrier-grade NAT, overlay VPNs
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"), // NAT64 embeds an IPv4 address
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2002::/16"), // 6to4 embeds an IPv4 address
	netip.MustParsePrefix("fec0::/10"),
}

// ParseEgressPolicy parses the value of EgressAllowEnv.
func ParseEgressPolicy(list string) (EgressPolicy, error) {
	p := EgressPolicy{hosts: map[string]bool{}}
	for _, e := range strings.Split(list, ",") {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" {
			continue
		}
		if a, err := netip.ParseAddr(e); err == nil {
			p.nets = append(p.nets, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
		} else if n, err := netip.ParsePrefix(e); err == nil {
			p.nets = append(p.nets, n.Masked())
		} else if strings.ContainsAny(e, "/: ") {
			return EgressPolicy{}, fmt.Errorf("%s: %q is not a hostname, IP address or CIDR", EgressAllowEnv, e)
		} else {
			p.hosts[strings.TrimSuffix(e, ".")] = true
		}
	}
	return p, nil
}

func (p EgressPolicy) allows(host string, addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	if p.hosts[strings.TrimSuffix(strings.ToLower(host), ".")] {
		return true
	}
	for _, n := range p.nets {
		if n.Contains(addr) {
			return true
		}
	}
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	for _, n := range nonPublic {
		if n.Contains(addr) {
			return false
		}
	}
	return true
}

// Resolve looks host up and returns its addresses, refusing the host if any
// of them is not allowed.
func (p EgressPolicy) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{a}
	} else {
		addrs, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			log.Printf("[tracker] resolve %q: %v", host, err)
			return nil, fmt.Errorf("cannot resolve tracker host %q", host)
		}
	}
	for _, a := range addrs {
		if !p.allows(host, a) {
			log.Printf("[tracker] refused egress to %q (%s)", host, a)
			return nil, ErrEgressRefused
		}
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("cannot resolve tracker host %q", host)
	}
	return addrs, nil
}

// Transport returns a RoundTripper that enforces p. A direct connection dials
// the address that was checked, so a name cannot resolve differently between
// the check and the dial. Behind an HTTP proxy the proxy does its own lookup,
// so only the check applies.
func (p EgressPolicy) Transport() http.RoundTripper {
	proxied := http.DefaultTransport.(*http.Transport).Clone()
	direct := proxied.Clone()
	direct.Proxy = nil
	dialer := &net.Dialer{}
	direct.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		addrs, err := p.Resolve(ctx, host)
		if err != nil {
			return nil, err
		}
		var conn net.Conn
		for _, a := range addrs {
			if conn, err = dialer.DialContext(ctx, network, net.JoinHostPort(a.String(), port)); err == nil {
				break
			}
		}
		return conn, err
	}
	return &egressTransport{policy: p, direct: direct, proxied: proxied}
}

type egressTransport struct {
	policy          EgressPolicy
	direct, proxied *http.Transport
}

func (t *egressTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	proxy, err := http.ProxyFromEnvironment(req)
	if err != nil {
		return nil, err
	}
	if proxy == nil {
		return t.direct.RoundTrip(req)
	}
	if _, err := t.policy.Resolve(req.Context(), req.URL.Hostname()); err != nil {
		return nil, err
	}
	return t.proxied.RoundTrip(req)
}

// ValidateBaseURL accepts an empty base URL or a plain http(s) one. A query
// or fragment would swallow the API path appended to it, letting the caller
// choose the whole path.
func ValidateBaseURL(raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
		u.User != nil || strings.ContainsAny(raw, "?# \t\r\n") {
		return errors.New("base_url must be an http(s) URL with a host and no credentials, query or fragment")
	}
	return nil
}
