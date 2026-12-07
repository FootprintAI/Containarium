package waf

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func itoa(i int) string { return strconv.Itoa(i) }

func asNetError(err error, target *net.Error) bool { return errors.As(err, target) }

// The slice's definition of done: the old head sniffer saw only the first
// request of a connection.
func TestEveryKeepAliveRequestIsInspected(t *testing.T) {
	h, rec := startHTTP(t)
	c := h.dial()
	for i, step := range []struct {
		attack bool
		want   int
	}{{false, 200}, {true, 403}, {false, 200}, {true, 403}, {false, 200}} {
		var extra []string
		if step.attack {
			extra = []string{"X-Api-Version: " + log4shell}
		}
		if got, _ := c.do("GET", "/r"+itoa(i), "", "", extra...); got != step.want {
			t.Fatalf("request %d on the same connection: status %d, want %d", i, got, step.want)
		}
	}
	var uris []string
	for _, r := range rec.all() {
		uris = append(uris, r.uri)
	}
	if want := []string{"/r0", "/r2", "/r4"}; !slices.Equal(uris, want) {
		t.Fatalf("server received %v, want %v", uris, want)
	}
	s := h.proxy.Stats()
	if s.Requests != 5 || s.Inspected != 5 || s.Blocked != 2 {
		t.Fatalf("stats = %+v, want 5 requests, 5 inspected, 2 blocked", s)
	}
}

func TestPipelinedRequestsAreEachInspected(t *testing.T) {
	h, rec := startHTTP(t)
	c := h.dial()
	c.write(request("GET", "/a", "", "") + request("GET", "/b", "", "", "X-Api-Version: "+log4shell) + request("GET", "/c", "", ""))
	for i, want := range []int{200, 403, 200} {
		if got, _ := c.response(); got != want {
			t.Fatalf("pipelined response %d: status %d, want %d", i, got, want)
		}
	}
	if n := len(rec.all()); n != 2 {
		t.Fatalf("server received %d requests, want 2", n)
	}
}

// What the in-kernel tiers cannot see: a signature split across writes.
func TestSplitHeaderIsBlocked(t *testing.T) {
	h, rec := startHTTP(t)
	c := h.dial()
	req := request("GET", "/split", "", "", "X-Api-Version: "+log4shell)
	i := strings.Index(req, "${jn") + 4
	c.write(req[:i])
	time.Sleep(50 * time.Millisecond)
	c.write(req[i:])
	if got, _ := c.response(); got != 403 {
		t.Fatalf("status %d, want 403", got)
	}
	if got := rec.all(); len(got) != 0 {
		t.Fatalf("server received %v", got)
	}
}

// A client that connects and stays quiet past the peek deadline is still HTTP
// when it speaks: delaying must not buy a way around the rules.
func TestDelayedRequestIsStillInspected(t *testing.T) {
	h, rec := startHTTP(t)
	c := h.dial()
	time.Sleep(3 * h.proxy.PeekTimeout)
	if got, _ := c.do("GET", "/late", "", "", "X-Api-Version: "+log4shell); got != 403 {
		t.Fatalf("status %d, want 403", got)
	}
	if got := rec.all(); len(got) != 0 {
		t.Fatalf("server received %v", got)
	}
}

func TestRequestLineSentSlowlyIsStillInspected(t *testing.T) {
	for _, method := range []string{"GET", "PROPFIND", "BREW"} {
		t.Run(method, func(t *testing.T) {
			h, rec := startHTTP(t)
			c := h.dial()
			req := request(method, "/slow", "", "", "X-Api-Version: "+log4shell)
			c.write(req[:2])
			time.Sleep(3 * h.proxy.PeekTimeout)
			c.write(req[2:])
			if got, _ := c.response(); got != 403 {
				t.Fatalf("status %d, want 403", got)
			}
			if got := rec.all(); len(got) != 0 {
				t.Fatalf("server received %v", got)
			}
		})
	}
}

func TestOrdinaryRESTTrafficPasses(t *testing.T) {
	h, rec := startHTTP(t)
	c := h.dial()
	for _, m := range []string{"PUT", "PATCH", "DELETE", "POST"} {
		if got, _ := c.do(m, "/items/1", "application/json", `{"name":"a"}`); got != 200 {
			t.Fatalf("%s: status %d, want 200", m, got)
		}
	}
	if got, _ := c.do("DELETE", "/items/1", "", ""); got != 200 {
		t.Fatalf("bodyless DELETE: status %d", got)
	}
	if n := len(rec.all()); n != 5 {
		t.Fatalf("server received %d requests, want 5", n)
	}
	if ev := h.events.all(); len(ev) != 0 {
		t.Fatalf("ordinary traffic produced events: %+v", ev)
	}
}

// Box-to-box traffic addresses the peer by IP, which the CRS scores (920350).
// That alone must neither block nor be reported.
func TestHostByIPAddressIsNeitherBlockedNorReported(t *testing.T) {
	h, _ := startHTTP(t)
	c := h.dial()
	c.write("GET / HTTP/1.1\r\nHost: " + h.dst.String() + "\r\nAccept: */*\r\n\r\n")
	if got, _ := c.response(); got != 200 {
		t.Fatalf("status %d, want 200", got)
	}
	if ev := h.events.all(); len(ev) != 0 {
		t.Fatalf("events: %+v", ev)
	}
}

func TestBlockEventNamesRuleAndNothingFromTheRequest(t *testing.T) {
	h, _ := startHTTP(t)
	h.dial().do("POST", "/secret-path?token=hunter2", "application/json", `{"q":"`+log4shell+`"}`)
	events := h.events.all()
	if len(events) != 1 {
		t.Fatalf("events = %+v, want one", events)
	}
	e := events[0]
	if e.Action != ActionBlock || e.Tenant != "tenant-a" || e.Destination != h.dst.String() || e.Status != 403 {
		t.Fatalf("event = %+v", e)
	}
	if !slices.Contains(e.RuleIDs, 944150) {
		t.Fatalf("rule ids %v do not name the Log4Shell rule 944150", e.RuleIDs)
	}
	line := e.JSON()
	for _, leaked := range []string{"jndi", "hunter2", "secret-path", "attacker"} {
		if strings.Contains(line, leaked) {
			t.Fatalf("event carries request content %q: %s", leaked, line)
		}
	}
}

func TestDetectRecordsAndPasses(t *testing.T) {
	for name, opt := range map[string]policyOpt{"detect mode": detect, "block mode on an unarmed host": unarmed} {
		t.Run(name, func(t *testing.T) {
			h, rec := startHTTP(t, opt)
			if got, _ := h.dial().do("GET", "/", "", "", "X-Api-Version: "+log4shell); got != 200 {
				t.Fatalf("status %d, want 200", got)
			}
			if len(rec.all()) != 1 {
				t.Fatalf("server received %d requests, want 1", len(rec.all()))
			}
			ev := h.events.all()
			if len(ev) != 1 || ev[0].Action != ActionDetect || !slices.Contains(ev[0].RuleIDs, 944150) {
				t.Fatalf("events = %+v, want one detect naming 944150", ev)
			}
			if h.proxy.Stats().Detected != 1 {
				t.Fatalf("stats = %+v", h.proxy.Stats())
			}
		})
	}
}

// The control for every blocking test: with the WAF off the attack arrives.
func TestModeOffForwardsUninspected(t *testing.T) {
	h, rec := startHTTP(t, off)
	if got, _ := h.dial().do("GET", "/", "", "", "X-Api-Version: "+log4shell); got != 200 {
		t.Fatalf("status %d, want 200", got)
	}
	if len(rec.all()) != 1 || rec.all()[0].header.Get("X-Api-Version") != log4shell {
		t.Fatalf("server received %+v", rec.all())
	}
	if s := h.proxy.Stats(); s.Inspected != 0 || s.PolicyOff != 1 {
		t.Fatalf("stats = %+v", s)
	}
}

func TestExcludedRuleIsNotEvaluated(t *testing.T) {
	h, _ := startHTTP(t, func(s *pb.WafSteerSet) {
		s.Tenants[0].Policy.ExcludedRuleIds = []uint32{944100, 944110, 944120, 944130, 944140, 944150, 944151, 932130, 932125}
	})
	if got, _ := h.dial().do("GET", "/", "", "", "X-Api-Version: "+log4shell); got != 200 {
		t.Fatalf("status %d, want 200 with the matching rules excluded (events %+v)", got, h.events.all())
	}
}

func TestForwardedRequestKeepsHostAndAddsClientAddress(t *testing.T) {
	h, rec := startHTTP(t)
	h.dial().do("GET", "/a%2Fb?x=1&y=%zz", "", "", "X-Forwarded-For: 192.0.2.7", "X-Forwarded-Proto: https")
	got := rec.all()
	if len(got) != 1 {
		t.Fatalf("server received %d requests", len(got))
	}
	r := got[0]
	if r.host != "app.example.com" || r.uri != "/a%2Fb?x=1&y=%zz" {
		t.Errorf("host %q uri %q were rewritten", r.host, r.uri)
	}
	if xff := r.header.Get("X-Forwarded-For"); xff != "192.0.2.7, 127.0.0.1" {
		t.Errorf("X-Forwarded-For = %q", xff)
	}
	if p := r.header.Get("X-Forwarded-Proto"); p != "https" {
		t.Errorf("X-Forwarded-Proto = %q, want the client's own", p)
	}
	if ae := r.header.Get("Accept-Encoding"); ae != "" {
		t.Errorf("proxy added Accept-Encoding %q", ae)
	}
}

func TestResponseBodyIsNotInspectedAndStreams(t *testing.T) {
	release := make(chan struct{})
	dst := serveHTTP(t, &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "You have an error in your SQL syntax; /etc/passwd root:x:0:0:\n")
		w.(http.Flusher).Flush()
		<-release
	})})
	h := startProxy(t, dst)
	c := h.dial()
	c.write(request("GET", "/", "", ""))
	resp, err := http.ReadResponse(c.br, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Deferred calls run last-in first: release the server, then close.
	defer func() { _ = resp.Body.Close() }()
	defer close(release)
	buf := make([]byte, 16)
	if _, err := io.ReadFull(resp.Body, buf); err != nil || resp.StatusCode != 200 {
		t.Fatalf("status %d, first bytes %q: %v", resp.StatusCode, buf, err)
	}
}

func TestConnectionsOutsideTheSteerSetAreRefused(t *testing.T) {
	rec := &recorder{}
	dst := serveHTTP(t, &http.Server{Handler: rec, ReadHeaderTimeout: time.Second})
	for name, mutate := range map[string]policyOpt{
		"port not flagged": func(s *pb.WafSteerSet) {
			s.Tenants[0].Policy.IntraTenantPorts = []uint32{uint32(dst.Port()%65535) + 1}
		},
		"destination not a box": func(s *pb.WafSteerSet) { s.Tenants[0].Addresses = []string{"192.0.2.1"} },
		"empty set":             func(s *pb.WafSteerSet) { s.Tenants = nil },
	} {
		t.Run(name, func(t *testing.T) {
			h := startProxy(t, dst)
			if err := h.proxy.SetSteerSet(steerSet(t, dst, mutate)); err != nil {
				t.Fatal(err)
			}
			if !h.dial().closedByPeer() {
				t.Fatal("connection was not refused")
			}
			eventually(t, "refusal counted", func() bool { return h.proxy.Stats().Refused == 1 })
			if len(rec.all()) != 0 {
				t.Fatalf("server received %+v", rec.all())
			}
		})
	}
}

// The proxy connects from the host, which tenant isolation admits, so a source
// outside the destination's tenant must not get through it.
func TestSourceOfAnotherTenantIsRefused(t *testing.T) {
	// The only box is 192.0.2.10; the client connects from loopback.
	h := startProxy(t, netip.AddrPortFrom(netip.MustParseAddr("192.0.2.10"), 8080))
	if !h.dial().closedByPeer() {
		t.Fatal("connection from outside the tenant was not refused")
	}
	eventually(t, "refusal counted", func() bool { return h.proxy.Stats().Refused == 1 })
}

func TestPolicyChangeAppliesToAnOpenConnection(t *testing.T) {
	h, _ := startHTTP(t, detect)
	c := h.dial()
	if got, _ := c.do("GET", "/", "", "", "X-Api-Version: "+log4shell); got != 200 {
		t.Fatalf("detect: status %d", got)
	}
	if err := h.proxy.SetSteerSet(steerSet(t, h.dst)); err != nil {
		t.Fatal(err)
	}
	if got, _ := c.do("GET", "/", "", "", "X-Api-Version: "+log4shell); got != 403 {
		t.Fatalf("after arming block: status %d, want 403", got)
	}
	// Opting out must not reset the established connection.
	if err := h.proxy.SetSteerSet(steerSet(t, h.dst, func(s *pb.WafSteerSet) { s.Tenants = nil })); err != nil {
		t.Fatal(err)
	}
	if got, _ := c.do("GET", "/", "", "", "X-Api-Version: "+log4shell); got != 200 {
		t.Fatalf("after opt-out: status %d, want 200", got)
	}
}

// A tenant that is still opted in no longer lists the destination: the box is
// gone, or the daemon withdrew steering because it could not tell whose the
// address is now. An open connection must not be forwarded there (#4093).
func TestOpenConnectionIsRefusedOnceItsDestinationIsUnlisted(t *testing.T) {
	h, rec := startHTTP(t)
	c := h.dial()
	if got, _ := c.do("GET", "/", "", ""); got != 200 {
		t.Fatalf("listed: status %d", got)
	}
	if err := h.proxy.SetSteerSet(steerSet(t, h.dst, func(s *pb.WafSteerSet) { s.Tenants[0].Addresses = nil })); err != nil {
		t.Fatal(err)
	}
	if got, _ := c.do("GET", "/again", "", ""); got != 403 {
		t.Fatalf("unlisted: status %d, want 403", got)
	}
	if n := len(rec.all()); n != 1 {
		t.Fatalf("the server received %d requests, want 1", n)
	}
}

func TestSteerSetRejectsInvalidInput(t *testing.T) {
	for name, data := range map[string]string{
		"not json":      `{`,
		"unknown field": `{"nope":1}`,
		"no policy":     `{"tenants":[{"addresses":["192.0.2.1"]}]}`,
		"no mode":       `{"tenants":[{"policy":{"tenant":"a"},"addresses":["192.0.2.1"]}]}`,
		"bad address":   `{"tenants":[{"policy":{"tenant":"a","mode":"WAF_MODE_BLOCK"},"addresses":["box"]}]}`,
		"IPv6 address":  `{"tenants":[{"policy":{"tenant":"a","mode":"WAF_MODE_BLOCK"},"addresses":["2001:db8::1"]}]}`,
		"address shared by two tenants": `{"tenants":[{"policy":{"tenant":"a","mode":"WAF_MODE_BLOCK"},"addresses":["192.0.2.1"]},` +
			`{"policy":{"tenant":"b","mode":"WAF_MODE_BLOCK"},"addresses":["192.0.2.1"]}]}`,
	} {
		if _, err := ParseSteerSet([]byte(data)); err == nil {
			t.Errorf("%s: accepted %s", name, data)
		}
	}
	if _, err := ParseSteerSet([]byte(`{"hostArmed":true,"tenants":[{"policy":{"tenant":"a","mode":"WAF_MODE_BLOCK","intraTenantPorts":[80]},"addresses":["192.0.2.1"]}]}`)); err != nil {
		t.Errorf("valid set rejected: %v", err)
	}
}
