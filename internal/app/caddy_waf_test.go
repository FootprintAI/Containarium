package app

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCaddyWAFHandler_JSON(t *testing.T) {
	h := CaddyWAFHandler{Handler: "waf", Directives: "SecRuleEngine On"}
	if h.HandlerName() != "waf" {
		t.Fatalf("HandlerName = %q, want waf", h.HandlerName())
	}
	b, err := json.Marshal(h)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	got := string(b)
	if !strings.Contains(got, `"handler":"waf"`) || !strings.Contains(got, `"directives":"SecRuleEngine On"`) {
		t.Fatalf("WAF handler JSON wrong: %s", got)
	}
}

func TestDefaultWAFDirectives(t *testing.T) {
	on := DefaultWAFDirectives(true)
	if !strings.Contains(on, "SecRuleEngine On") {
		t.Errorf("enforce should set SecRuleEngine On: %q", on)
	}
	off := DefaultWAFDirectives(false)
	if !strings.Contains(off, "SecRuleEngine DetectionOnly") {
		t.Errorf("non-enforce should set DetectionOnly: %q", off)
	}
	// Both load the CRS.
	for _, d := range []string{on, off} {
		if !strings.Contains(d, "@owasp_crs") || !strings.Contains(d, "@coraza.conf-recommended") {
			t.Errorf("directives should include the CRS + coraza baseline: %q", d)
		}
	}
}

func TestPrependWAF(t *testing.T) {
	rp := CaddyReverseProxyHandler{Handler: "reverse_proxy"}
	base := []CaddyHandler{rp}

	// Disabled → unchanged slice (byte-identical routes when WAF is off).
	if got := PrependWAF(base, false, "x"); len(got) != 1 || got[0].HandlerName() != "reverse_proxy" {
		t.Fatalf("disabled PrependWAF changed the chain: %+v", got)
	}

	// Enabled → WAF first, then reverse_proxy (inspect before forward).
	got := PrependWAF(base, true, "SecRuleEngine On")
	if len(got) != 2 || got[0].HandlerName() != "waf" || got[1].HandlerName() != "reverse_proxy" {
		t.Fatalf("enabled PrependWAF order wrong: %+v", got)
	}
	if w, ok := got[0].(CaddyWAFHandler); !ok || w.Directives != "SecRuleEngine On" {
		t.Fatalf("WAF handler not carrying directives: %+v", got[0])
	}
}

// TestAddRoute_WAFDisabledByteIdentical guards that with WAF off, a programmed
// route's JSON is exactly what it was before this change — i.e. the []CaddyHandler
// switch is invisible to live ingress.
func TestAddRoute_WAFDisabledByteIdentical(t *testing.T) {
	handler := CaddyReverseProxyHandler{
		Handler:   "reverse_proxy",
		Upstreams: []CaddyUpstreamTyped{{Dial: "10.0.0.5:8080"}},
	}
	// WAF off → single reverse_proxy handler.
	route := caddyRouteJSON{
		ID:     "alice",
		Match:  []CaddyMatchTyped{{Host: []string{"alice.example.com"}}},
		Handle: PrependWAF([]CaddyHandler{handler}, false, ""),
	}
	b, _ := json.Marshal(route)
	got := string(b)
	if strings.Contains(got, `"waf"`) {
		t.Fatalf("WAF-disabled route should carry no waf handler: %s", got)
	}
	if !strings.Contains(got, `"handler":"reverse_proxy"`) || !strings.Contains(got, `10.0.0.5:8080`) {
		t.Fatalf("reverse_proxy route malformed: %s", got)
	}

	// WAF on → waf handler appears before reverse_proxy.
	route.Handle = PrependWAF([]CaddyHandler{handler}, true, DefaultWAFDirectives(true))
	b2, _ := json.Marshal(route)
	got2 := string(b2)
	wafIdx := strings.Index(got2, `"handler":"waf"`)
	rpIdx := strings.Index(got2, `"handler":"reverse_proxy"`)
	if wafIdx < 0 || rpIdx < 0 || wafIdx > rpIdx {
		t.Fatalf("WAF handler should precede reverse_proxy in JSON: %s", got2)
	}
}

func TestProxyManager_OfferWAF(t *testing.T) {
	pm := NewProxyManager("http://127.0.0.1:2019", "example.com")
	if pm.WAFOffered() {
		t.Fatal("WAF should not be offered by default")
	}
	if !pm.OfferWAF().WAFOffered() {
		t.Fatal("OfferWAF should offer it")
	}
}

// The directives Include "@..." paths, which coraza-caddy resolves only against
// the rule set it embeds, and it mounts that only with load_owasp_crs.
func TestPrependWAF_LoadsEmbeddedCRS(t *testing.T) {
	got := PrependWAF(nil, true, DefaultWAFDirectives(true))
	b, err := json.Marshal(got[0])
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(b), `"load_owasp_crs":true`) {
		t.Fatalf("WAF handler does not load the embedded CRS: %s", b)
	}
}

// The CRS defaults reject PUT, PATCH and DELETE. The directives widen the
// methods through the CRS setup variable, which only takes effect when set before
// the rules are included. Content types stay at the CRS default: gRPC routes get
// no handler, and an HTTP route cannot carry native gRPC.
func TestDefaultWAFDirectives_AllowsRESTMethodsOnly(t *testing.T) {
	for _, enforce := range []bool{true, false} {
		d := DefaultWAFDirectives(enforce)
		rules := strings.Index(d, "Include @owasp_crs/")
		for _, want := range []string{"id:900200,", "setvar:'tx.allowed_methods=GET HEAD POST OPTIONS PUT PATCH DELETE'"} {
			if i := strings.Index(d, want); i < 0 || i > rules {
				t.Errorf("enforce=%v: %q is not set before the CRS rules", enforce, want)
			}
		}
		// The one rule replaced is 200002, which would otherwise reject every
		// JSON body cut at the inspection limit (TestIngressWAFDirectives).
		if n := strings.Count(d, "SecRuleRemove"); n != 1 || !strings.Contains(d, "SecRuleRemoveById 200002\n") {
			t.Errorf("enforce=%v: rules removed besides 200002", enforce)
		}
		for _, unwanted := range []string{"allowed_request_content_type", "grpc", "SecRuleUpdate", "ctl:ruleRemove"} {
			if strings.Contains(d, unwanted) {
				t.Errorf("enforce=%v: directives contain %q", enforce, unwanted)
			}
		}
	}
}
