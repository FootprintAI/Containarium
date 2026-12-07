package waf

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"

	"github.com/footprintai/containarium/internal/waf/crs"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// BodyLimit is how much of a request body is inspected. The rest is passed on,
// or the request rejected, per the tenant's failure mode.
const BodyLimit = 128 << 10

// Audit actions of an Event.
const (
	ActionBlock  = "network_policy.waf_block"
	ActionDetect = "network_policy.waf_detect"
)

// Event is one request the rules rejected, or would have. It never carries
// anything taken from the request.
type Event struct {
	Action      string `json:"event"`
	Tenant      string `json:"tenant"`
	Destination string `json:"destination"`
	RuleIDs     []int  `json:"rule_ids"`
	// Status is the response sent; 0 for a detection.
	Status int `json:"status,omitempty"`
}

// JSON is the event as one log line.
func (e Event) JSON() string {
	b, _ := json.Marshal(e) // strings and ints cannot fail
	return string(b)
}

// truncatedHeader and grpcHeader mark a transaction for the rules only. They are
// never forwarded, and a client's own copy is not shown to the rules.
const (
	truncatedHeader = "X-Containarium-Body-Truncated"
	grpcHeader      = "X-Containarium-Grpc"
)

// markerRules act on those marks, and are loaded ahead of the CRS so they run
// before the rules they remove. A cut-off body would be reported as malformed by
// every parser, so the recommended parse checks are dropped for it. A gRPC
// request's body is not looked at, and its content type, which the CRS does not
// list, is not held against it (920420).
var markerRules = fmt.Sprintf(
	"SecRule REQUEST_HEADERS:%s \"@streq 1\" \"id:100001,phase:1,pass,t:none,nolog,ctl:ruleRemoveById=200002,ctl:ruleRemoveById=200003,ctl:ruleRemoveById=200004\"\n"+
		"SecRule REQUEST_HEADERS:%s \"@streq 1\" \"id:100002,phase:1,pass,t:none,nolog,ctl:ruleRemoveById=920420,ctl:requestBodyAccess=Off\"\n",
	truncatedHeader, grpcHeader)

// inHostDirectives are loaded after the shared CRS configuration: request bodies
// up to BodyLimit, held in memory; no response bodies; no Coraza audit log,
// which would write headers and bodies to disk.
var inHostDirectives = fmt.Sprintf(`
SecRequestBodyAccess On
SecRequestBodyLimit %[1]d
SecRequestBodyInMemoryLimit %[1]d
SecRequestBodyLimitAction ProcessPartial
SecResponseBodyAccess Off
SecAuditEngine Off
`, BodyLimit)

// engineCache shares one engine between tenants with the same settings.
type engineCache struct {
	mu      sync.Mutex
	engines map[string]coraza.WAF
}

// load sets the engine of every inspected tenant in set, and forgets engines no
// tenant uses any more.
func (c *engineCache) load(set *SteerSet) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	used := map[string]coraza.WAF{}
	var failed error
	for _, t := range set.byAddr {
		if t.mode == pb.WafMode_WAF_MODE_OFF {
			continue
		}
		o := crs.Options{Enforce: t.mode == pb.WafMode_WAF_MODE_BLOCK, ParanoiaLevel: t.paranoia, ExcludedRuleIDs: t.excluded, Before: markerRules}
		directives := crs.Directives(o) + inHostDirectives
		engine := used[directives]
		if engine == nil {
			engine = c.engines[directives]
		}
		if engine == nil {
			var err error
			engine, err = coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(coreruleset.FS).WithDirectives(directives))
			if err != nil {
				failed = fmt.Errorf("load rules for tenant %q: %w", t.name, err)
				continue
			}
		}
		used[directives] = engine
		t.engine = engine
	}
	c.engines = used
	return failed
}

// verdict is what the rules made of one request.
type verdict struct {
	// interruption is set when the request must be rejected.
	interruption *types.Interruption
	// matched says the rules would reject it, whether or not the engine does.
	matched bool
	ruleIDs []int
}

// inspected is what of a request's body the rules get to see.
type inspected struct {
	// body is the inspectable prefix; empty when there is none to look at.
	body      []byte
	truncated bool
	grpc      bool
}

// evaluate runs the request phases over r. Response phases are not run.
func evaluate(engine coraza.WAF, r *http.Request, in inspected, src, dst netip.AddrPort) (verdict, error) {
	tx := engine.NewTransaction()
	defer func() {
		tx.ProcessLogging()
		_ = tx.Close()
	}()
	if tx.IsRuleEngineOff() {
		return verdict{}, nil
	}
	tx.ProcessConnection(src.Addr().String(), int(src.Port()), dst.Addr().String(), int(dst.Port()))
	tx.ProcessURI(r.RequestURI, r.Method, r.Proto)
	for name, values := range r.Header {
		if strings.EqualFold(name, truncatedHeader) || strings.EqualFold(name, grpcHeader) {
			continue
		}
		for _, v := range values {
			tx.AddRequestHeader(name, v)
		}
	}
	if in.truncated {
		tx.AddRequestHeader(truncatedHeader, "1")
	}
	if in.grpc {
		tx.AddRequestHeader(grpcHeader, "1")
	}
	// Go moves these two out of r.Header.
	if r.Host != "" {
		tx.AddRequestHeader("Host", r.Host)
		tx.SetServerName(r.Host)
	}
	for _, te := range r.TransferEncoding {
		tx.AddRequestHeader("Transfer-Encoding", te)
	}

	it := tx.ProcessRequestHeaders()
	if it == nil && len(in.body) > 0 && tx.IsRequestBodyAccessible() {
		var err error
		if it, _, err = tx.ReadRequestBodyFrom(bytes.NewReader(in.body)); err != nil && err != io.EOF {
			return verdict{}, fmt.Errorf("buffer request body: %w", err)
		}
	}
	if it == nil {
		var err error
		if it, err = tx.ProcessRequestBody(); err != nil {
			return verdict{}, fmt.Errorf("inspect request: %w", err)
		}
	}
	if it == nil {
		it = tx.Interruption()
	}

	v := verdict{interruption: it, matched: it != nil}
	for _, m := range tx.MatchedRules() {
		id := m.Rule().ID()
		switch {
		case id == 949110 || id == 949111: // the CRS anomaly score reached the threshold
			v.matched = true
		case id >= 200002 && id <= 200005: // recommended rules: unusable body, rejected outright
			v.matched = true
		case id >= 911000 && id < 949000 && m.Message() != "": // CRS request rules
		default:
			continue
		}
		v.ruleIDs = append(v.ruleIDs, id)
	}
	slices.Sort(v.ruleIDs)
	v.ruleIDs = slices.Compact(v.ruleIDs)
	return v, nil
}

// isGRPC reports a request whose only content type is a gRPC one.
func isGRPC(h http.Header) bool {
	values := h.Values("Content-Type")
	if len(values) != 1 {
		return false
	}
	mt, _, err := mime.ParseMediaType(values[0])
	if err != nil {
		return false
	}
	rest, ok := strings.CutPrefix(mt, "application/grpc")
	return ok && (rest == "" || rest[0] == '+' || strings.HasPrefix(rest, "-web"))
}
