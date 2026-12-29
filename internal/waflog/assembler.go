// Package waflog reads the ingress WAF's matches out of the ingress Caddy's log
// (#662 S5). coraza-caddy writes one line per matched rule and one when it
// interrupts a request; an Assembler turns the lines of a request into one
// Match. It keeps nothing else of the request: no URI, header, body or client
// address.
package waflog

import (
	"container/list"
	"encoding/json"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/footprintai/containarium/internal/waf/vpatch"
)

// MarkerRuleID is the rule MarkerDirective defines.
const MarkerRuleID = 100010

// MarkerDirective names the virtual host of a request that matched something and
// was not interrupted: a detection, or a score under the threshold. Rule lines
// carry no host and say nothing about being the last. It goes after the rules,
// so that it runs once phase 2 has scored the request.
//
// SERVER_NAME is what the request was routed on. The Host request header is not:
// on HTTP/2 a client can send a regular "host" field beside the authority, and
// it expands first.
const MarkerDirective = `SecRule HIGHEST_SEVERITY "@le 7" "id:100010,phase:2,pass,t:none,log,noauditlog,msg:'containarium-waf-match',logdata:'%{SERVER_NAME}'"`

// Match is one request the rules rejected, or would have.
type Match struct {
	Host    string
	RuleIDs []int
	Blocked bool
	// VirtualPatch says a virtual patch rule matched, not the tenant's WAF.
	VirtualPatch bool
}

const (
	wafLogger    = "http.handlers.waf"
	violationMsg = "WAF rule violation detected"
	// maxPending bounds the requests held while their last line is missing.
	maxPending = 4096
	maxHostLen = 253
)

// caddyLine is what is read of a Caddy JSON log line.
type caddyLine struct {
	Logger   string `json:"logger"`
	Msg      string `json:"msg"`
	Hostname string `json:"hostname"`
	UniqueID string `json:"unique_id"`
}

// quoted is a string as %q writes it. A quote inside one is escaped, so request
// data cannot close it and write the fields that follow.
const quoted = `"(?:[^"\\]|\\.)*"`

var (
	ruleDetails = regexp.MustCompile(`\[file ` + quoted + `\] \[line "\d+"\] \[id "(\d+)"\] \[rev ` + quoted +
		`\] \[msg (` + quoted + `)\] \[data (` + quoted + `)\]`)
	uniqueID = regexp.MustCompile(`\[unique_id "([A-Za-z0-9._-]+)"\]`)
)

type request struct {
	tx    string
	rules []int
	age   int
	from  string // where reading again finds its first line
}

// Assembler collects the lines of each request. It is not safe for concurrent
// use.
type Assembler struct {
	pending map[string]*list.Element // of *request
	order   *list.List               // oldest first
	from    string
	dropped int
}

// NewAssembler returns an empty Assembler.
func NewAssembler() *Assembler {
	return &Assembler{pending: map[string]*list.Element{}, order: list.New()}
}

// From sets the read position that the lines added from now on follow.
func (a *Assembler) From(position string) { a.from = position }

// Add takes one log line and returns the request it completes, if any.
func (a *Assembler) Add(line string) (Match, bool) {
	var l caddyLine
	if json.Unmarshal([]byte(line), &l) != nil || l.Logger != wafLogger {
		return Match{}, false
	}
	if l.Msg == violationMsg {
		return newMatch(l.Hostname, a.take(l.UniqueID), true), true
	}
	if !strings.HasPrefix(l.Msg, "[client ") {
		return Match{}, false
	}
	// The rule's message comes first and is not quoted; the genuine fields are
	// the last ones.
	all := ruleDetails.FindAllStringSubmatchIndex(l.Msg, -1)
	if all == nil {
		return Match{}, false
	}
	at := all[len(all)-1]
	tx := uniqueID.FindStringSubmatch(l.Msg[at[1]:])
	id, err := strconv.Atoi(l.Msg[at[2]:at[3]])
	if tx == nil || err != nil {
		return Match{}, false
	}
	if id == MarkerRuleID {
		rules := a.take(tx[1])
		host, err := strconv.Unquote(l.Msg[at[6]:at[7]])
		if err != nil || !slices.ContainsFunc(rules, rejects) {
			return Match{}, false
		}
		return newMatch(host, rules, false), true
	}
	msg, err := strconv.Unquote(l.Msg[at[4]:at[5]])
	if err == nil && (rejects(id) || (id >= 911000 && id < 949000 && msg != "")) {
		a.add(tx[1], id)
	}
	return Match{}, false
}

// newMatch is a finished request's match. The patch handler and the tenant's
// WAF are engines of their own, each with its own id for the request, so the
// rules of one match are never of both.
func newMatch(host string, rules []int, blocked bool) Match {
	return Match{Host: normalizeHost(host), RuleIDs: rules, Blocked: blocked,
		VirtualPatch: slices.ContainsFunc(rules, vpatch.IsRule)}
}

// Pending is how many requests are waiting for their last line.
func (a *Assembler) Pending() int { return len(a.pending) }

// Oldest is the From position of the longest-waiting request; false when none
// is waiting.
func (a *Assembler) Oldest() (string, bool) {
	e := a.order.Front()
	if e == nil {
		return "", false
	}
	return e.Value.(*request).from, true
}

// TakeDropped is how many waiting requests were given up since the last call to
// make room for newer ones.
func (a *Assembler) TakeDropped() int {
	n := a.dropped
	a.dropped = 0
	return n
}

// Expire forgets the requests that were already pending at the previous call.
func (a *Assembler) Expire() {
	for e := a.order.Front(); e != nil; {
		next := e.Next()
		if r := e.Value.(*request); r.age > 0 {
			a.remove(e)
		} else {
			r.age++
		}
		e = next
	}
}

func (a *Assembler) add(tx string, rule int) {
	e := a.pending[tx]
	if e == nil {
		// The oldest makes room: a request's lines are written together, so one
		// that has waited longest is the least likely to be finished.
		if len(a.pending) >= maxPending {
			a.remove(a.order.Front())
			a.dropped++
		}
		e = a.order.PushBack(&request{tx: tx, from: a.from})
		a.pending[tx] = e
	}
	if r := e.Value.(*request); !slices.Contains(r.rules, rule) {
		r.rules = append(r.rules, rule)
	}
}

func (a *Assembler) take(tx string) []int {
	e := a.pending[tx]
	if e == nil {
		return nil
	}
	rules := a.remove(e).rules
	slices.Sort(rules)
	return rules
}

func (a *Assembler) remove(e *list.Element) *request {
	r := a.order.Remove(e).(*request)
	delete(a.pending, r.tx)
	return r
}

// rejects reports a rule whose match means the request is rejected: the CRS
// anomaly score reaching the threshold, a recommended unusable-body rule, or a
// virtual patch rule.
func rejects(id int) bool {
	return vpatch.IsRule(id) || id == 949110 || id == 949111 || (id >= 200002 && id <= 200005)
}

// normalizeHost is the Host header as a route names it.
func normalizeHost(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(host)
	return host[:min(len(host), maxHostLen)]
}
