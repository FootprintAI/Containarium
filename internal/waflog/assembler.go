// Package waflog reads the ingress WAF's matches out of the ingress Caddy's log
// (#662 S5). coraza-caddy writes one line per matched rule and one when it
// interrupts a request; an Assembler turns the lines of a request into one
// Match. It keeps nothing else of the request: no URI, header, body or client
// address.
package waflog

import (
	"encoding/json"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// MarkerRuleID is the rule MarkerDirective defines.
const MarkerRuleID = 100010

// MarkerDirective names the virtual host of a request that matched something and
// was not interrupted: a detection, or a score under the threshold. Rule lines
// carry no host and say nothing about being the last. It goes after the rules,
// so that it runs once phase 2 has scored the request.
const MarkerDirective = `SecRule HIGHEST_SEVERITY "@le 7" "id:100010,phase:2,pass,t:none,log,noauditlog,msg:'containarium-waf-match',logdata:'%{request_headers.host}'"`

// Match is one request the rules rejected, or would have.
type Match struct {
	Host    string
	RuleIDs []int
	Blocked bool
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
	rules []int
	age   int
}

// Assembler collects the lines of each request. It is not safe for concurrent
// use.
type Assembler struct {
	pending map[string]*request
}

// NewAssembler returns an empty Assembler.
func NewAssembler() *Assembler { return &Assembler{pending: map[string]*request{}} }

// Add takes one log line and returns the request it completes, if any.
func (a *Assembler) Add(line string) (Match, bool) {
	var l caddyLine
	if json.Unmarshal([]byte(line), &l) != nil || l.Logger != wafLogger {
		return Match{}, false
	}
	if l.Msg == violationMsg {
		return Match{Host: normalizeHost(l.Hostname), RuleIDs: a.take(l.UniqueID), Blocked: true}, true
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
		return Match{Host: normalizeHost(host), RuleIDs: rules}, true
	}
	msg, err := strconv.Unquote(l.Msg[at[4]:at[5]])
	if err == nil && (rejects(id) || (id >= 911000 && id < 949000 && msg != "")) {
		a.add(tx[1], id)
	}
	return Match{}, false
}

// Pending is how many requests are waiting for their last line.
func (a *Assembler) Pending() int { return len(a.pending) }

// Expire forgets the requests that were already pending at the previous call.
func (a *Assembler) Expire() {
	for id, r := range a.pending {
		if r.age > 0 {
			delete(a.pending, id)
			continue
		}
		r.age++
	}
}

func (a *Assembler) add(tx string, rule int) {
	r := a.pending[tx]
	if r == nil {
		if len(a.pending) >= maxPending {
			return
		}
		r = &request{}
		a.pending[tx] = r
	}
	if !slices.Contains(r.rules, rule) {
		r.rules = append(r.rules, rule)
	}
}

func (a *Assembler) take(tx string) []int {
	r := a.pending[tx]
	if r == nil {
		return nil
	}
	delete(a.pending, tx)
	slices.Sort(r.rules)
	return r.rules
}

// rejects reports a rule whose match means the request is rejected: the CRS
// anomaly score reaching the threshold, or a recommended unusable-body rule.
func rejects(id int) bool {
	return id == 949110 || id == 949111 || (id >= 200002 && id <= 200005)
}

// normalizeHost is the Host header as a route names it.
func normalizeHost(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(host)
	return host[:min(len(host), maxHostLen)]
}
