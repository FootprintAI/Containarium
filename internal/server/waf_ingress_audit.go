//go:build !containarium_client

package server

// The ingress WAF's matches in the audit log (#662 S5). coraza-caddy only
// writes to Caddy's log, so the daemon reads the ingress Caddy's journal.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/footprintai/containarium/internal/app"
	"github.com/footprintai/containarium/internal/audit"
	"github.com/footprintai/containarium/internal/waf"
	"github.com/footprintai/containarium/internal/waflog"
	"github.com/footprintai/containarium/pkg/core/incus"
)

const (
	wafLogPollInterval = 15 * time.Second
	// wafLogReadLimit is lines per read. The reader reads at most about 12 KiB
	// of a line, however long it is, and its byte budget keeps a read under
	// the exec output cap.
	wafLogReadLimit     = 3000
	wafLogReadsPerPoll  = 10
	wafLogCursorKey     = "waf_ingress_log_cursor"
	wafCaddyJournalUnit = "caddy"
	// wafMaxEntriesPerPoll bounds the itemized audit rows one poll writes.
	// What does not fit is counted per action, tenant and host, so the rows
	// beyond it are bounded by the route table and keep their tenant.
	wafMaxEntriesPerPoll       = 100
	wafReadFailuresBeforeReset = 3

	// A virtual patch hit is an event of its own, not a match of the tenant's
	// WAF policy (#4159). Its resource is the tenant that owns the host, where
	// a lifecycle entry's (auditResourceVirtualPatch) is the patch id.
	auditActionPatchBlocked  = auditActionVirtualPatchPrefix + "blocked"
	auditActionPatchDetected = auditActionVirtualPatchPrefix + "detected"
	auditResourcePatchMatch  = "virtual_patch_match"
	auditResourceWafPolicy   = "waf_policy"
)

// wafCursorStore keeps the read position across restarts.
type wafCursorStore interface {
	Get(ctx context.Context, key string) (string, error)
	Set(ctx context.Context, key, value string) error
}

// wafMatchDetail is the audit detail of ingress WAF matches. It never carries
// anything taken from a request but the host it was sent to.
type wafMatchDetail struct {
	Host     string `json:"host,omitempty"`
	RuleIDs  []int  `json:"rule_ids,omitempty"`
	Requests int    `json:"requests"`
	// Overflow marks an entry counting requests that were not itemized.
	Overflow bool `json:"overflow,omitempty"`
}

type wafMatchCollector struct {
	read func(cursor string, since time.Time) (waflog.Batch, error)
	// tenants maps route hosts to tenants; false before the first route sync.
	tenants func() (map[string]string, bool)
	// patchTenants lists, now, whose each route host is. Asked only when a
	// virtual patch hit was read.
	patchTenants func(context.Context) (map[string]string, error)
	record       func(context.Context, *audit.AuditEntry) error
	cursors      wafCursorStore // nil: the position is kept in memory only

	assembler *waflog.Assembler
	since     time.Time
	cursor    string
	loaded    bool
	unsent    []*audit.AuditEntry
	failures  int
}

func newWafMatchCollector(
	read func(string, time.Time) (waflog.Batch, error),
	tenants func() (map[string]string, bool),
	patchTenants func(context.Context) (map[string]string, error),
	record func(context.Context, *audit.AuditEntry) error,
	cursors wafCursorStore,
) *wafMatchCollector {
	return &wafMatchCollector{read: read, tenants: tenants, patchTenants: patchTenants, record: record, cursors: cursors,
		assembler: waflog.NewAssembler(), since: time.Now()}
}

// run polls until ctx is done.
func (c *wafMatchCollector) run(ctx context.Context) {
	ticker := time.NewTicker(wafLogPollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.poll(ctx)
		}
	}
}

func (c *wafMatchCollector) poll(ctx context.Context) {
	// What could not be recorded goes first; until it does, the journal holds
	// the rest.
	if len(c.unsent) > 0 && !c.flush(ctx) {
		return
	}
	hosts, ok := c.tenants()
	if !ok || !c.loadCursor(ctx) {
		return
	}
	groups := newWafMatchGroups(hosts)
	progressed := false
	unreadable := 0
	for range wafLogReadsPerPoll {
		batch, err := c.read(c.cursor, c.since)
		if err != nil {
			c.readFailed(err)
			break
		}
		c.failures, progressed = 0, true
		c.assembler.From(c.cursor)
		c.cursor = batch.Cursor
		unreadable += batch.Unreadable
		for _, line := range batch.Messages {
			if m, ok := c.assembler.Add(line); ok {
				groups.add(m)
			}
		}
		if !batch.More {
			break
		}
	}
	// A poll that could not read says nothing about what is still to come.
	if progressed {
		c.assembler.Expire()
	}
	if unreadable > 0 {
		log.Printf("[waf] WARNING: %d ingress log lines read without their middle in which the URI could not be found; their rule matches are not recorded", unreadable)
	}
	if n := c.assembler.TakeDropped(); n > 0 {
		log.Printf("[waf] WARNING: too many unfinished requests in the ingress log; %d given up, their rule matches are not recorded", n)
	}
	if groups.patchHits() {
		c.filePatchHits(ctx, groups)
	}
	c.unsent = groups.entries()
	c.flush(ctx)
}

// filePatchHits gives the virtual patch hits the tenants a listing made now
// confirms. A hit without one is recorded without a tenant, never under one
// that may be wrong (#4159).
func (c *wafMatchCollector) filePatchHits(ctx context.Context, groups *wafMatchGroups) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tenants, err := c.patchTenants(ctx)
	if err != nil {
		log.Printf("[waf] virtual patch hits are recorded without their tenant: %v", err)
		return
	}
	for _, group := range slices.Concat(groups.order, groups.restOrder) {
		if group.event.virtualPatch() {
			group.tenant = tenants[group.detail.Host]
		}
	}
}

// loadCursor reads the stored position once; false to try again later.
func (c *wafMatchCollector) loadCursor(ctx context.Context) bool {
	if c.loaded || c.cursors == nil {
		return true
	}
	cursor, err := c.cursors.Get(ctx, wafLogCursorKey)
	if err != nil && !errors.Is(err, app.ErrDaemonConfigNotFound) {
		log.Printf("[waf] reading the ingress log position: %v", err)
		return false
	}
	c.cursor, c.loaded = cursor, true
	return true
}

func (c *wafMatchCollector) readFailed(err error) {
	c.failures++
	// Once, not every few seconds.
	if c.failures == 1 {
		log.Printf("[waf] WARNING: ingress WAF matches are not being recorded in the audit log: %v", err)
	}
	if c.failures >= wafReadFailuresBeforeReset && c.cursor != "" && errors.Is(err, waflog.ErrJournalRefused) {
		log.Printf("[waf] dropping the ingress log position; matches before now are not recorded")
		c.cursor, c.since = "", time.Now()
		// What was half read belongs to the position just dropped.
		c.assembler = waflog.NewAssembler()
	}
}

// flush records the unsent entries, then stores the position they were read up
// to, or the one before the oldest request still being read: after a restart
// its first lines are read again. It reports whether everything was recorded.
func (c *wafMatchCollector) flush(ctx context.Context) bool {
	for len(c.unsent) > 0 {
		if err := c.record(ctx, c.unsent[0]); err != nil {
			log.Printf("[waf] recording ingress matches: %v", err)
			return false
		}
		c.unsent = c.unsent[1:]
	}
	position := c.cursor
	if from, waiting := c.assembler.Oldest(); waiting {
		position = from
	}
	if c.cursors != nil && position != "" {
		if err := c.cursors.Set(ctx, wafLogCursorKey, position); err != nil {
			log.Printf("[waf] storing the ingress log position: %v", err)
		}
	}
	return true
}

// wafMatchGroups counts matches by action, tenant, host and rules.
type wafMatchGroups struct {
	hosts map[string]string
	byKey map[string]*wafMatchGroup
	order []*wafMatchGroup
	// rest counts what did not fit, by action and route host.
	rest      map[string]*wafMatchGroup
	restOrder []*wafMatchGroup
}

type wafMatchGroup struct {
	event  wafMatchEvent
	tenant string
	detail wafMatchDetail
}

// wafMatchEvent is what a match is recorded as.
type wafMatchEvent struct{ action, resourceType string }

func (e wafMatchEvent) virtualPatch() bool { return e.resourceType == auditResourcePatchMatch }

func wafEventOf(m waflog.Match) wafMatchEvent {
	switch {
	case m.VirtualPatch && m.Blocked:
		return wafMatchEvent{auditActionPatchBlocked, auditResourcePatchMatch}
	case m.VirtualPatch:
		return wafMatchEvent{auditActionPatchDetected, auditResourcePatchMatch}
	case m.Blocked:
		return wafMatchEvent{waf.ActionBlock, auditResourceWafPolicy}
	default:
		return wafMatchEvent{waf.ActionDetect, auditResourceWafPolicy}
	}
}

func newWafMatchGroups(hosts map[string]string) *wafMatchGroups {
	return &wafMatchGroups{hosts: hosts, byKey: map[string]*wafMatchGroup{}, rest: map[string]*wafMatchGroup{}}
}

func (g *wafMatchGroups) add(m waflog.Match) {
	event := wafEventOf(m)
	key := fmt.Sprintf("%s %q %v", event.action, m.Host, m.RuleIDs)
	group := g.byKey[key]
	if group == nil {
		if len(g.order) >= wafMaxEntriesPerPoll {
			g.overflow(event, m.Host)
			return
		}
		group = &wafMatchGroup{event: event, tenant: g.tenant(event, m.Host), detail: wafMatchDetail{Host: m.Host, RuleIDs: m.RuleIDs}}
		g.byKey[key] = group
		g.order = append(g.order, group)
	}
	group.detail.Requests++
}

// overflow counts a match that is not itemized. A host no route serves is not
// named: only the route table bounds how many rows this can make.
func (g *wafMatchGroups) overflow(event wafMatchEvent, host string) {
	if _, routed := g.hosts[host]; !routed {
		host = ""
	}
	key := fmt.Sprintf("%s %q", event.action, host)
	group := g.rest[key]
	if group == nil {
		group = &wafMatchGroup{event: event, tenant: g.tenant(event, host), detail: wafMatchDetail{Host: host, Overflow: true}}
		g.rest[key] = group
		g.restOrder = append(g.restOrder, group)
	}
	group.detail.Requests++
}

// tenant is whose a match is as of the last route sync. A patch hit has none
// until filePatchHits.
func (g *wafMatchGroups) tenant(event wafMatchEvent, host string) string {
	if event.virtualPatch() {
		return ""
	}
	return g.hosts[host]
}

// patchHits reports whether a virtual patch hit was read.
func (g *wafMatchGroups) patchHits() bool {
	return slices.ContainsFunc(slices.Concat(g.order, g.restOrder), func(group *wafMatchGroup) bool {
		return group.event.virtualPatch()
	})
}

func (g *wafMatchGroups) entries() []*audit.AuditEntry {
	var out []*audit.AuditEntry
	for _, group := range slices.Concat(g.order, g.restOrder) {
		detail, err := json.Marshal(group.detail)
		if err != nil {
			log.Printf("[waf] audit match: %v", err)
			continue
		}
		out = append(out, &audit.AuditEntry{
			Username: "_system", Action: group.event.action, ResourceType: group.event.resourceType,
			ResourceID: group.tenant, Detail: string(detail),
		})
	}
	return out
}

// ingressCaddyExec runs a command in the managed ingress container, only while
// it is the Caddy the daemon programs.
func ingressCaddyExec(
	adminURL string,
	get func(name string) (*incus.ContainerInfo, error),
	run func(cmd []string) (stdout, stderr string, exitCode int, err error),
) func([]string) (string, int, error) {
	return func(cmd []string) (string, int, error) {
		u, err := url.Parse(adminURL)
		if err != nil {
			return "", 0, fmt.Errorf("parse the Caddy admin URL: %w", err)
		}
		info, err := get(CoreCaddyContainer)
		if err != nil {
			return "", 0, fmt.Errorf("find the ingress container: %w", err)
		}
		if info.IPAddress == "" || info.IPAddress != u.Hostname() {
			return "", 0, errors.New("the ingress Caddy is not the container this daemon manages, so its log cannot be read")
		}
		stdout, _, code, err := run(cmd)
		return stdout, code, err
	}
}

// startWafMatchCollector records the ingress WAF's matches while ctx lasts. It
// does nothing on a host that does not offer the ingress WAF.
func startWafMatchCollector(ctx context.Context, proxy *app.ProxyManager, patchTenants func(context.Context) (map[string]string, error), connect func() (incus.Backend, error), auditStore *audit.Store, config *app.DaemonConfigStore) {
	if proxy == nil || !proxy.WAFOffered() || auditStore == nil {
		return
	}
	// Connected on use, so that a failure is retried at the next poll. Only the
	// collector's goroutine touches it.
	var backend incus.Backend
	get := func(name string) (*incus.ContainerInfo, error) {
		if backend == nil {
			b, err := connect()
			if err != nil {
				return nil, fmt.Errorf("connect to incus: %w", err)
			}
			backend = b
		}
		return backend.GetContainer(name)
	}
	journal := waflog.Journal{
		// run follows a successful get, so backend is set.
		Exec: ingressCaddyExec(proxy.AdminURL(), get, func(cmd []string) (string, string, int, error) {
			return backend.ExecWithExitCode(CoreCaddyContainer, cmd)
		}),
		Unit:  wafCaddyJournalUnit,
		Limit: wafLogReadLimit,
	}
	var cursors wafCursorStore
	if config != nil {
		cursors = config
	}
	c := newWafMatchCollector(journal.Read, wafRouteTenants(proxy), patchTenants, auditStore.Log, cursors)
	go c.run(ctx)
}

// wafRouteTenants is the hosts the last route sync reported, with their tenants.
func wafRouteTenants(proxy *app.ProxyManager) func() (map[string]string, bool) {
	return func() (map[string]string, bool) {
		report, ok := proxy.IngressWAFReport()
		if !ok {
			return nil, false
		}
		return wafTenantsByHost(report), true
	}
}

// wafTenantsByHost keys the tenants of the routes as a Match names its host. A
// patched host no tenant policy asks about is there without a tenant: a patch
// hit is filed by confirmedTenants instead.
func wafTenantsByHost(report app.IngressWAFReport) map[string]string {
	hosts := make(map[string]string, len(report.Routes)+len(report.Patches))
	for _, r := range report.Routes {
		hosts[strings.ToLower(r.Host)] = r.Tenant
	}
	for _, o := range report.Patches {
		host := strings.ToLower(o.Host)
		if _, ok := hosts[host]; !ok {
			hosts[host] = ""
		}
	}
	return hosts
}
