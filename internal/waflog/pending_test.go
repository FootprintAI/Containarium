package waflog_test

// Review tests for PR #4085. Not part of the PR.

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/footprintai/containarium/internal/app"
	"github.com/footprintai/containarium/internal/waflog"
)

// An HTTP/2 request can carry a regular "host" field next to :authority. Go's
// server routes on :authority (r.Host) and leaves the field in r.Header.
// coraza-caddy v2.6.2 (http.go processRequest) adds every r.Header value first
// and r.Host last, and a SecLang macro expands to the FIRST value, so the
// marker's logdata names the client's field, not the routed host.
// A regular HTTP/2 host field can differ from the authority a request was
// routed on; only the latter may name the host (#4092).
func TestH2HostFieldDoesNotNameTheHost(t *testing.T) {
	const routed, victim = "attacker.example.com", "victim.example.com"

	var logged []string
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().
		WithRootFS(coreruleset.FS).
		WithDirectives(app.IngressWAFDirectives(app.IngressWAFPolicy{})). // detect
		WithErrorCallback(func(mr types.MatchedRule) {
			logged = append(logged, line(t, caddyLine{Msg: mr.ErrorLog()}))
		}))
	if err != nil {
		t.Fatalf("new waf: %v", err)
	}

	var gotHost string
	var gotHeader []string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost, gotHeader = r.Host, r.Header["Host"]
		// coraza-caddy v2.6.2 http.go processRequest, header part, verbatim order.
		tx := waf.NewTransactionWithID("tx1")
		tx.ProcessConnection("203.0.113.9", 40000, "", 0)
		tx.ProcessURI(r.URL.String(), r.Method, r.Proto)
		for k, vr := range r.Header {
			for _, v := range vr {
				tx.AddRequestHeader(k, v)
			}
		}
		if r.Host != "" {
			tx.AddRequestHeader("Host", r.Host)
			tx.SetServerName(r.Host)
		}
		if it := tx.ProcessRequestHeaders(); it == nil {
			_, _ = tx.ProcessRequestBody()
		}
		tx.ProcessLogging()
		_ = tx.Close()
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}) // #nosec G402 -- test
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write([]byte(http2.ClientPreface)); err != nil {
		t.Fatal(err)
	}
	fr := http2.NewFramer(conn, conn)
	if err := fr.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	var hb bytes.Buffer
	enc := hpack.NewEncoder(&hb)
	for _, f := range [][2]string{
		{":method", "GET"}, {":scheme", "https"}, {":authority", routed}, {":path", "/"},
		{"host", victim},
		{"user-agent", "review"}, {"accept", "*/*"}, {"x-api-version", jndi},
	} {
		if err := enc.WriteField(hpack.HeaderField{Name: f[0], Value: f[1]}); err != nil {
			t.Fatal(err)
		}
	}
	if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: hb.Bytes(), EndStream: true, EndHeaders: true}); err != nil {
		t.Fatal(err)
	}
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if h, ok := f.(*http2.HeadersFrame); ok && h.StreamID == 1 {
			break
		}
		if rst, ok := f.(*http2.RSTStreamFrame); ok {
			t.Fatalf("server reset the stream: %v", rst.ErrCode)
		}
	}

	t.Logf("server saw r.Host=%q r.Header[Host]=%q", gotHost, gotHeader)
	if gotHost != routed {
		t.Fatalf("routed on %q, want %q", gotHost, routed)
	}
	got := collect(waflog.NewAssembler(), logged)
	if len(got) != 1 {
		t.Fatalf("matches = %+v, want 1", got)
	}
	if got[0].Host != routed {
		t.Errorf("detection attributed to %q; the request was routed to %q", got[0].Host, routed)
	}
}

// Requests whose rule lines are never followed by a marker or an interruption
// (a phase-1 match, then the body read fails: coraza-caddy returns a 500 and
// logs nothing more) fill the pending table. A genuine detection that arrives
// while it is full is dropped.
// Requests that never finish must not crowd out the ones that do.
func TestFullPendingTableKeepsNewRequests(t *testing.T) {
	send := engine(t, app.IngressWAFPolicy{}) // detect
	a := waflog.NewAssembler()

	// A numeric Host is one phase-1 rule line. Keep only the rule lines, as
	// when the request is abandoned before phase 2.
	for i := range 4096 {
		lines := send(fmt.Sprintf("dangling%d", i), "203.0.113.1", "/", "")
		for _, l := range lines[:finishingLine(lines)] { // without the marker
			a.Add(l)
		}
	}
	t.Logf("pending = %d", a.Pending())

	got := collect(a, send("real", "app.example.com", "/", jndi))
	if len(got) != 1 {
		t.Errorf("a real detection while the table is full: matches = %+v, want 1", got)
	}
	if n := a.TakeDropped(); n != 1 {
		t.Errorf("dropped = %d, want the one evicted request", n)
	}
	if n := a.TakeDropped(); n != 0 {
		t.Errorf("dropped = %d after it was taken", n)
	}
}
