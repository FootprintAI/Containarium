package waf

import (
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestBodyWithinTheLimitIsInspected(t *testing.T) {
	h, rec := startHTTP(t)
	pad := strings.Repeat("a ", (BodyLimit-200)/2)
	for ct, body := range map[string]string{
		"application/json":                  `{"pad":"` + pad + `","q":"` + log4shell + `"}`,
		"application/x-www-form-urlencoded": "pad=" + strings.ReplaceAll(pad, " ", "+") + "&q=" + log4shell,
	} {
		if got, _ := h.dial().do("POST", "/", ct, body); got != 403 {
			t.Errorf("%s: status %d, want 403", ct, got)
		}
	}
	if len(rec.all()) != 0 {
		t.Fatalf("server received %d requests", len(rec.all()))
	}
}

// bodies are larger than the inspection limit, in the formats whose parser
// would see a cut-off document.
func largeBodies() map[string]string {
	pad := strings.Repeat("lorem ", BodyLimit/4)
	return map[string]string{
		"application/json":                  `{"pad":"` + pad + `"}`,
		"application/xml":                   "<doc><pad>" + pad + "</pad></doc>",
		"application/x-www-form-urlencoded": "pad=" + strings.ReplaceAll(pad, " ", "+"),
		"multipart/form-data; boundary=BOUNDARY": "--BOUNDARY\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n" +
			"Content-Type: text/plain\r\n\r\n" + pad + "\r\n--BOUNDARY--\r\n",
	}
}

func TestBodyOverTheLimitFailingOpenPassesWhole(t *testing.T) {
	for ct, body := range largeBodies() {
		t.Run(ct, func(t *testing.T) {
			h, rec := startHTTP(t)
			c := h.dial()
			if got, _ := c.do("POST", "/up", ct, body); got != 200 {
				t.Fatalf("status %d, want 200 (events %+v)", got, h.events.all())
			}
			got := rec.all()
			if len(got) != 1 || got[0].body != body {
				t.Fatalf("server received %d requests, body intact: %v", len(got), len(got) == 1 && got[0].body == body)
			}
			if h.proxy.Stats().BodyTruncated != 1 {
				t.Fatalf("stats = %+v", h.proxy.Stats())
			}
			if next, _ := c.do("GET", "/", "", "", "X-Api-Version: "+log4shell); next != 403 {
				t.Fatalf("next request on the connection: status %d, want 403", next)
			}
		})
	}
}

// The part within the limit is still inspected, and the part beyond it is not.
func TestOverLimitBodyIsInspectedUpToTheLimit(t *testing.T) {
	pad := strings.Repeat("a+", BodyLimit)
	const ct = "application/x-www-form-urlencoded"

	h, rec := startHTTP(t)
	if got, _ := h.dial().do("POST", "/", ct, "q="+log4shell+"&pad="+pad); got != 403 {
		t.Fatalf("attack before the limit: status %d, want 403", got)
	}
	if got, _ := h.dial().do("POST", "/", ct, "pad="+pad+"&q="+log4shell); got != 200 {
		t.Fatalf("attack after the limit: status %d, want 200", got)
	}
	if len(rec.all()) != 1 {
		t.Fatalf("server received %d requests", len(rec.all()))
	}
}

func TestBodyOverTheLimitFailingClosedIsRejected(t *testing.T) {
	h, rec := startHTTP(t, failClose)
	big := "pad=" + strings.Repeat("a", BodyLimit)
	if got, _ := h.dial().do("POST", "/", "application/x-www-form-urlencoded", big); got != 413 {
		t.Fatalf("with Content-Length: status %d, want 413", got)
	}
	c := h.dial()
	c.write("POST / HTTP/1.1\r\nHost: app.example.com\r\nUser-Agent: test\r\nContent-Type: application/x-www-form-urlencoded\r\n" +
		"Transfer-Encoding: chunked\r\n\r\n")
	// The proxy may answer and close before the client has finished sending.
	go func() {
		_, _ = io.WriteString(c.c, "20400\r\npad="+strings.Repeat("a", 0x20400-4)+"\r\n0\r\n\r\n")
	}()
	if got, _ := c.response(); got != 413 {
		t.Fatalf("chunked: status %d, want 413", got)
	}
	exact := "pad=" + strings.Repeat("a", BodyLimit-4)
	if got, _ := h.dial().do("POST", "/", "application/x-www-form-urlencoded", exact); got != 200 {
		t.Fatalf("exactly at the limit: status %d, want 200", got)
	}
	if n := len(rec.all()); n != 1 {
		t.Fatalf("server received %d requests, want only the one at the limit", n)
	}
	if h.proxy.Stats().BodyRejected != 2 {
		t.Fatalf("stats = %+v", h.proxy.Stats())
	}
}

// A server may answer before it has read the upload. The proxy must pass the
// answer on while it is still copying the body.
func TestEarlyResponseToALargeUpload(t *testing.T) {
	release := make(chan struct{})
	dst := serveHTTP(t, &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		_ = rc.EnableFullDuplex()
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, "no\n")
		_ = rc.Flush()
		<-release
	})})
	h := startProxy(t, dst)
	defer close(release)
	c := h.dial()
	// Twice the limit announced, only part of the remainder sent.
	c.write("POST /up HTTP/1.1\r\nHost: app.example.com\r\nUser-Agent: test\r\nContent-Type: application/x-www-form-urlencoded\r\n" +
		"Content-Length: " + itoa(2*BodyLimit) + "\r\n\r\n")
	c.write("pad=" + strings.Repeat("a", BodyLimit+100))
	resp, err := http.ReadResponse(c.br, nil)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("early response not passed on: %v %v", resp, err)
	}
}

// If the rules cannot be loaded for a tenant, its failure mode decides.
func TestRulesUnavailableFollowsTheFailureMode(t *testing.T) {
	for name, tc := range map[string]struct {
		opts []policyOpt
		want int
	}{"open": {nil, 200}, "closed": {[]policyOpt{failClose}, 503}} {
		t.Run(name, func(t *testing.T) {
			h, rec := startHTTP(t, tc.opts...)
			for _, tenant := range h.proxy.steer.Load().byAddr {
				tenant.engine = nil
			}
			if got, _ := h.dial().do("GET", "/", "", ""); got != tc.want {
				t.Fatalf("status %d, want %d", got, tc.want)
			}
			if h.proxy.Stats().EngineErrors != 1 || len(rec.all()) != map[int]int{200: 1, 503: 0}[tc.want] {
				t.Fatalf("stats %+v, server received %d", h.proxy.Stats(), len(rec.all()))
			}
		})
	}
}

// A malformed body that is within the limit is still the rules' business.
func TestMalformedBodyWithinTheLimitIsRejected(t *testing.T) {
	h, _ := startHTTP(t)
	if got, _ := h.dial().do("POST", "/", "application/json", `{"a":`); got != 400 {
		t.Fatalf("status %d, want 400", got)
	}
	if ev := h.events.all(); len(ev) != 1 || !slices.Contains(ev[0].RuleIDs, 200002) {
		t.Fatalf("events = %+v", ev)
	}
}
