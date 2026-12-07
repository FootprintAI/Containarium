package waf

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// echoStream is a server that answers each line of the request body as it
// arrives, the shape of a bidirectional gRPC stream.
func echoStream(w http.ResponseWriter, r *http.Request) {
	rc := http.NewResponseController(w)
	_ = rc.EnableFullDuplex()
	w.Header().Set("Content-Type", "application/grpc")
	w.WriteHeader(200)
	_ = rc.Flush()
	br := bufio.NewReader(r.Body)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		_, _ = io.WriteString(w, "echo "+line)
		_ = rc.Flush()
	}
}

// Cleartext gRPC is HTTP/2 with prior knowledge. Reading a request body before
// forwarding it would stall a bidirectional stream, so it passes through.
func TestHTTP2PassesThroughWithoutStalling(t *testing.T) {
	var protocols http.Protocols
	protocols.SetUnencryptedHTTP2(true)
	dst := serveHTTP(t, &http.Server{Handler: http.HandlerFunc(echoStream), Protocols: &protocols, ReadHeaderTimeout: time.Second})

	// Blocking and failing closed: still not stalled, still not refused.
	h := startProxy(t, dst, failClose)
	tr := &http.Transport{Protocols: &protocols}
	defer tr.CloseIdleConnections()

	pr, pw := io.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", "http://"+h.addr+"/echo.Echo/Stream", pr)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/grpc")
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("round trip: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.ProtoMajor != 2 {
		t.Fatalf("proto %s, want HTTP/2", resp.Proto)
	}
	br := bufio.NewReader(resp.Body)
	for _, msg := range []string{"one\n", "two\n"} {
		if _, err := io.WriteString(pw, msg); err != nil {
			t.Fatal(err)
		}
		got, err := br.ReadString('\n')
		if err != nil || got != "echo "+msg {
			t.Fatalf("stream stalled or broke: %q %v", got, err)
		}
	}
	_ = pw.Close()
	if s := h.proxy.Stats(); s.HTTP2Passthrough != 1 || s.Requests != 0 {
		t.Fatalf("stats = %+v, want the connection counted as HTTP/2 passthrough", s)
	}
}

// gRPC-Web runs over HTTP/1.1. Its body is not read (it would stall a stream
// and the rules cannot parse it); the request line and headers still are, so
// the content type is not a way around the rules.
func TestGRPCContentTypeOverHTTP1SkipsTheBodyOnly(t *testing.T) {
	dst := serveHTTP(t, &http.Server{Handler: http.HandlerFunc(echoStream), ReadHeaderTimeout: time.Second})
	h := startProxy(t, dst)
	for _, ct := range []string{"application/grpc-web+proto", "application/grpc", "Application/GRPC-Web-Text; charset=utf-8"} {
		c := h.dial()
		c.write("POST /echo HTTP/1.1\r\nHost: app.example.com\r\nUser-Agent: test\r\nContent-Type: " + ct +
			"\r\nTransfer-Encoding: chunked\r\n\r\n")
		c.write("6\r\nfirst\n\r\n")
		// The response must start while the request body is still open.
		resp, err := http.ReadResponse(c.br, nil)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("%s: %v %v", ct, resp, err)
		}
		br := bufio.NewReader(resp.Body)
		if got, err := br.ReadString('\n'); err != nil || got != "echo first\n" {
			t.Fatalf("%s: stalled: %q %v", ct, got, err)
		}
		_ = c.c.Close()
	}
	if got := h.proxy.Stats().GRPCBodySkipped; got != 3 {
		t.Fatalf("GRPCBodySkipped = %d, want 3", got)
	}
	if got, _ := h.dial().do("POST", "/echo", "application/grpc-web", "x", "X-Api-Version: "+log4shell); got != 403 {
		t.Fatalf("attack in a gRPC-Web header: status %d, want 403", got)
	}
}

// The exemption of the content-type rule is for gRPC only, and a client cannot
// claim it, or the body-parse exemption, with the proxy's own markers.
func TestClientCannotClaimTheProxyMarkers(t *testing.T) {
	h, _ := startHTTP(t)
	c := h.dial()
	if got, _ := c.do("POST", "/", "text/x-unlisted", "a", grpcHeader+": 1"); got != 403 {
		t.Fatalf("unlisted content type claiming to be gRPC: status %d, want 403", got)
	}
	if got, _ := c.do("POST", "/", "application/json", `{"a":`, truncatedHeader+": 1"); got != 400 {
		t.Fatalf("malformed body claiming to be cut off: status %d, want 400", got)
	}
}

// An h2c upgrade would turn an inspected connection into an uninspected one.
func TestH2CUpgradeIsNotForwarded(t *testing.T) {
	h, rec := startHTTP(t)
	c := h.dial()
	c.write(request("GET", "/", "", "", "Connection: Upgrade, HTTP2-Settings", "Upgrade: h2c", "HTTP2-Settings: AAMAAABkAAQAoAAAAAIAAAAA"))
	if got, _ := c.response(); got != 200 {
		t.Fatalf("status %d", got)
	}
	got := rec.all()
	if len(got) != 1 || got[0].header.Get("Upgrade") != "" || got[0].header.Get("Http2-Settings") != "" {
		t.Fatalf("server received %+v", got)
	}
	if got, _ := c.do("GET", "/", "", "", "X-Api-Version: "+log4shell); got != 403 {
		t.Fatalf("next request: status %d, want 403", got)
	}
}

func TestProtocolUpgradeIsTunnelled(t *testing.T) {
	dst := serveHTTP(t, &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		line, _ := brw.ReadString('\n')
		_, _ = io.WriteString(conn, "frame "+line)
	})})
	h := startProxy(t, dst)
	c := h.dial()
	c.write("GET /ws HTTP/1.1\r\nHost: app.example.com\r\nUser-Agent: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
	resp, err := http.ReadResponse(c.br, nil)
	if err != nil || resp.StatusCode != 101 {
		t.Fatalf("%v %v", resp, err)
	}
	c.write("hello\n")
	if got, err := c.br.ReadString('\n'); err != nil || got != "frame hello\n" {
		t.Fatalf("%q %v", got, err)
	}
	if h.proxy.Stats().Upgraded != 1 {
		t.Fatalf("stats = %+v", h.proxy.Stats())
	}
}

// lineServer answers one line, optionally greeting first.
func lineServer(greeting string) func(net.Conn) {
	return func(c net.Conn) {
		defer func() { _ = c.Close() }()
		if greeting != "" {
			_, _ = io.WriteString(c, greeting)
		}
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil {
			return
		}
		_, _ = io.WriteString(c, "got "+line)
	}
}

func TestNonHTTPPassesThroughWhenFailingOpen(t *testing.T) {
	for name, first := range map[string]string{
		"inline command": "PING\r\n",
		"array header":   "*1\r\n",
		"words":          "SET key value\r\n",
		"binary":         "\x16\x03\x01\x02\x00 hello\n",
		"long token":     strings.Repeat("w", 100) + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			h := startProxy(t, listenTCP(t, lineServer("")))
			c := h.dial()
			c.write(first)
			if got, err := c.br.ReadString('\n'); err != nil || got != "got "+first {
				t.Fatalf("%q %v", got, err)
			}
			if h.proxy.Stats().NonHTTPPassthrough != 1 {
				t.Fatalf("stats = %+v", h.proxy.Stats())
			}
		})
	}
}

func TestNonHTTPIsClosedWhenFailingClosed(t *testing.T) {
	h := startProxy(t, listenTCP(t, lineServer("")), failClose)
	c := h.dial()
	c.write("PING\r\n")
	if !c.closedByPeer() {
		t.Fatal("not closed")
	}
	eventually(t, "closure counted", func() bool { return h.proxy.Stats().NonHTTPClosed == 1 })
}

// Detection never refuses traffic, whatever the failure mode says.
func TestDetectModeNeverRefusesNonHTTP(t *testing.T) {
	h := startProxy(t, listenTCP(t, lineServer("")), detect, failClose)
	c := h.dial()
	c.write("PING\r\n")
	if got, err := c.br.ReadString('\n'); err != nil || got != "got PING\r\n" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestServerSpeaksFirst(t *testing.T) {
	h := startProxy(t, listenTCP(t, lineServer("220 ready\n")))
	c := h.dial()
	var got []string
	line, err := c.br.ReadString('\n')
	if err != nil {
		t.Fatalf("greeting: %v", err)
	}
	got = append(got, line)
	c.write("HELO there\n")
	if line, err = c.br.ReadString('\n'); err != nil {
		t.Fatalf("reply: %v", err)
	}
	got = append(got, line)
	if want := []string{"220 ready\n", "got HELO there\n"}; !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	if h.proxy.Stats().ServerFirstPassthrough != 1 {
		t.Fatalf("stats = %+v", h.proxy.Stats())
	}

	closed := startProxy(t, listenTCP(t, lineServer("220 ready\n")), failClose)
	if !closed.dial().closedByPeer() {
		t.Fatal("failing closed: not closed")
	}
}
