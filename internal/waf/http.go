package waf

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"time"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

type connKey struct{}

func connOf(ctx context.Context) *steered {
	c, _ := ctx.Value(connKey{}).(*steered)
	return c
}

func asTimeout(err error, ne *net.Error) bool { return errors.As(err, ne) && (*ne).Timeout() }

// httpServer parses the classified connections. Every request on each passes
// through serveRequest, and what is forwarded is the parsed request, so the
// destination sees what the rules saw.
func (s *Server) httpServer(ctx context.Context) *http.Server {
	transport := &http.Transport{
		// No Proxy: the destination is the one the client was steered from,
		// whatever the environment says.
		DialContext:         func(ctx context.Context, _, addr string) (net.Conn, error) { return s.dial(ctx, addr) },
		DisableCompression:  true,
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     time.Minute,
	}
	forward := &httputil.ReverseProxy{
		Transport:     transport,
		FlushInterval: -1, // streamed responses are not held back
		Rewrite: func(pr *httputil.ProxyRequest) {
			c := connOf(pr.In.Context())
			pr.Out.URL.Scheme = "http"
			pr.Out.URL.Host = c.dst.String()
			pr.Out.URL.RawQuery = pr.In.URL.RawQuery
			pr.Out.Host = pr.In.Host
			for _, h := range []string{"Forwarded", "X-Forwarded-Host", "X-Forwarded-Proto"} {
				if v, ok := pr.In.Header[h]; ok {
					pr.Out.Header[h] = v
				}
			}
			chain := append(pr.In.Header.Values("X-Forwarded-For"), c.src.Addr().String())
			pr.Out.Header.Set("X-Forwarded-For", strings.Join(chain, ", "))
		},
		ModifyResponse: func(resp *http.Response) error {
			if resp.StatusCode == http.StatusSwitchingProtocols {
				s.stats.add(func(st *Stats) { st.Upgraded++ })
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			s.stats.add(func(st *Stats) { st.UpstreamErrors++ })
			// The error can quote the URL, so only the destination is logged.
			log.Printf("[waf] forwarding to %s failed", connOf(r.Context()).dst)
			w.WriteHeader(http.StatusBadGateway)
		},
	}
	return &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s.serveRequest(w, r, forward)
		}),
		ReadHeaderTimeout:            s.headerTimeout(),
		IdleTimeout:                  s.idleTimeout(),
		DisableGeneralOptionsHandler: true, // "OPTIONS *" is inspected like any other
		BaseContext:                  func(net.Listener) context.Context { return ctx },
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if u, ok := c.(*untracking); ok {
				return context.WithValue(ctx, connKey{}, u.steered)
			}
			return ctx
		},
	}
}

func refuse(w http.ResponseWriter, status int) {
	w.Header().Set("Connection", "close")
	w.WriteHeader(status)
}

func (s *Server) serveRequest(w http.ResponseWriter, r *http.Request, forward http.Handler) {
	c := connOf(r.Context())
	if c == nil || r.ProtoMajor != 1 {
		refuse(w, http.StatusHTTPVersionNotSupported)
		return
	}
	if r.Method == http.MethodConnect {
		refuse(w, http.StatusNotImplemented)
		return
	}
	s.stats.add(func(st *Stats) { st.Requests++ })
	stripH2Upgrade(r.Header)
	// A response, the destination's or a rejection, may start while the request
	// body is still arriving, as with a gRPC-Web stream or a large upload.
	// Without this the server first waits for the rest of the body.
	_ = http.NewResponseController(w).EnableFullDuplex()

	// The set is read per request, so a policy change reaches open
	// connections. Opting out does not reset them.
	set := s.steer.Load()
	t, flagged := set.lookup(c.dst)
	if owner := set.owner(c.dst.Addr()); owner != "" && owner != c.tenant {
		refuse(w, http.StatusForbidden) // the address moved to another tenant
		return
	}
	if !flagged || t.mode == pb.WafMode_WAF_MODE_OFF {
		s.stats.add(func(st *Stats) { st.PolicyOff++ })
	} else if !s.inspect(w, r, c, t) {
		return
	}
	forward.ServeHTTP(w, r)
}

// inspect evaluates r and reports whether to forward it. When it does not, it
// has written the response.
func (s *Server) inspect(w http.ResponseWriter, r *http.Request, c *steered, t *tenant) bool {
	if t.engine == nil {
		s.stats.add(func(st *Stats) { st.EngineErrors++ })
		if t.failClosed {
			refuse(w, http.StatusServiceUnavailable)
			return false
		}
		return true
	}

	var in inspected
	switch {
	case isGRPC(r.Header):
		in.grpc = true
		// Reading the body before forwarding would stall a stream.
		s.stats.add(func(st *Stats) { st.GRPCBodySkipped++ })
	case r.Body != nil && r.Body != http.NoBody:
		tooLarge := func() bool {
			s.stats.add(func(st *Stats) { st.BodyRejected++ })
			refuse(w, http.StatusRequestEntityTooLarge)
			return false
		}
		if t.failClosed && r.ContentLength > BodyLimit {
			return tooLarge()
		}
		head, err := io.ReadAll(io.LimitReader(r.Body, BodyLimit+1))
		if err != nil {
			refuse(w, http.StatusBadRequest)
			return false
		}
		if len(head) > BodyLimit {
			if t.failClosed {
				return tooLarge()
			}
			in.truncated = true
			s.stats.add(func(st *Stats) { st.BodyTruncated++ })
		}
		rest := r.Body
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(head), rest), rest}
		r.Header.Del("Expect") // the body is already coming
		in.body = head[:min(len(head), BodyLimit)]
	}

	v, err := evaluate(t.engine, r, in, c.src, c.dst)
	if err != nil {
		s.stats.add(func(st *Stats) { st.EngineErrors++ })
		log.Printf("[waf] tenant %q: %v", t.name, err)
		if t.failClosed {
			refuse(w, http.StatusServiceUnavailable)
			return false
		}
		return true
	}
	s.stats.add(func(st *Stats) { st.Inspected++ })

	if it := v.interruption; it != nil {
		status := it.Status
		if status == 0 {
			status = http.StatusForbidden
		}
		s.stats.add(func(st *Stats) { st.Blocked++ })
		s.emit(Event{Action: ActionBlock, Tenant: t.name, Destination: c.dst.String(), RuleIDs: v.ruleIDs, Status: status})
		w.WriteHeader(status)
		return false
	}
	if v.matched {
		s.stats.add(func(st *Stats) { st.Detected++ })
		s.emit(Event{Action: ActionDetect, Tenant: t.name, Destination: c.dst.String(), RuleIDs: v.ruleIDs})
	}
	return true
}

func (s *Server) emit(e Event) {
	if s.OnEvent != nil {
		s.OnEvent(e)
	}
}

// stripH2Upgrade removes a request to switch the connection to HTTP/2, after
// which nothing on it would be inspected. The server then stays on HTTP/1.1.
func stripH2Upgrade(h http.Header) {
	for _, v := range h.Values("Upgrade") {
		for _, token := range strings.Split(v, ",") {
			token = strings.ToLower(strings.TrimSpace(token))
			if strings.HasPrefix(token, "h2") || strings.HasPrefix(token, "http/") {
				h.Del("Upgrade")
				h.Del("HTTP2-Settings")
				return
			}
		}
	}
}
