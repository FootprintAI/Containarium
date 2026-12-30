package cmd

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/gateway"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"github.com/spf13/cobra"
	"google.golang.org/protobuf/proto"
)

// daemonJSON renders m exactly as the daemon's REST gateway does (#4752).
func daemonJSON(t *testing.T, m proto.Message) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/v1/backends", nil)
	_, marshaler := runtime.MarshalerForRequest(gateway.NewRESTMux(), req)
	b, err := marshaler.Marshal(m)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(b)
}

// serveJSON points the CLI at a fake daemon answering each path with a body.
func serveJSON(t *testing.T, bodies map[string]string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := bodies[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("HOME", t.TempDir())
	prevServer, prevToken := serverAddr, authToken
	prevList, prevVersions, prevCap := backendsListFormat, backendsVersionsFormat, capFormat
	serverAddr, authToken = srv.URL, ""
	t.Cleanup(func() {
		serverAddr, authToken = prevServer, prevToken
		backendsListFormat, backendsVersionsFormat, capFormat = prevList, prevVersions, prevCap
	})
}

// captureRun runs fn and returns its stdout, whether it was written through
// os.Stdout or the command's writer.
func captureRun(t *testing.T, fn func(cmd *cobra.Command) error) string {
	t.Helper()
	var buf bytes.Buffer
	var runErr error
	printed := captureStdout(t, func() {
		cmd := &cobra.Command{}
		cmd.SetOut(&buf)
		runErr = fn(cmd)
	})
	if runErr != nil {
		t.Fatalf("command failed: %v", runErr)
	}
	return printed + buf.String()
}

func TestBackendCommandsReadInt64AsStringOrNumber(t *testing.T) {
	fromDaemon := daemonJSON(t, &pb.ListBackendsResponse{Backends: []*pb.BackendInfo{{
		Id:            "backend-a",
		Type:          "local",
		Healthy:       true,
		Version:       "0.161.0",
		UptimeSeconds: 345600,
		Gpus:          []*pb.BackendGPU{{ModelName: "gpu-model", VramBytes: 25769803776}},
	}}})
	if !strings.Contains(strings.ReplaceAll(fromDaemon, " ", ""), `"uptimeSeconds":"345600"`) {
		t.Fatalf("daemon JSON no longer string-encodes int64: %s", fromDaemon)
	}
	asNumbers := `{"backends":[{"id":"backend-a","type":"local","healthy":true,"version":"0.161.0",` +
		`"uptimeSeconds":345600,"gpus":[{"modelName":"gpu-model","vramBytes":25769803776}]}]}`

	for wire, body := range map[string]string{"string": fromDaemon, "number": asNumbers} {
		for _, format := range []string{"table", "json"} {
			for name, run := range map[string]func(*cobra.Command) error{
				"list":     func(c *cobra.Command) error { return runBackendsList(c, nil) },
				"get":      func(c *cobra.Command) error { return runBackendsGet(c, []string{"backend-a"}) },
				"versions": func(c *cobra.Command) error { return runBackendsVersions(c, nil) },
			} {
				t.Run(name+"/"+format+"/"+wire, func(t *testing.T) {
					serveJSON(t, map[string]string{
						"/v1/backends":        body,
						"/v1/releases/latest": `{"latestRelease":"v0.161.0"}`,
					})
					backendsListFormat, backendsVersionsFormat = format, format
					out := captureRun(t, run)
					if !strings.Contains(out, "backend-a") {
						t.Errorf("output does not list the backend:\n%s", out)
					}
					if format == "json" && name != "versions" &&
						!strings.Contains(out, `"uptimeSeconds": 345600`) {
						t.Errorf("uptimeSeconds not carried through:\n%s", out)
					}
				})
			}
		}
	}
}

func TestCapacityGetReadsInt64AsStringOrNumber(t *testing.T) {
	fromDaemon := daemonJSON(t, &pb.GetCapacityHeadroomResponse{Headroom: &pb.CapacityHeadroom{
		Advertised:       true,
		SpareMemoryBytes: 34359738368,
		SpareDiskBytes:   549755813888,
	}})
	asNumbers := `{"headroom":{"advertised":true,"spareMemoryBytes":34359738368,"spareDiskBytes":549755813888}}`

	for wire, body := range map[string]string{"string": fromDaemon, "number": asNumbers} {
		t.Run(wire, func(t *testing.T) {
			serveJSON(t, map[string]string{"/v1/capacity/headroom": body})
			capFormat = "table"
			out := captureRun(t, func(c *cobra.Command) error { return runCapacityGet(c, nil) })
			for _, want := range []string{"34359738368 bytes", "549755813888 bytes"} {
				if !strings.Contains(out, want) {
					t.Errorf("output lacks %q:\n%s", want, out)
				}
			}
		})
	}
}
