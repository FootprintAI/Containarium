package mcp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/footprintai/containarium/internal/runner"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

type noRunners struct{ runner.GitHubAPI }

func (noRunners) ListRunners(context.Context, string, string) ([]runner.RegisteredRunner, error) {
	return nil, nil
}

// #4794: a runner whose box delete left a newer create in place is not removed.
func TestRunnerRemove_NotRemovedWhenTheDeleteLeftACreate(t *testing.T) {
	const message = "Only that older box was removed"
	body, err := protojson.Marshal(&pb.DeleteContainerResponse{Message: message, UnconfirmedCreateBackendId: "other"})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)

	api := &mcpDaemonAPI{c: NewClient(srv.URL, "tok")}
	st, err := runner.Remove(context.Background(),
		runner.Deps{Boxes: runner.NewDaemonBoxManager(api, nil), GitHub: noRunners{}},
		runner.Options{Repo: "owner/repo", PAT: "pat"}, "alice")
	if err == nil || st.State == "removed" || !strings.Contains(st.LastError, message) {
		t.Fatalf("Remove = %+v, %v; want not removed, with the daemon's message", st, err)
	}
}
