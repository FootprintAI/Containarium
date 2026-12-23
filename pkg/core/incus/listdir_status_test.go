package incus

import (
	"io"
	"net/http"
	"testing"

	incusclient "github.com/lxc/incus/v7/client"
	"github.com/lxc/incus/v7/shared/api"
)

// statusFileServer answers every file request with one HTTP status error.
type statusFileServer struct {
	incusclient.InstanceServer
	status int
}

func (f statusFileServer) GetInstanceFile(string, string) (io.ReadCloser, *incusclient.InstanceFileResponse, error) {
	return nil, nil, api.StatusErrorf(f.status, "status %d", f.status)
}

// ListDir and ReadFile keep the file API's status error matchable: the sshd
// posture reconciler tells "missing" (skip, or an empty drop-in set) from any
// other failure (not compliant) with api.StatusErrorCheck (#4550).
func TestFileErrors_KeepStatusMatchable(t *testing.T) {
	for _, status := range []int{http.StatusNotFound, http.StatusInternalServerError} {
		c := &Client{server: statusFileServer{status: status}}
		if _, err := c.ListDir("box", "/etc/ssh/sshd_config.d"); !api.StatusErrorCheck(err, status) {
			t.Errorf("ListDir err = %v, want a matchable %d", err, status)
		}
		if _, err := c.ReadFile("box", "/etc/ssh/sshd_config"); !api.StatusErrorCheck(err, status) {
			t.Errorf("ReadFile err = %v, want a matchable %d", err, status)
		}
	}
}
