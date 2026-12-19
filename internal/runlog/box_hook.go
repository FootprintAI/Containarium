package runlog

import (
	"fmt"
	"io"
	"strings"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// WriteBoxHook renders a GetBoxHook answer for `containarium code hook` and
// the code_hook tool (#4336).
func WriteBoxHook(w io.Writer, box string, r *pb.GetBoxHookResponse) error {
	out := fmt.Sprintf("box:     %s\nstatus:  %s\n", box,
		strings.ToLower(strings.TrimPrefix(r.GetStatus().String(), "BOX_HOOK_STATUS_")))
	if v := r.GetVersion(); v != "" {
		out += fmt.Sprintf("version: %s\n", v)
	}
	if s := r.GetSha256(); s != "" {
		out += fmt.Sprintf("sha256:  %s\n", s)
	}
	_, err := io.WriteString(w, out)
	return err
}

// WriteBoxHookRefresh renders a RefreshBoxHook answer for `containarium code
// hook refresh` and the code_hook_refresh tool (#4481).
func WriteBoxHookRefresh(w io.Writer, box string, r *pb.RefreshBoxHookResponse) error {
	_, err := fmt.Fprintf(w, "box:     %s\nbefore:  %s\nafter:   %s\n", box, boxHookSummary(r.GetBefore()), boxHookSummary(r.GetAfter()))
	return err
}

func boxHookSummary(r *pb.GetBoxHookResponse) string {
	status := strings.ToLower(strings.TrimPrefix(r.GetStatus().String(), "BOX_HOOK_STATUS_"))
	if v := r.GetVersion(); v != "" {
		return status + " " + v
	}
	return status
}
