package wafpolicy

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/footprintai/containarium/internal/waf/vpatch"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Client side of VirtualPatchService (#4105), shared by `containarium waf
// patch` and, later, the MCP tools that wrap it.

// VirtualPatchAPI is VirtualPatchService as the gRPC and HTTP clients expose it.
type VirtualPatchAPI interface {
	CreateVirtualPatch(req *pb.CreateVirtualPatchRequest) (*pb.CreateVirtualPatchResponse, error)
	ListVirtualPatches(req *pb.ListVirtualPatchesRequest) (*pb.ListVirtualPatchesResponse, error)
	GetVirtualPatch(req *pb.GetVirtualPatchRequest) (*pb.GetVirtualPatchResponse, error)
	DeleteVirtualPatch(req *pb.DeleteVirtualPatchRequest) (*pb.DeleteVirtualPatchResponse, error)
}

// PatchScopeNotice is what a virtual patch covers, printed with every read: it
// is a stopgap, not a fix.
const PatchScopeNotice = "A virtual patch matches common forms of the exploit only: a determined attacker can get past it, " +
	"and it is not a substitute for upgrading. Upgrade the package.\n" +
	"Scope: only HTTP requests to this hostname through the ingress proxy, request bodies up to 128 KiB. " +
	"Not box-to-box traffic, gRPC, TCP or TLS passthrough routes, or the box's other hostnames.\n" +
	"Known gaps, for example: compressed request bodies; base64 or quoted-printable multipart parts; " +
	"XML entities a document declares, or CDATA, comments and processing instructions inside the token; " +
	"a value encoded or escaped more times than the rule decodes it; " +
	"base64 the application decodes (Authorization: Basic, encoded header words, form or query values); " +
	"YAML-only escapes and folded scalars; request trailers."

// MaxPatchLifetime is the longest a patch may live.
const MaxPatchLifetime = 90 * 24 * time.Hour

// ParsePatchLifetime reads --expires: whole days ("14d") or a Go duration
// ("36h"). Empty is 0, which the server takes as its 14-day default.
func ParsePatchLifetime(s string) (time.Duration, error) {
	if s == "" {
		return 0, nil
	}
	var d time.Duration
	if days, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.Atoi(days)
		if err != nil {
			return 0, fmt.Errorf("--expires %q: want whole days like 14d, or a duration like 36h", s)
		}
		d = time.Duration(n) * 24 * time.Hour
	} else {
		var err error
		if d, err = time.ParseDuration(s); err != nil {
			return 0, fmt.Errorf("--expires %q: want whole days like 14d, or a duration like 36h", s)
		}
	}
	if d <= 0 || d > MaxPatchLifetime {
		return 0, fmt.Errorf("--expires %q: must be more than 0 and at most 90d", s)
	}
	return d, nil
}

func patchStateName(s pb.VirtualPatchState) string {
	return strings.TrimPrefix(s.String(), "VIRTUAL_PATCH_STATE_")
}

func patchTime(p interface{ AsTime() time.Time }) string {
	return p.AsTime().UTC().Format(time.RFC3339)
}

// PrintPatch prints one patch and its scope.
func PrintPatch(w io.Writer, p *pb.VirtualPatch) error {
	release := "released early when two package scans confirm the fix"
	if !p.GetReleaseOnFix() {
		release = "kept until it expires"
	}
	state := patchStateName(p.GetState())
	if r := p.GetStateReason(); r != "" {
		state += " (" + r + ")"
	}
	_, err := fmt.Fprintf(w, `Virtual patch %s
  Host:       %s (tenant %s, container %s)
  CVE:        %s, from finding %d
  State:      %s
  Expires:    %s, %s
  Created:    %s by %s
`, p.GetId(), p.GetHost(), p.GetTenant(), p.GetContainerName(), p.GetCveId(), p.GetFindingId(), state,
		patchTime(p.GetExpiresAt()), release, patchTime(p.GetCreatedAt()), p.GetCreatedBy())
	if err != nil {
		return err
	}
	if e, lerr := vpatch.Lookup(p.GetCveId()); lerr == nil {
		if e.AlsoRefuses != "" {
			if _, err := fmt.Fprintf(w, "  Also refuses: %s\n", e.AlsoRefuses); err != nil {
				return err
			}
		}
		if e.KnownGaps != "" {
			if _, err := fmt.Fprintf(w, "  Known gaps for %s: %s\n", e.CVE, e.KnownGaps); err != nil {
				return err
			}
		}
	}
	_, err = fmt.Fprintln(w, PatchScopeNotice)
	return err
}

// PrintPatches prints a table of patches and their scope.
func PrintPatches(w io.Writer, ps []*pb.VirtualPatch) error {
	if len(ps) == 0 {
		_, err := fmt.Fprintln(w, "No virtual patches.")
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "ID\tHOST\tCVE\tSTATE\tEXPIRES\tTENANT")
	for _, p := range ps {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", p.GetId(), p.GetHost(), p.GetCveId(),
			patchStateName(p.GetState()), patchTime(p.GetExpiresAt()), p.GetTenant())
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	_, err := fmt.Fprintln(w, PatchScopeNotice)
	return err
}
