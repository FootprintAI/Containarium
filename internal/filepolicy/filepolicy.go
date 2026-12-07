// Package filepolicy holds what the CLI (`containarium security file-policy`)
// and the platform MCP tools share: parsing a policy from typed input into the
// generated request, and rendering the response. Both consumers call these
// functions, so the CLI stays the canonical interface and the MCP tools are thin
// wrappers over it (#4006, design #4002); neither can drift from the other.
package filepolicy

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// ParseOp maps the spelling open|exec (any case) to the proto enum.
func ParseOp(s string) (pb.FilePolicyOp, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "open":
		return pb.FilePolicyOp_FILE_POLICY_OP_OPEN, nil
	case "exec":
		return pb.FilePolicyOp_FILE_POLICY_OP_EXEC, nil
	}
	return pb.FilePolicyOp_FILE_POLICY_OP_UNSPECIFIED, fmt.Errorf("unknown operation %q: allowed values are open, exec", s)
}

// ParseMode maps log-only|enforce (any case, "-" or "_") to the proto enum.
// UNSPECIFIED is not a value an operator can ask for: omit the mode to inherit.
func ParseMode(s string) (pb.FilePolicyMode, error) {
	switch strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), "_", "-")) {
	case "log-only":
		return pb.FilePolicyMode_FILE_POLICY_MODE_LOG_ONLY, nil
	case "enforce":
		return pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE, nil
	}
	return pb.FilePolicyMode_FILE_POLICY_MODE_UNSPECIFIED, fmt.Errorf("invalid mode %q: allowed values are log-only, enforce", s)
}

// ParseEntry reads "OP:PATH" or "OP:PATH=EXE[,EXE...]", for example
// "open:/home/u/.ssh/id_ed25519=/usr/bin/ssh" or "exec:/usr/bin/nc". The paths
// are validated by the daemon (clean, absolute); only the shape is checked here.
func ParseEntry(spec string) (*pb.FilePolicyEntry, error) {
	opName, rest, ok := strings.Cut(spec, ":")
	if !ok {
		return nil, fmt.Errorf("invalid entry %q: want OP:PATH or OP:PATH=EXE,EXE (for example open:/etc/shadow)", spec)
	}
	op, err := ParseOp(opName)
	if err != nil {
		return nil, err
	}
	path, exes, hasExes := strings.Cut(rest, "=")
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("invalid entry %q: the path is empty", spec)
	}
	e := &pb.FilePolicyEntry{Path: path, Op: op}
	if hasExes {
		for _, x := range strings.Split(exes, ",") {
			if strings.TrimSpace(x) == "" {
				return nil, fmt.Errorf("invalid entry %q: empty allowed executable", spec)
			}
			e.AllowedExes = append(e.AllowedExes, strings.TrimSpace(x))
		}
	}
	return e, nil
}

// SetInput is the typed shape of a `file-policy set` call, whichever front end
// decoded it. Mode is empty to inherit.
type SetInput struct {
	Mode          string
	Entries       []string
	Container     string
	ClearOverride bool
	// ExecAllow is PATH or PATH=SHA256 per admitted program; giving any makes
	// the box an exec allow-list box (#4009).
	ExecAllow []string
}

// BuildSetRequest validates in and builds the request. A policy replaces the
// stored one wholesale, so a Set that gives entries names ALL of them.
func BuildSetRequest(in SetInput) (*pb.SetFilePolicyRequest, error) {
	req := &pb.SetFilePolicyRequest{Container: in.Container}
	if in.ClearOverride {
		if in.Container == "" {
			return nil, fmt.Errorf("clear requires a container (only overrides can be cleared)")
		}
		if in.Mode != "" || len(in.Entries) > 0 || len(in.ExecAllow) > 0 {
			return nil, fmt.Errorf("clear cannot be combined with a mode or entries")
		}
		req.ClearOverride = true
		return req, nil
	}
	if len(in.ExecAllow) > 0 && in.Container == "" {
		return nil, fmt.Errorf("an exec allow list is set per container: give --container")
	}
	if in.Mode == "" && len(in.Entries) == 0 && len(in.ExecAllow) == 0 {
		return nil, fmt.Errorf("nothing to set: give a mode, entries, or clear an override")
	}
	pol := &pb.FilePolicy{}
	if in.Mode != "" {
		m, err := ParseMode(in.Mode)
		if err != nil {
			return nil, err
		}
		pol.Mode = m
	}
	seen := map[string]bool{}
	for _, spec := range in.Entries {
		e, err := ParseEntry(spec)
		if err != nil {
			return nil, err
		}
		key := e.GetOp().String() + " " + e.GetPath()
		if seen[key] {
			return nil, fmt.Errorf("entry %q is listed twice", e.GetPath())
		}
		seen[key] = true
		pol.Entries = append(pol.Entries, e)
	}
	for _, spec := range in.ExecAllow {
		path, digest, hasDigest := strings.Cut(spec, "=")
		if strings.TrimSpace(path) == "" || (hasDigest && digest == "") {
			return nil, fmt.Errorf("invalid exec-allow %q: want PATH or PATH=SHA256", spec)
		}
		pol.ExecMode = pb.FilePolicyExecMode_FILE_POLICY_EXEC_MODE_ALLOW_LIST
		pol.ExecAllow = append(pol.ExecAllow, &pb.FilePolicyExecAdmit{Path: path, Sha256: strings.ToLower(digest)})
	}
	req.Policy = pol
	return req, nil
}

func modeLabel(m pb.FilePolicyMode) string {
	return strings.TrimPrefix(m.String(), "FILE_POLICY_MODE_")
}

func opLabel(o pb.FilePolicyOp) string {
	return strings.ToLower(strings.TrimPrefix(o.String(), "FILE_POLICY_OP_"))
}

func writePolicyBlock(w io.Writer, p *pb.FilePolicy) {
	fmt.Fprintf(w, "  Mode:  %s\n", modeLabel(p.GetMode()))
	if p.GetExecMode() == pb.FilePolicyExecMode_FILE_POLICY_EXEC_MODE_ALLOW_LIST {
		fmt.Fprintf(w, "  Exec allow list: %d file(s); nothing else runs\n", len(p.GetExecAllow()))
		for _, a := range p.GetExecAllow() {
			fmt.Fprintf(w, "    %s  sha256:%s\n", EscapeControl(a.GetPath()), EscapeControl(a.GetSha256()))
		}
	}
	if len(p.GetEntries()) == 0 {
		fmt.Fprintln(w, "  (no entries)")
		return
	}
	for _, e := range p.GetEntries() {
		line := fmt.Sprintf("  %s  %s", opLabel(e.GetOp()), e.GetPath())
		if len(e.GetAllowedExes()) > 0 {
			line += "  (allowed: " + strings.Join(e.GetAllowedExes(), ", ") + ")"
		}
		fmt.Fprintln(w, line)
	}
}

// RenderPolicy prints a Get response the way the CLI shows it.
func RenderPolicy(w io.Writer, container string, r *pb.GetFilePolicyResponse) {
	if container == "" {
		fmt.Fprintln(w, "Backend default")
	} else {
		fmt.Fprintf(w, "Container: %s\n", container)
	}
	switch {
	case r.GetPolicy() == nil && container == "":
		fmt.Fprintln(w, "Stored:    (none; the built-in default applies)")
	case r.GetPolicy() == nil:
		fmt.Fprintln(w, "Stored:    (none; inherits the backend default)")
	case r.GetIsOverride():
		fmt.Fprintf(w, "Stored:    %s (override)\n", modeLabel(r.GetPolicy().GetMode()))
	default:
		fmt.Fprintf(w, "Stored:    %s\n", modeLabel(r.GetPolicy().GetMode()))
	}
	fmt.Fprintln(w, "Effective:")
	writePolicyBlock(w, r.GetEffective())
}

// RenderSet prints a Set response.
func RenderSet(w io.Writer, container string, cleared bool, r *pb.SetFilePolicyResponse) {
	if cleared {
		fmt.Fprintf(w, "Cleared override on %s.\n", container)
	} else {
		fmt.Fprintln(w, "File policy updated.")
	}
	fmt.Fprintln(w, "Effective:")
	writePolicyBlock(w, r.GetEffective())
}

// RenderEvent is one line of `file-policy events`.
func RenderEvent(ev *pb.FilePolicyEvent) string {
	decision := strings.TrimPrefix(ev.GetDecision().String(), "FILE_POLICY_DECISION_")
	at := ""
	if ev.GetAt() != nil {
		at = ev.GetAt().AsTime().UTC().Format("15:04:05") + " "
	}
	path := EscapeControl(ev.GetPolicyPath())
	if path == "" {
		path = fmt.Sprintf("(unlisted file, inode %d)", ev.GetInode())
	}
	return fmt.Sprintf("%s%s %s %s %s pid=%d comm=%s", at, EscapeControl(ev.GetContainer()), decision, opLabel(ev.GetOp()),
		path, ev.GetPid(), EscapeControl(ev.GetComm()))
}

// EscapeControl shows non-printable and invalid-UTF-8 text as \x / \u escapes.
// The container name, the policy path and comm come from a tenant who has root in
// its box, so none of them may reach a terminal raw.
func EscapeControl(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (unicode.IsPrint(r) || r == ' ') && r != utf8.RuneError {
			b.WriteRune(r)
			continue
		}
		q := strconv.QuoteToASCII(string(r))
		b.WriteString(q[1 : len(q)-1])
	}
	return b.String()
}
