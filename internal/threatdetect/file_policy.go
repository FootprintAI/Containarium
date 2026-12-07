package threatdetect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"strings"
	"sync"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/footprintai/containarium/internal/app"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// The per-box file policy (#4002, slice #4005): which paths a box may not open
// or execute, and which executables are excepted. Stored like the process
// policy (backend default plus per-container override) and resolved
// override -> default -> built-in {LOG_ONLY, no entries}.

const (
	// FilePolicyKey is the DaemonConfigStore key of the backend default.
	FilePolicyKey = "threatdetect.file_policy"

	// MaxFilePolicyEntries bounds one policy. The kernel key map is shared by
	// every box, so a single policy may not be able to claim all of it; the
	// daemon rejects a write that does not fit instead of truncating it.
	MaxFilePolicyEntries = 1024

	// maxFilePolicyPath is the longest path accepted (PATH_MAX).
	maxFilePolicyPath = 4096
)

// ErrFilePolicyTooLarge marks a policy with more than MaxFilePolicyEntries
// entries. The RPC layer turns it into FILE_POLICY_ERROR_KEY_MAP_FULL.
var ErrFilePolicyTooLarge = errors.New("file policy has too many entries")

// FilePolicyContainerKey is the DaemonConfigStore key of container's override.
func FilePolicyContainerKey(container string) string {
	return FilePolicyKey + ".container." + container
}

func validPolicyPath(kind, p string) error {
	switch {
	case p == "":
		return fmt.Errorf("%s must not be empty", kind)
	case len(p) > maxFilePolicyPath:
		return fmt.Errorf("%s is longer than %d bytes", kind, maxFilePolicyPath)
	case !strings.HasPrefix(p, "/"):
		return fmt.Errorf("%s %q must be an absolute path", kind, p)
	case path.Clean(p) != p:
		// Covers "..", "//", "/./" and a trailing slash: the key is the file's
		// inode, so the path only has to name one file unambiguously.
		return fmt.Errorf("%s %q must be a clean path (no .., //, ./ or trailing /)", kind, p)
	}
	return nil
}

// ValidateFilePolicy rejects a policy no level could apply.
func ValidateFilePolicy(p *pb.FilePolicy) error {
	if p == nil {
		return errors.New("policy is required")
	}
	if _, known := pb.FilePolicyMode_name[int32(p.GetMode())]; !known {
		return fmt.Errorf("mode %d is not a known FilePolicyMode", int32(p.GetMode()))
	}
	if len(p.GetEntries()) > MaxFilePolicyEntries {
		return fmt.Errorf("%w: %d entries, at most %d", ErrFilePolicyTooLarge, len(p.GetEntries()), MaxFilePolicyEntries)
	}
	for i, e := range p.GetEntries() {
		if err := validPolicyPath("entry path", e.GetPath()); err != nil {
			return fmt.Errorf("entry %d: %w", i, err)
		}
		if op := e.GetOp(); op != pb.FilePolicyOp_FILE_POLICY_OP_OPEN && op != pb.FilePolicyOp_FILE_POLICY_OP_EXEC {
			return fmt.Errorf("entry %d (%s): op must be OPEN or EXEC", i, e.GetPath())
		}
		for _, x := range e.GetAllowedExes() {
			if err := validPolicyPath("allowed exe", x); err != nil {
				return fmt.Errorf("entry %d (%s): %w", i, e.GetPath(), err)
			}
		}
	}
	return validateExecAllow(p)
}

func validateExecAllow(p *pb.FilePolicy) error {
	switch p.GetExecMode() {
	case pb.FilePolicyExecMode_FILE_POLICY_EXEC_MODE_UNSPECIFIED:
		if len(p.GetExecAllow()) > 0 {
			return errors.New("exec_allow needs exec_mode ALLOW_LIST")
		}
		return nil
	case pb.FilePolicyExecMode_FILE_POLICY_EXEC_MODE_ALLOW_LIST:
	default:
		return fmt.Errorf("exec_mode %d is not a known FilePolicyExecMode", int32(p.GetExecMode()))
	}
	if len(p.GetExecAllow()) == 0 {
		return errors.New("an exec allow list with nothing on it would stop the box running anything")
	}
	if len(p.GetExecAllow()) > MaxFilePolicyEntries {
		return fmt.Errorf("%w: %d admitted files, at most %d", ErrFilePolicyTooLarge, len(p.GetExecAllow()), MaxFilePolicyEntries)
	}
	for i, a := range p.GetExecAllow() {
		if err := validPolicyPath("admitted path", a.GetPath()); err != nil {
			return fmt.Errorf("exec_allow %d: %w", i, err)
		}
		if d := a.GetSha256(); d != "" {
			if raw, err := hex.DecodeString(d); err != nil || len(raw) != sha256.Size || d != strings.ToLower(d) {
				return fmt.Errorf("exec_allow %d (%s): sha256 must be %d lower-case hex characters", i, a.GetPath(), 2*sha256.Size)
			}
		}
	}
	return nil
}

// ResolveFilePolicy returns the effective policy: the override's mode if set,
// else the backend default's, else LOG_ONLY (an unset mode never enforces); the
// override's entries if it has any, else the default's. The result never aliases
// its inputs.
func ResolveFilePolicy(override, backend *pb.FilePolicy) *pb.FilePolicy {
	out := &pb.FilePolicy{Mode: pb.FilePolicyMode_FILE_POLICY_MODE_LOG_ONLY}
	if m := backend.GetMode(); m != pb.FilePolicyMode_FILE_POLICY_MODE_UNSPECIFIED {
		out.Mode = m
	}
	if m := override.GetMode(); m != pb.FilePolicyMode_FILE_POLICY_MODE_UNSPECIFIED {
		out.Mode = m
	}
	src := backend.GetEntries()
	if len(override.GetEntries()) > 0 {
		src = override.GetEntries()
	}
	for _, e := range src {
		out.Entries = append(out.Entries, proto.Clone(e).(*pb.FilePolicyEntry))
	}
	// The allow list is per box: only an override carries one.
	out.ExecMode = override.GetExecMode()
	for _, a := range override.GetExecAllow() {
		out.ExecAllow = append(out.ExecAllow, proto.Clone(a).(*pb.FilePolicyExecAdmit))
	}
	return out
}

// FilePolicyStore persists the backend default and per-container overrides as
// protojson in DaemonConfigStore (nil cfg: in memory for the process lifetime,
// like ProcessPolicyStore). An empty stored value means "unset".
type FilePolicyStore struct {
	cfg PolicyConfigStore

	mu  sync.Mutex
	mem map[string]string // used only when cfg == nil
}

// NewFilePolicyStore builds a store over cfg; nil cfg is in-memory only.
func NewFilePolicyStore(cfg PolicyConfigStore) *FilePolicyStore {
	return &FilePolicyStore{cfg: cfg, mem: make(map[string]string)}
}

// Default returns the stored backend default, or nil when none is stored.
func (s *FilePolicyStore) Default(ctx context.Context) (*pb.FilePolicy, error) {
	return s.get(ctx, FilePolicyKey)
}

// Override returns container's stored override, or nil when none is stored.
func (s *FilePolicyStore) Override(ctx context.Context, container string) (*pb.FilePolicy, error) {
	if container == "" {
		return nil, nil
	}
	return s.get(ctx, FilePolicyContainerKey(container))
}

// SetDefault stores the backend default, replacing it wholesale.
func (s *FilePolicyStore) SetDefault(ctx context.Context, p *pb.FilePolicy) error {
	if p.GetExecMode() != pb.FilePolicyExecMode_FILE_POLICY_EXEC_MODE_UNSPECIFIED {
		return errors.New("an exec allow list is set per container, not as the backend default")
	}
	return s.set(ctx, FilePolicyKey, p)
}

// SetOverride stores container's override, replacing it wholesale.
func (s *FilePolicyStore) SetOverride(ctx context.Context, container string, p *pb.FilePolicy) error {
	if container == "" {
		return errors.New("container is required for an override")
	}
	return s.set(ctx, FilePolicyContainerKey(container), p)
}

// ClearOverride removes container's override.
func (s *FilePolicyStore) ClearOverride(ctx context.Context, container string) error {
	if container == "" {
		return errors.New("container is required for an override")
	}
	return s.setRaw(ctx, FilePolicyContainerKey(container), "")
}

// Effective resolves the policy applied to container. A store failure is an
// error, never a silent fall-through to the built-in.
func (s *FilePolicyStore) Effective(ctx context.Context, container string) (*pb.FilePolicy, error) {
	backend, err := s.Default(ctx)
	if err != nil {
		return nil, err
	}
	override, err := s.Override(ctx, container)
	if err != nil {
		return nil, err
	}
	return ResolveFilePolicy(override, backend), nil
}

func (s *FilePolicyStore) get(ctx context.Context, key string) (*pb.FilePolicy, error) {
	var raw string
	if s.cfg == nil {
		s.mu.Lock()
		raw = s.mem[key]
		s.mu.Unlock()
	} else {
		v, err := s.cfg.Get(ctx, key)
		if err != nil {
			if errors.Is(err, app.ErrDaemonConfigNotFound) {
				return nil, nil
			}
			return nil, fmt.Errorf("threatdetect: read file policy %q: %w", key, err)
		}
		raw = v
	}
	if raw == "" {
		return nil, nil
	}
	var p pb.FilePolicy
	if err := protojson.Unmarshal([]byte(raw), &p); err != nil {
		return nil, fmt.Errorf("threatdetect: file policy %q is not valid protojson: %w", key, err)
	}
	return &p, nil
}

func (s *FilePolicyStore) set(ctx context.Context, key string, p *pb.FilePolicy) error {
	if err := ValidateFilePolicy(p); err != nil {
		return err
	}
	raw, err := protojson.Marshal(p)
	if err != nil {
		return fmt.Errorf("threatdetect: marshal file policy: %w", err)
	}
	return s.setRaw(ctx, key, string(raw))
}

func (s *FilePolicyStore) setRaw(ctx context.Context, key, raw string) error {
	if s.cfg == nil {
		s.mu.Lock()
		s.mem[key] = raw
		s.mu.Unlock()
		return nil
	}
	if err := s.cfg.Set(ctx, key, raw); err != nil {
		return fmt.Errorf("threatdetect: persist file policy %q: %w", key, err)
	}
	return nil
}
