package server

import (
	"context"
	"errors"
	"fmt"
	"log"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/secrets"
	"github.com/footprintai/containarium/pkg/core/container"
	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// SetSecretsStore wires the tenant-secrets backend onto the server.
// Called from dual_server.go after the Postgres connection + master
// key have been resolved — at startup, or by the late install after a
// degraded start (#3327), which is why it is an atomic swap: it may
// land while RPCs are being served. Nil store keeps the SecretsService
// RPCs returning Unavailable (--standalone daemons).
func (s *ContainerServer) SetSecretsStore(store *secrets.Store) {
	s.secretsStoreRef.Store(store)
}

// loadSecretsStore returns the current tenant-secrets backend, nil when
// none is installed. Every reader goes through it, and a caller that
// both checks and uses the store loads it once.
func (s *ContainerServer) loadSecretsStore() *secrets.Store {
	return s.secretsStoreRef.Load()
}

// SetSecret creates or updates a tenant secret. Idempotent —
// repeated calls with the same (username, name) bump the version
// and replace the value. Admin JWT required (design decision #3).
func (s *ContainerServer) SetSecret(ctx context.Context, req *pb.SetSecretRequest) (*pb.SetSecretResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeSecretsWrite); err != nil {
		return nil, err
	}
	store := s.loadSecretsStore()
	if store == nil {
		return nil, status.Error(codes.Unavailable, "secrets store not configured on this daemon")
	}
	if req.Username == "" {
		return nil, status.Error(codes.InvalidArgument, "username is required")
	}
	if err := auth.AuthorizeSecretTenant(ctx, req.Username, auth.ScopeSecretsWrite); err != nil {
		return nil, err
	}

	delivery, err := resolveDelivery(req.DeliveryMode, req.Delivery) //nolint:staticcheck // req.Delivery is deprecated but still accepted
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}

	meta, err := store.Set(ctx, req.Username, req.Name, req.Value, delivery)
	if err != nil {
		return nil, mapSecretError(err)
	}

	// Audit. Never log the value.
	log.Printf("[secrets] set %q/%q version=%d delivery=%s", req.Username, req.Name, meta.Version, meta.Delivery)

	msg := "secret created"
	if meta.Version > 1 {
		msg = fmt.Sprintf("secret updated to version %d", meta.Version)
	}
	return &pb.SetSecretResponse{
		Message: msg,
		Secret:  toProtoSecretMetadata(meta),
	}, nil
}

// GetSecret returns the decrypted plaintext value. Always
// audit-logged — every gRPC call on this server produces an
// audit_logs row via audit.GRPCInterceptor (dual_server.go), regardless
// of transport (native gRPC or REST through grpc-gateway); the
// log.Printf below is a separate, non-persistent operational log line,
// not the audit mechanism itself (#1605). The agent / operator sees
// what they wrote (decision #6); v2 layers a per-secret read_via_api
// flag for write-only rotation.
func (s *ContainerServer) GetSecret(ctx context.Context, req *pb.GetSecretRequest) (*pb.GetSecretResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeSecretsRead); err != nil {
		return nil, err
	}
	store := s.loadSecretsStore()
	if store == nil {
		return nil, status.Error(codes.Unavailable, "secrets store not configured on this daemon")
	}
	if req.Username == "" {
		return nil, status.Error(codes.InvalidArgument, "username is required")
	}
	if err := auth.AuthorizeSecretTenant(ctx, req.Username, auth.ScopeSecretsRead); err != nil {
		return nil, err
	}

	meta, value, err := store.Get(ctx, req.Username, req.Name)
	if err != nil {
		if errors.Is(err, secrets.ErrBrokerOnly) {
			// Write-only by design: the metadata is real, the value
			// isn't returned regardless of the caller's scopes.
			log.Printf("[secrets] get %q/%q version=%d delivery=broker (write-only, no value returned)",
				req.Username, req.Name, meta.Version)
			return &pb.GetSecretResponse{Secret: toProtoSecretMetadata(meta)}, nil
		}
		return nil, mapSecretError(err)
	}

	log.Printf("[secrets] get %q/%q version=%d", req.Username, req.Name, meta.Version)
	return &pb.GetSecretResponse{
		Secret: toProtoSecretMetadata(meta),
		Value:  value,
	}, nil
}

// ListSecrets returns metadata for every secret owned by the
// tenant. Values are never returned by this path.
func (s *ContainerServer) ListSecrets(ctx context.Context, req *pb.ListSecretsRequest) (*pb.ListSecretsResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeSecretsRead); err != nil {
		return nil, err
	}
	store := s.loadSecretsStore()
	if store == nil {
		return nil, status.Error(codes.Unavailable, "secrets store not configured on this daemon")
	}
	if req.Username == "" {
		return nil, status.Error(codes.InvalidArgument, "username is required")
	}
	if err := auth.AuthorizeSecretTenant(ctx, req.Username, auth.ScopeSecretsRead); err != nil {
		return nil, err
	}

	list, err := store.List(ctx, req.Username)
	if err != nil {
		return nil, mapSecretError(err)
	}

	out := make([]*pb.SecretMetadata, 0, len(list))
	for i := range list {
		out = append(out, toProtoSecretMetadata(&list[i]))
	}
	return &pb.ListSecretsResponse{Secrets: out}, nil
}

// DeleteSecret removes a single secret. Does NOT cascade-clean
// env-var stamps on running containers — callers invoke
// RefreshSecrets if they want the change to reach a running
// process.
func (s *ContainerServer) DeleteSecret(ctx context.Context, req *pb.DeleteSecretRequest) (*pb.DeleteSecretResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeSecretsWrite); err != nil {
		return nil, err
	}
	store := s.loadSecretsStore()
	if store == nil {
		return nil, status.Error(codes.Unavailable, "secrets store not configured on this daemon")
	}
	if req.Username == "" {
		return nil, status.Error(codes.InvalidArgument, "username is required")
	}
	if err := auth.AuthorizeSecretTenant(ctx, req.Username, auth.ScopeSecretsWrite); err != nil {
		return nil, err
	}

	if err := store.Delete(ctx, req.Username, req.Name); err != nil {
		return nil, mapSecretError(err)
	}

	log.Printf("[secrets] delete %q/%q", req.Username, req.Name)
	return &pb.DeleteSecretResponse{
		Message: fmt.Sprintf("secret %s deleted", req.Name),
	}, nil
}

// RefreshSecrets re-stamps the LXC's environment.<NAME> config
// keys from the current secret-store state for the tenant. Running
// processes keep their old env (POSIX semantics); new execs see
// the refreshed values.
func (s *ContainerServer) RefreshSecrets(ctx context.Context, req *pb.RefreshSecretsRequest) (*pb.RefreshSecretsResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeSecretsWrite); err != nil {
		return nil, err
	}
	if s.loadSecretsStore() == nil {
		return nil, status.Error(codes.Unavailable, "secrets store not configured on this daemon")
	}
	if req.Username == "" {
		return nil, status.Error(codes.InvalidArgument, "username is required")
	}
	if err := auth.AuthorizeSecretTenant(ctx, req.Username, auth.ScopeSecretsWrite); err != nil {
		return nil, err
	}

	res, err := s.stampSecrets(ctx, req.Username)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "refresh secrets: %v", err)
	}

	log.Printf("[secrets] refresh %q: stamped=%d deferred=%d", req.Username, res.Delivered, res.Deferred)
	return refreshSecretsResponse(s.boxes().Kind(), req.Username, res), nil
}

// SetTenantKMSKey sets or clears a tenant's per-tenant KEK for secrets
// envelope encryption, re-wrapping their existing secrets (#1630).
//
// Unlike every other RPC in this file, this does NOT use
// AuthorizeSecretTenant's self-access exception: admin role + the
// secrets:write scope granted EXPLICITLY on the token are required
// unconditionally, even when the caller's own subject happens to equal
// req.Username. Changing which key encrypts a tenant's secrets is a
// privileged operation performed on a tenant's behalf in this
// platform's actual usage (the cloud control plane, not the tenant
// itself) — see SetTenantKMSKeyRequest's proto comment.
func (s *ContainerServer) SetTenantKMSKey(ctx context.Context, req *pb.SetTenantKMSKeyRequest) (*pb.SetTenantKMSKeyResponse, error) {
	// Auth runs FIRST, before the store/argument checks below — an
	// unauthenticated or under-privileged caller must not be able to
	// learn whether this daemon even has a secrets store configured,
	// or probe argument validation (CodeRabbit finding on #1631).
	_, roles, ok := auth.SubjectFromGRPCContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "no authenticated subject in request context")
	}
	if !auth.HasRole(roles, auth.RoleAdmin) {
		return nil, status.Error(codes.PermissionDenied, "SetTenantKMSKey requires the admin role")
	}
	scopes, _ := auth.ScopesFromGRPCContext(ctx)
	if !auth.HasExplicitScope(scopes, auth.ScopeSecretsWrite) {
		return nil, status.Error(codes.PermissionDenied,
			"SetTenantKMSKey requires the "+auth.ScopeSecretsWrite+
				" scope to be granted explicitly on this token; the admin role alone does not imply it "+
				"(re-mint with `containarium token generate --scopes "+auth.ScopeSecretsWrite+" ...`)")
	}

	store := s.loadSecretsStore()
	if store == nil {
		return nil, status.Error(codes.Unavailable, "secrets store not configured on this daemon")
	}
	if req.Username == "" {
		return nil, status.Error(codes.InvalidArgument, "username is required")
	}

	if err := store.SetTenantKMSKey(ctx, req.Username, req.KekResourceName); err != nil {
		return nil, mapSecretError(err)
	}

	hasTenantKey := req.KekResourceName != ""
	msg := fmt.Sprintf("tenant %s's KMS key override cleared; new secrets use the shared KEK, existing ones keep their current key", req.Username)
	if hasTenantKey {
		msg = fmt.Sprintf("tenant %s now on its own KMS key", req.Username)
	}
	// Audit. Never log the key resource name's full path isn't
	// sensitive (GCP resource names aren't secrets), but keep the log
	// line's shape consistent with the other secrets RPCs regardless.
	log.Printf("[secrets] set-tenant-kms-key %q has_tenant_key=%v", req.Username, hasTenantKey)
	return &pb.SetTenantKMSKeyResponse{
		Message:      msg,
		HasTenantKey: hasTenantKey,
	}, nil
}

// stampSecretsOnLXC reads every secret owned by `username`,
// decrypts, and `incus config set environment.<NAME>=<value>`s
// each one onto `<username>-container`. Used by RefreshSecrets
// directly and called from CreateContainer / StartContainer once
// phase 4 wires them up.
//
// Best-effort on a per-key basis for env, compose and file writes: if
// one stamp fails (e.g. container doesn't exist), the rest still
// proceed. The exception is preparing /run/secrets for file-mode rows
// (#4195): when that fails the error is returned alongside the count
// of rows that were delivered. A box that is not running is not an
// error: its file and compose rows cannot be written, so they are
// counted as deferred (#4209, #4246).
//
// Phase 4.3 — dispatches per-secret based on the delivery
// mode. "env" rows stamp via incus config (as before); "file"
// rows write to /run/secrets/<NAME> inside the container with
// mode 0400. /run is tmpfs on every distro the daemon
// supports, so file-mode secrets get the in-memory ephemeral
// disposal property for free: when the container stops, the
// tmpfs evaporates and the plaintext is gone.
//
// File-mode secrets must be re-stamped on every container
// start (since the tmpfs file doesn't survive a stop/start),
// which the daemon already does at CreateContainer +
// StartContainer + RefreshSecrets call sites.
func (s *ContainerServer) stampSecretsOnLXC(ctx context.Context, username string) (stampResult, error) {
	store := s.loadSecretsStore()
	if store == nil {
		return stampResult{}, errors.New("secrets store not configured")
	}
	secretMap, err := store.LoadAllForUserWithDelivery(ctx, username)
	if err != nil {
		return stampResult{}, fmt.Errorf("load secrets: %w", err)
	}

	return deliverSecretsToLXC(s.manager, username+"-container", username, secretMap)
}

// lxcSecretsBox is the part of container.Manager that secrets delivery uses.
type lxcSecretsBox interface {
	Exec(containerName string, command []string) error
	WriteFile(containerName, path string, content []byte, mode string) error
	SetEnv(containerName, key, value string) error
	WriteEnvFile(containerName string, f container.EnvFile, env map[string]string) error
	RemoveEnvFile(containerName string, f container.EnvFile) error
	GetInfo(containerName string) (*incus.ContainerInfo, error)
}

// deliverSecretsToLXC writes the decrypted secrets into the box. It returns
// what was delivered and deferred; the error is non-nil when /run/secrets
// could not be prepared even in root-only mode, so the file-mode rows could
// not be delivered at all (#4195). The result still reports the other rows.
func deliverSecretsToLXC(box lxcSecretsBox, containerName, username string, secretMap map[string]secrets.SecretValue) (stampResult, error) {
	var res stampResult
	var prepErr error

	// File mode needs the /run/secrets directory present and
	// mode-tight before we write into it. Do this once per
	// stamp pass if any file-mode rows exist. Failure is
	// fatal for THIS pass (any file-mode write below would
	// fail anyway), so we surface and count those rows as
	// not stamped.
	hasFileMode, hasCompose := false, false
	for _, v := range secretMap {
		switch v.Delivery {
		case secrets.DeliveryFile:
			hasFileMode = true
		case secrets.DeliveryCompose:
			hasCompose = true
		}
	}
	// A box that is not running cannot exec, so file and compose rows cannot
	// be written now (#4209, #4246). An unknown state falls through to the
	// attempt, so a real failure is still reported.
	notRunning := false
	if hasFileMode || hasCompose {
		if info, err := box.GetInfo(containerName); err == nil && info != nil && info.State != "Running" {
			log.Printf("[secrets] %q is not running (%s): file-mode and compose secrets are deferred", containerName, info.State)
			notRunning = true
			hasFileMode = false
			res.BoxState = info.State
		}
	}
	if hasFileMode {
		// mkdir + chmod is idempotent. Phase B-2 (audit
		// C-MED-4 polish) — the dir is mode 0750
		// root:<username> so the tenant's process group
		// can traverse it but no other user can. /run is
		// tmpfs on systemd distros so this dir vanishes on
		// container stop — that's the design.
		//
		// Username lookup: the container's tenant user is
		// `<username>` by convention (created at
		// CreateContainer time). chown's by-name form
		// resolves it via the container's /etc/passwd; if
		// the user doesn't exist (e.g. early-boot race or
		// a container provisioned outside the daemon) the
		// chown errors and we fall back to root-only mode
		// 0700 + file 0400, same as Phase B-1.
		prepCmd := fmt.Sprintf(
			"mkdir -p /run/secrets && chown root:%s /run/secrets && chmod 0750 /run/secrets",
			username,
		)
		if err := box.Exec(containerName, []string{"sh", "-c", prepCmd}); err != nil {
			log.Printf("[secrets] tenant chown on /run/secrets failed for %q (%v) — falling back to root-only mode", containerName, err)
			// Fallback: root-only dir. Files will be
			// 0400 root, app must run as root or use
			// sudo. Better than failing the whole stamp.
			if err := box.Exec(containerName, []string{"sh", "-c",
				"mkdir -p /run/secrets && chmod 0700 /run/secrets",
			}); err != nil {
				log.Printf("[secrets] failed to prepare /run/secrets on %q: %v (file-mode rows will be skipped)", containerName, err)
				hasFileMode = false
				prepErr = fmt.Errorf("prepare /run/secrets on %q: file-mode secrets not delivered: %w", containerName, err)
			}
		}
	}

	// compose-delivery secrets are batched into a single dotenv file
	// (written once, after the loop) for docker-compose `env_file:`
	// consumption — the same mechanism OTel uses (#491/#492).
	composeEnv := map[string]string{}

	for k, sv := range secretMap {
		switch sv.Delivery {
		case secrets.DeliveryCompose:
			if notRunning {
				res.Deferred++
				continue
			}
			// Counted below, once the dotenv file is written.
			composeEnv[k] = sv.Value
			continue
		case secrets.DeliveryFile:
			if notRunning {
				res.Deferred++
			}
			if !hasFileMode {
				continue
			}
			path := "/run/secrets/" + k
			// Write the file mode 0400 (root-only). The
			// post-write chown/chmod below relaxes the
			// group bit so the tenant user can read.
			// We do that as a separate exec rather than
			// passing uid/gid to WriteFile because the
			// container's /etc/passwd is the source of
			// truth for the UID; resolving it server-side
			// would be fragile.
			if err := box.WriteFile(containerName, path, []byte(sv.Value), "0400"); err != nil {
				log.Printf("[secrets] failed to write file-mode %q on %q: %v (continuing)", k, containerName, err)
				continue
			}
			// Try the chown+chmod fix-up. Best-effort —
			// if the tenant user doesn't exist, the
			// stamp still succeeds at the file level
			// (visible to root) and the operator can
			// debug from the warning.
			fixupCmd := fmt.Sprintf(
				"chown root:%s %q && chmod 0440 %q",
				username, path, path,
			)
			if err := box.Exec(containerName, []string{"sh", "-c", fixupCmd}); err != nil {
				log.Printf("[secrets] chown/chmod %q on %q failed (%v) — file stays root-only 0400", k, containerName, err)
			}
		default: // env (and any unknown future mode falls back to env semantics)
			if err := box.SetEnv(containerName, k, sv.Value); err != nil {
				log.Printf("[secrets] failed to stamp %q on %q: %v (continuing)", k, containerName, err)
				continue
			}
		}
		res.Delivered++
	}

	// Deliver (or tear down) the compose dotenv file once for the whole
	// tenant. WriteEnvFile is a no-op for an empty map, so the explicit
	// Remove on the empty branch is what cleans up a stale file after
	// the last compose secret is deleted or switched to another mode.
	if len(composeEnv) > 0 {
		if err := box.WriteEnvFile(containerName, container.SecretsEnvFile, composeEnv); err != nil {
			log.Printf("[secrets] failed to write compose env_file on %q: %v", containerName, err)
		} else {
			res.Delivered += len(composeEnv)
		}
	} else if !hasCompose {
		if err := box.RemoveEnvFile(containerName, container.SecretsEnvFile); err != nil {
			log.Printf("[secrets] failed to remove compose env_file on %q: %v (best-effort)", containerName, err)
		}
	}

	return res, prepErr
}

// mapSecretError maps store errors to gRPC status codes. Centralized
// so the RPC methods in this file stay short.
func mapSecretError(err error) error {
	if errors.Is(err, secrets.ErrNotFound) {
		return status.Error(codes.NotFound, "secret not found")
	}
	// The model gateway's reserved per-owner key namespace (#1725,
	// `__gateway/<key_owner>/<provider>`). To the TENANT secrets API that
	// username is not a tenant, so NotFound is the honest answer — and it says
	// nothing about the namespace existing. Without this the guard surfaced as
	// Internal, which reads as a daemon fault rather than a refusal. (#1726)
	if errors.Is(err, secrets.ErrReservedNamespace) {
		return status.Error(codes.NotFound, "no such tenant")
	}
	if errors.Is(err, secrets.ErrTenantKMSNotSupported) {
		return status.Error(codes.FailedPrecondition, err.Error())
	}
	if errors.Is(err, secrets.ErrBrokerModeImmutable) {
		return status.Error(codes.FailedPrecondition, err.Error())
	}
	// pkg/core/secrets validation errors carry the right message for
	// the caller — surface as InvalidArgument.
	msg := err.Error()
	if isValidationError(msg) {
		return status.Error(codes.InvalidArgument, msg)
	}
	return status.Errorf(codes.Internal, "%v", err)
}

// isValidationError returns true for the small set of validation
// errors from pkg/core/secrets. Cheap substring match — these
// errors are stable strings.
func isValidationError(msg string) bool {
	keywords := []string{
		"name must match",
		"value exceeds",
		"username is required",
	}
	for _, kw := range keywords {
		if containsCI(msg, kw) {
			return true
		}
	}
	return false
}

// containsCI is a tiny case-insensitive substring check that avoids
// pulling in strings.ToLower / Contains for one match each — keeps
// this file's dep footprint local.
func containsCI(haystack, needle string) bool {
	if len(needle) > len(haystack) {
		return false
	}
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if lowerEqual(haystack[i:i+len(needle)], needle) {
			return true
		}
	}
	return false
}

func lowerEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if 'A' <= ca && ca <= 'Z' {
			ca += 32
		}
		if 'A' <= cb && cb <= 'Z' {
			cb += 32
		}
		if ca != cb {
			return false
		}
	}
	return true
}

// toProtoSecretMetadata converts the storage-layer struct to the
// proto-facing one. Times become RFC3339 strings (proto avoids
// timestamppb for consistency with the rest of the secrets surface).
func toProtoSecretMetadata(m *secrets.SecretMetadata) *pb.SecretMetadata {
	if m == nil {
		return nil
	}
	return &pb.SecretMetadata{
		Username:  m.Username,
		Name:      m.Name,
		Version:   m.Version,
		CreatedAt: m.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"),
		UpdatedAt: m.UpdatedAt.UTC().Format("2006-01-02T15:04:05Z"),
		// Both forms are always populated and always agree: the enum is
		// the contract, the string keeps existing REST/MCP clients working.
		Delivery:     m.Delivery, //nolint:staticcheck // deprecated but still served
		DeliveryMode: deliveryToProto(m.Delivery),
	}
}
