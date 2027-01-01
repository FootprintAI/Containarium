package client

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/footprintai/containarium/internal/boxlifecycle"
	"github.com/footprintai/containarium/internal/mtls"
	"github.com/footprintai/containarium/internal/toolaccess"
	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/ostype"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/proto"
)

// GRPCClient wraps a gRPC connection to the containarium daemon
type GRPCClient struct {
	conn                *grpc.ClientConn
	client              pb.ContainerServiceClient
	appClient           pb.AppServiceClient
	networkClient       pb.NetworkServiceClient
	networkPolicyClient pb.NetworkPolicyServiceClient
	recipeClient        pb.RecipeServiceClient
	backupClient        pb.BackupServiceClient
	volumeClient        pb.VolumeServiceClient
	kmsClient           pb.KmsServiceClient
	agentClient         pb.AgentSkillServiceClient
	crewClient          pb.CrewServiceClient
	clusterClient       pb.ClusterServiceClient
	auditClient         pb.AuditServiceClient // #2415
	// proofPackClient verifies a sealed Proof Pack (#3064).
	proofPackClient pb.ProofPackServiceClient
	sandboxClient   pb.SandboxServiceClient
	anonClient      pb.AnonymousBoxServiceClient
	trackerClient   pb.TrackerServiceClient
	// modelGatewayClient is the model gateway's admin + mint surface (#1726).
	modelGatewayClient pb.ModelGatewayServiceClient
	// guardrailPolicyClient is the server-side guardrail policy (#2368).
	guardrailPolicyClient pb.GuardrailPolicyServiceClient
	// guardrailHookClient is the per-box managed hook drop-in (#3762).
	guardrailHookClient pb.GuardrailHookServiceClient
	// retentionClient is the retention policy and legal holds (#2875).
	retentionClient pb.RetentionServiceClient
}

// NewGRPCClient creates a new gRPC client
func NewGRPCClient(serverAddr string, certsDir string, insecureConn bool) (*GRPCClient, error) {
	if serverAddr == "" {
		return nil, ErrNoServerConfigured
	}

	var opts []grpc.DialOption

	if insecureConn {
		// Insecure connection (not recommended)
		opts = append(opts, grpc.WithTransportCredentials(insecure.NewCredentials()))
	} else {
		// Use mTLS
		if certsDir == "" {
			// Default to ~/.config/containarium/certs
			homeDir, err := os.UserHomeDir()
			if err != nil {
				return nil, fmt.Errorf("failed to get home directory: %w", err)
			}
			certsDir = filepath.Join(homeDir, ".config", "containarium", "certs")
		}

		// Load certificates
		paths := mtls.CertPaths{
			CACert:     filepath.Join(certsDir, "ca.crt"),
			ClientCert: filepath.Join(certsDir, "client.crt"),
			ClientKey:  filepath.Join(certsDir, "client.key"),
		}

		// Check if certificates exist
		if _, err := os.Stat(paths.CACert); os.IsNotExist(err) {
			return nil, fmt.Errorf("CA certificate not found at %s\nPlease download certificates from the server:\n  gcloud compute scp SERVER:/etc/containarium/certs/ca.crt %s\n  gcloud compute scp SERVER:/etc/containarium/certs/client.crt %s\n  gcloud compute scp SERVER:/etc/containarium/certs/client.key %s",
				paths.CACert, paths.CACert, paths.ClientCert, paths.ClientKey)
		}

		// Load client dial options
		dialOpts, err := mtls.LoadClientDialOptions(paths, serverAddr)
		if err != nil {
			return nil, fmt.Errorf("failed to load TLS credentials: %w", err)
		}
		opts = append(opts, dialOpts...)
	}

	// Connect to server
	conn, err := grpc.NewClient(serverAddr, opts...)
	if err != nil {
		return nil, fmt.Errorf("failed to dial server: %w", err)
	}

	// Create clients
	client := pb.NewContainerServiceClient(conn)
	appClient := pb.NewAppServiceClient(conn)
	networkClient := pb.NewNetworkServiceClient(conn)
	networkPolicyClient := pb.NewNetworkPolicyServiceClient(conn)
	recipeClient := pb.NewRecipeServiceClient(conn)
	backupClient := pb.NewBackupServiceClient(conn)
	volumeClient := pb.NewVolumeServiceClient(conn)
	kmsClient := pb.NewKmsServiceClient(conn)
	agentClient := pb.NewAgentSkillServiceClient(conn)
	crewClient := pb.NewCrewServiceClient(conn)
	clusterClient := pb.NewClusterServiceClient(conn)
	sandboxClient := pb.NewSandboxServiceClient(conn)
	anonClient := pb.NewAnonymousBoxServiceClient(conn)
	trackerClient := pb.NewTrackerServiceClient(conn)
	modelGatewayClient := pb.NewModelGatewayServiceClient(conn)

	return &GRPCClient{
		conn:                conn,
		client:              client,
		appClient:           appClient,
		networkClient:       networkClient,
		networkPolicyClient: networkPolicyClient,
		recipeClient:        recipeClient,
		backupClient:        backupClient,
		volumeClient:        volumeClient,
		kmsClient:           kmsClient,
		agentClient:         agentClient,
		crewClient:          crewClient,
		clusterClient:       clusterClient,
		auditClient:         pb.NewAuditServiceClient(conn),
		proofPackClient:     pb.NewProofPackServiceClient(conn),
		sandboxClient:       sandboxClient,
		anonClient:          anonClient,
		trackerClient:       trackerClient,
		modelGatewayClient:  modelGatewayClient,

		guardrailPolicyClient: pb.NewGuardrailPolicyServiceClient(conn),
		guardrailHookClient:   pb.NewGuardrailHookServiceClient(conn),
		retentionClient:       pb.NewRetentionServiceClient(conn),
	}, nil
}

// Close closes the gRPC connection
func (c *GRPCClient) Close() error {
	return c.conn.Close()
}

// Conn returns the underlying *grpc.ClientConn for callers that need
// to instantiate typed clients beyond the ones this wrapper pre-builds
// (container/app/network). Useful for adding a new service without
// also adding pre-built helper methods here for every RPC.
//
// Callers should NOT close the returned conn — its lifetime is owned
// by this GRPCClient and is freed in Close().
func (c *GRPCClient) Conn() *grpc.ClientConn {
	return c.conn
}

// LocalBackendID returns the backend ID of the daemon itself, "" when it has
// none (no peers). Admin-only on the daemon.
func (c *GRPCClient) LocalBackendID() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	resp, err := c.client.ListBackends(ctx, &pb.ListBackendsRequest{})
	if err != nil {
		return "", fmt.Errorf("list backends: %w", err)
	}
	return localBackendID(resp), nil
}

// localBackendID picks the daemon's own entry from its backend list.
func localBackendID(resp *pb.ListBackendsResponse) string {
	for _, b := range resp.GetBackends() {
		if b.GetType() == "local" {
			return b.GetId()
		}
	}
	return ""
}

// ListContainers lists all containers via gRPC
func (c *GRPCClient) ListContainers() ([]incus.ContainerInfo, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	resp, err := c.client.ListContainers(ctx, &pb.ListContainersRequest{})
	if err != nil {
		return nil, fmt.Errorf("failed to list containers: %w", err)
	}

	// Convert protobuf response to incus.ContainerInfo
	var containers []incus.ContainerInfo
	for _, container := range resp.Containers {
		info := incus.ContainerInfo{
			Name:                container.Name,
			Username:            container.Username,
			SSHHost:             container.SshHost,
			State:               container.State.String(),
			Tenant:              container.NetworkTenant,
			NetworkTenantSource: networkTenantSourceFromProto(container.NetworkTenantSource),
			Labels:              container.Labels,
			InstanceType:        ostype.InstanceTypeFromIsolation(container.Isolation),
		}
		applyProtoLifecycle(&info, container)

		// Get IP address from network info
		if container.Network != nil {
			info.IPAddress = container.Network.IpAddress
		}

		// Get resource limits
		if container.Resources != nil {
			info.CPU = container.Resources.Cpu
			info.Memory = container.Resources.Memory
		}

		// Convert Unix timestamp to time.Time
		if container.CreatedAt > 0 {
			info.CreatedAt = time.Unix(container.CreatedAt, 0)
		}

		containers = append(containers, info)
	}

	return containers, nil
}

// CreateContainer creates a container via gRPC
func (c *GRPCClient) CreateContainer(username, image, cpu, memory, disk string, sshKeys []string, enablePodman bool, stack string, gpus []string, osType pb.OSType, isolation pb.IsolationType, monitoring bool, pool, backendID string, git GitSourceOpts, ttlSeconds int64, idleStopMinutes int32, disableAutoSleep bool, deleteAfterStoppedSeconds int64, storageClass string, enc EncryptionOpts, memoryRequest, cpuRequest, region string, labels map[string]string, networkTenant ...string) (*incus.ContainerInfo, error) {
	if len(networkTenant) > 0 && networkTenant[0] != "" {
		caps, err := c.GetNetworkTenantCapabilities()
		if err != nil {
			return nil, fmt.Errorf("native Tenant capability check: %w", err)
		}
		if err := requireNativeTenantCapability(caps); err != nil {
			return nil, err
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute) // Container creation can take time (includes ultra-aggressive retry logic for google_guest_agent)
	defer cancel()
	req := NewCreateContainerRequest(username, image, cpu, memory, disk, sshKeys, enablePodman, stack, gpus, osType, isolation, monitoring, pool, backendID, git, ttlSeconds, idleStopMinutes, disableAutoSleep, deleteAfterStoppedSeconds, storageClass, enc, memoryRequest, cpuRequest, region, labels, networkTenant...)
	resp, err := c.client.CreateContainer(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to create container: %w", err)
	}
	return createResponseInfo(resp)
}

// asyncCreateTimeout bounds an async create's request: validation, admission
// and the CREATING answer, never the provisioning behind it.
const asyncCreateTimeout = 2 * time.Minute

// CreateContainerAsync submits req as an async create (#4236): the daemon
// validates and admits it, answers CREATING at once, and provisions in the
// background under its own context. No client deadline covers the
// provisioning, however long the stack takes, and the caller dropping the
// connection does not abort it; the caller polls GetContainer for the
// outcome. The caller's req is not modified.
func (c *GRPCClient) CreateContainerAsync(req *pb.CreateContainerRequest) (*incus.ContainerInfo, error) {
	if req.GetNetworkTenant() != "" {
		caps, err := c.GetNetworkTenantCapabilities()
		if err != nil {
			return nil, fmt.Errorf("native Tenant capability check: %w", err)
		}
		if err := requireNativeTenantCapability(caps); err != nil {
			return nil, err
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), asyncCreateTimeout)
	defer cancel()
	async, ok := proto.Clone(req).(*pb.CreateContainerRequest)
	if !ok {
		return nil, fmt.Errorf("clone create request: unexpected type")
	}
	async.Async = true
	resp, err := c.client.CreateContainer(ctx, async)
	if err != nil {
		return nil, fmt.Errorf("failed to create container: %w", err)
	}
	return createResponseInfo(resp)
}

// createResponseInfo converts a CreateContainerResponse to the CLI's
// ContainerInfo, warnings included.
func createResponseInfo(resp *pb.CreateContainerResponse) (*incus.ContainerInfo, error) {
	if resp.GetContainer() == nil {
		return nil, fmt.Errorf("no container returned in response")
	}
	// Convert protobuf Container to incus.ContainerInfo
	container := resp.Container
	info := &incus.ContainerInfo{
		Name:                container.Name,
		Username:            container.Username,
		SSHHost:             container.SshHost,
		State:               container.State.String(),
		InstanceType:        ostype.InstanceTypeFromIsolation(container.Isolation),
		Tenant:              container.NetworkTenant,
		NetworkTenantSource: networkTenantSourceFromProto(container.NetworkTenantSource),
		Labels:              container.Labels, // what the daemon stored, incl. --labels (#2358)
		Warnings:            resp.Warnings,
	}

	if container.Network != nil {
		info.IPAddress = container.Network.IpAddress
	}

	if container.Resources != nil {
		info.CPU = container.Resources.Cpu
		info.Memory = container.Resources.Memory
	}

	info.GPU = container.GpuDevice
	info.GPUs = container.GpuDevices

	if container.CreatedAt > 0 {
		info.CreatedAt = time.Unix(container.CreatedAt, 0)
	}

	return info, nil
}

// ValidateCreate asks the daemon to run every pre-flight check for req and stop
// before provisioning anything (#2925). nil means the daemon would accept the
// create; the error is the daemon's own rejection otherwise. `create --force`
// calls it before deleting the existing box.
//
// A daemon that predates dry_run ignores the field and answers a real create,
// so only a response that echoes dry_run counts. Anything else is an error:
// treating it as "validated" would delete the box on an unchecked request.
func (c *GRPCClient) ValidateCreate(req *pb.CreateContainerRequest) error {
	if req.GetNetworkTenant() != "" {
		caps, err := c.GetNetworkTenantCapabilities()
		if err != nil {
			return fmt.Errorf("native Tenant capability check: %w", err)
		}
		if err := requireNativeTenantCapability(caps); err != nil {
			return err
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	dry, ok := proto.Clone(req).(*pb.CreateContainerRequest)
	if !ok {
		return fmt.Errorf("clone create request: unexpected type")
	}
	dry.DryRun = true
	resp, err := c.client.CreateContainer(ctx, dry)
	if err != nil {
		return fmt.Errorf("pre-flight check failed: %w", err)
	}
	if !resp.GetDryRun() {
		return errDryRunNotHonoured
	}
	return nil
}

// errDryRunNotHonoured is returned when a daemon answered a dry-run create
// with a normal response: it predates the field.
var errDryRunNotHonoured = errors.New("the daemon did not honour the dry run (it predates dry_run support); refusing to treat the request as validated")

// NewCreateContainerRequest builds the wire request for CreateContainer;
// pure, so what the CLI flags turn into is unit-testable (#2358 — labels
// used to be dropped between the CLI and this request).
func NewCreateContainerRequest(username, image, cpu, memory, disk string, sshKeys []string, enablePodman bool, stack string, gpus []string, osType pb.OSType, isolation pb.IsolationType, monitoring bool, pool, backendID string, git GitSourceOpts, ttlSeconds int64, idleStopMinutes int32, disableAutoSleep bool, deleteAfterStoppedSeconds int64, storageClass string, enc EncryptionOpts, memoryRequest, cpuRequest, region string, labels map[string]string, networkTenant ...string) *pb.CreateContainerRequest {
	req := &pb.CreateContainerRequest{
		Username: username,
		Resources: &pb.ResourceLimits{
			Cpu:           cpu,
			Memory:        memory,
			Disk:          disk,
			StorageClass:  storageClass,
			MemoryRequest: memoryRequest,
			CpuRequest:    cpuRequest,
		},
		SshKeys:                   sshKeys,
		Image:                     image,
		EnablePodman:              enablePodman,
		Stack:                     stack,
		Gpus:                      gpus,
		OsType:                    osType,
		Isolation:                 isolation,
		Monitoring:                monitoring,
		Pool:                      pool,
		BackendId:                 backendID,
		Encrypted:                 enc.Encrypted,
		TenantId:                  enc.TenantID,
		GitSource:                 git.Source,
		GitRef:                    git.Ref,
		GitCredential:             git.Credential,
		WorkspacePath:             git.WorkspacePath,
		TtlSeconds:                ttlSeconds,
		IdleStopMinutes:           idleStopMinutes,
		DisableAutoSleep:          disableAutoSleep,
		DeleteAfterStoppedSeconds: deleteAfterStoppedSeconds,
		Region:                    region,
	}

	if len(networkTenant) > 0 {
		req.NetworkTenant = networkTenant[0]
	}
	if len(labels) > 0 {
		req.Labels = labels
	}
	return req
}

// ToggleMonitoring enables / disables OTel app telemetry on an
// existing container. Returns the new monitoring_enabled state and
// a human-readable summary of what changed.
func (c *GRPCClient) ToggleMonitoring(username string, enabled bool) (string, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	req := &pb.ToggleMonitoringRequest{
		Username: username,
		Enabled:  enabled,
	}
	resp, err := c.client.ToggleMonitoring(ctx, req)
	if err != nil {
		return "", false, fmt.Errorf("failed to toggle monitoring: %w", err)
	}
	return resp.Message, resp.MonitoringEnabled, nil
}

// SetMetricsExport enables or disables opt-in export of host/container
// infra metrics to the host cloud's native monitoring (#1069). Enabling
// requires a supported provider and passes the daemon's synchronous
// credential probe (e.g. GCP ADC resolution); a failed probe or an
// unsupported provider (AWS, UNSPECIFIED) returns the daemon's error
// unwrapped so the CLI can render the gRPC code (FailedPrecondition /
// InvalidArgument / Unimplemented) directly.
func (c *GRPCClient) SetMetricsExport(enabled bool, provider pb.CloudMetricsProvider, groups []pb.CloudMetricsGroup) (*pb.SetMetricsExportResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	return c.client.SetMetricsExport(ctx, &pb.SetMetricsExportRequest{
		Enabled:  enabled,
		Provider: provider,
		Groups:   groups,
	})
}

// GetMetricsExport returns the current cloud-native metrics export
// configuration and last-known health (#1069).
func (c *GRPCClient) GetMetricsExport() (*pb.GetMetricsExportResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	return c.client.GetMetricsExport(ctx, &pb.GetMetricsExportRequest{})
}

// ToggleAutoSleep writes the per-container auto-sleep opt-in metadata.
// idleThresholdMinutes is ignored when enabled is false; 0 means
// "leave the existing key or fall back to the 15-minute default".
func (c *GRPCClient) ToggleAutoSleep(username string, enabled bool, idleThresholdMinutes int32) (*pb.ToggleAutoSleepResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	req := &pb.ToggleAutoSleepRequest{
		Username:             username,
		Enabled:              enabled,
		IdleThresholdMinutes: idleThresholdMinutes,
	}
	resp, err := c.client.ToggleAutoSleep(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to toggle auto-sleep: %w", err)
	}
	return resp, nil
}

// SetContainerTTL schedules (durationSeconds > 0) or clears (== 0) a
// container's auto-delete TTL. The daemon stamps
// user.containarium.ttl_expires_at, which the ttlsweeper consumes to
// force-delete the box when it elapses. Used by the containarium-run GitHub
// Action's keep-on-failure path so a kept debug box self-reaps (#264 TTL-404).
//
// The error is returned UNWRAPPED so a daemon too old to implement the RPC
// surfaces as gRPC codes.Unimplemented, which the `containarium ttl` CLI
// treats as a soft no-op rather than a hard failure.
func (c *GRPCClient) SetContainerTTL(username string, durationSeconds int64) (*pb.SetContainerTTLResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	return c.client.SetContainerTTL(ctx, &pb.SetContainerTTLRequest{
		Name:            username,
		DurationSeconds: durationSeconds,
	})
}

// SetContainerDeletePolicy protects (DELETE_POLICY_PROTECTED) or unprotects
// (DELETE_POLICY_UNSPECIFIED) a container from the daemon's automated/bulk
// deletion paths — the ttlsweeper auto-reap and `containarium prune` (#284).
//
// The error is returned UNWRAPPED so a daemon too old to implement the RPC
// surfaces as gRPC codes.Unimplemented, which the `containarium protect` CLI
// treats as a soft no-op rather than a hard failure.
func (c *GRPCClient) SetContainerDeletePolicy(username string, policy pb.DeletePolicy) (*pb.SetContainerDeletePolicyResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	return c.client.SetContainerDeletePolicy(ctx, &pb.SetContainerDeletePolicyRequest{
		Name:         username,
		DeletePolicy: policy,
	})
}

// SetContainerToolAccess records the tool-access level for platform-started
// runs on a container (#2944); BOX_TOOL_ACCESS_UNSPECIFIED clears it. The error
// is returned UNWRAPPED so a daemon too old to implement the RPC surfaces as
// gRPC codes.Unimplemented.
func (c *GRPCClient) SetContainerToolAccess(username string, level pb.BoxToolAccess) (*pb.SetContainerToolAccessResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	return c.client.SetContainerToolAccess(ctx, &pb.SetContainerToolAccessRequest{
		Name:       username,
		ToolAccess: level,
	})
}

// SetContainerAttribution merges labels onto an existing container (cloud #746)
// — the daemon-side primitive the hosted control plane's adopt flow (cloud
// #539) uses to stamp attribution on a pre-existing box. Cloud→daemon plumbing;
// no CLI verb.
func (c *GRPCClient) SetContainerAttribution(username string, labels map[string]string) (*pb.SetContainerAttributionResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	return c.client.SetContainerAttribution(ctx, &pb.SetContainerAttributionRequest{
		Name:   username,
		Labels: labels,
	})
}

// StartContainer starts a stopped container via gRPC. When
// waitForReady is true the server blocks until the container's
// primary TCP port accepts or readyTimeoutSeconds elapses (0 falls
// back to the server-side 30s default).
func (c *GRPCClient) StartContainer(username string, waitForReady bool, readyTimeoutSeconds int32) (*pb.StartContainerResponse, error) {
	timeout := 60 * time.Second
	if waitForReady && readyTimeoutSeconds > 0 {
		timeout = time.Duration(readyTimeoutSeconds+10) * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	resp, err := c.client.StartContainer(ctx, &pb.StartContainerRequest{
		Username:            username,
		WaitForReady:        waitForReady,
		ReadyTimeoutSeconds: readyTimeoutSeconds,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to start container: %w", err)
	}
	return resp, nil
}

// StopContainer stops a running container via gRPC. hold puts an operator
// hold on the box (#3721): it stays stopped until an explicit start.
func (c *GRPCClient) StopContainer(username string, force, hold bool) (*pb.StopContainerResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	resp, err := c.client.StopContainer(ctx, &pb.StopContainerRequest{
		Username: username,
		Force:    force,
		Hold:     hold,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to stop container: %w", err)
	}
	return resp, nil
}

// DeleteContainer deletes a container via gRPC
func (c *GRPCClient) DeleteContainer(username string, force bool) error {
	_, err := c.DeleteContainerWithResponse(username, force)
	return err
}

// DeleteContainerWithResponse is DeleteContainer that also returns the daemon's
// reply, which says whether a forced delete left a newer create in place
// (#4794).
func (c *GRPCClient) DeleteContainerWithResponse(username string, force bool) (*pb.DeleteContainerResponse, error) {
	return c.DeleteContainerOn(username, "", force)
}

// DeleteContainerOn deletes the user's box on backendID only (#4803); with ""
// the daemon decides, as DeleteContainerWithResponse.
func (c *GRPCClient) DeleteContainerOn(username, backendID string, force bool) (*pb.DeleteContainerResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	req := &pb.DeleteContainerRequest{
		Username:  username,
		Force:     force,
		BackendId: backendID,
	}

	resp, err := c.client.DeleteContainer(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to delete container: %w", err)
	}

	return resp, nil
}

// SetSecret creates or updates a tenant secret via gRPC. Idempotent —
// repeated calls with the same (username, name) bump the version.
// `delivery` is "" (server normalizes to env), "env", or "file"
// (Phase 4.3 — Phase A lands the field).
func (c *GRPCClient) SetSecret(username, name, value, delivery string) (*pb.SecretMetadata, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.client.SetSecret(ctx, &pb.SetSecretRequest{
		Username: username, Name: name, Value: value, Delivery: delivery, //nolint:staticcheck // SA1019: the deprecated field is still sent for older daemons; see delivery_mode
	})
	if err != nil {
		return nil, "", fmt.Errorf("set secret: %w", err)
	}
	return resp.Secret, resp.Message, nil
}

// GetSecret reads a single secret's plaintext value via gRPC.
func (c *GRPCClient) GetSecret(username, name string) (*pb.SecretMetadata, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.client.GetSecret(ctx, &pb.GetSecretRequest{
		Username: username, Name: name,
	})
	if err != nil {
		return nil, "", fmt.Errorf("get secret: %w", err)
	}
	return resp.Secret, resp.Value, nil
}

// ListSecrets returns metadata for every secret owned by the tenant.
func (c *GRPCClient) ListSecrets(username string) ([]*pb.SecretMetadata, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.client.ListSecrets(ctx, &pb.ListSecretsRequest{Username: username})
	if err != nil {
		return nil, fmt.Errorf("list secrets: %w", err)
	}
	return resp.Secrets, nil
}

// DeleteSecret removes a tenant secret via gRPC.
func (c *GRPCClient) DeleteSecret(username, name string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.client.DeleteSecret(ctx, &pb.DeleteSecretRequest{
		Username: username, Name: name,
	})
	if err != nil {
		return "", fmt.Errorf("delete secret: %w", err)
	}
	return resp.Message, nil
}

// RefreshSecrets re-stamps the LXC's env from the current secret DB
// state for the tenant. Running processes keep their old env; new
// execs see the refreshed values.
func (c *GRPCClient) RefreshSecrets(username string) (string, int32, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.client.RefreshSecrets(ctx, &pb.RefreshSecretsRequest{Username: username})
	if err != nil {
		return "", 0, fmt.Errorf("refresh secrets: %w", err)
	}
	return resp.Message, resp.Stamped, nil
}

// SetTenantKMSKey sets (or, with an empty keyResourceName, clears) a
// tenant's per-tenant KMS key via gRPC (#1630). Admin role + explicit
// secrets:write scope required on the token — see
// ContainerServer.SetTenantKMSKey's doc comment.
func (c *GRPCClient) SetTenantKMSKey(username, keyResourceName string) (string, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.client.SetTenantKMSKey(ctx, &pb.SetTenantKMSKeyRequest{
		Username: username, KekResourceName: keyResourceName,
	})
	if err != nil {
		return "", false, fmt.Errorf("set tenant kms key: %w", err)
	}
	return resp.Message, resp.HasTenantKey, nil
}

// ResizeContainer changes a container's CPU / memory / disk via gRPC.
// Empty string for any field means "no change". Disk can only grow —
// the server rejects shrinks. memoryRequest/cpuRequest are the K8s
// scheduler-request counterparts to memory/cpu (K8s backend only, ignored on
// LXC); empty means the existing request is left alone, even when the
// matching limit changes.
func (c *GRPCClient) ResizeContainer(username, cpu, memory, disk, memoryRequest, cpuRequest string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	req := &pb.ResizeContainerRequest{
		Username:      username,
		Cpu:           cpu,
		Memory:        memory,
		Disk:          disk,
		MemoryRequest: memoryRequest,
		CpuRequest:    cpuRequest,
	}
	resp, err := c.client.ResizeContainer(ctx, req)
	if err != nil {
		return "", fmt.Errorf("failed to resize container: %w", err)
	}
	return resp.Message, nil
}

// GetContainer gets information about a specific container via gRPC
func (c *GRPCClient) GetContainer(username string) (*incus.ContainerInfo, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	req := &pb.GetContainerRequest{
		Username: username,
	}

	resp, err := c.client.GetContainer(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to get container: %w", err)
	}

	// Convert protobuf Container to incus.ContainerInfo
	container := resp.Container
	info := &incus.ContainerInfo{
		Name:                container.Name,
		Username:            container.Username,
		State:               container.State.String(),
		Tenant:              container.NetworkTenant,
		NetworkTenantSource: networkTenantSourceFromProto(container.NetworkTenantSource),
		Labels:              container.Labels,
	}
	applyProtoLifecycle(info, container)

	if container.Network != nil {
		info.IPAddress = container.Network.IpAddress
	}

	if container.Resources != nil {
		info.CPU = container.Resources.Cpu
		info.Memory = container.Resources.Memory
	}

	info.GPU = container.GpuDevice
	info.GPUs = container.GpuDevices

	if container.CreatedAt > 0 {
		info.CreatedAt = time.Unix(container.CreatedAt, 0)
	}

	return info, nil
}

// AddCollaborator adds a collaborator to a container via gRPC.
func (c *GRPCClient) AddCollaborator(ownerUsername, collaboratorUsername string, sshPublicKeys []string, grantSudo, grantContainerRuntime bool) (*pb.AddCollaboratorResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	resp, err := c.client.AddCollaborator(ctx, &pb.AddCollaboratorRequest{
		OwnerUsername:         ownerUsername,
		CollaboratorUsername:  collaboratorUsername,
		SshPublicKeys:         sshPublicKeys,
		GrantSudo:             grantSudo,
		GrantContainerRuntime: grantContainerRuntime,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to add collaborator: %w", err)
	}
	return resp, nil
}

// RemoveCollaborator removes a collaborator from a container via gRPC.
func (c *GRPCClient) RemoveCollaborator(ownerUsername, collaboratorUsername string) (*pb.RemoveCollaboratorResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	resp, err := c.client.RemoveCollaborator(ctx, &pb.RemoveCollaboratorRequest{
		OwnerUsername:        ownerUsername,
		CollaboratorUsername: collaboratorUsername,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to remove collaborator: %w", err)
	}
	return resp, nil
}

// ListCollaborators lists collaborators for a container via gRPC.
func (c *GRPCClient) ListCollaborators(ownerUsername string) (*pb.ListCollaboratorsResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	resp, err := c.client.ListCollaborators(ctx, &pb.ListCollaboratorsRequest{
		OwnerUsername: ownerUsername,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to list collaborators: %w", err)
	}
	return resp, nil
}

// ListBoxRuns lists a box's code-run records via gRPC (#2123).
func (c *GRPCClient) ListBoxRuns(username string) ([]*pb.BoxRun, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.client.ListBoxRuns(ctx, &pb.ListBoxRunsRequest{Username: username})
	if err != nil {
		return nil, err
	}
	return resp.GetRuns(), nil
}

// GetBoxHook reads which agent-box a box would run under a policy (#4336).
func (c *GRPCClient) GetBoxHook(username string) (*pb.GetBoxHookResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return c.client.GetBoxHook(ctx, &pb.GetBoxHookRequest{Username: username})
}

// RefreshBoxHook replaces a box's agent-box with a release (#4481).
func (c *GRPCClient) RefreshBoxHook(req *pb.RefreshBoxHookRequest) (*pb.RefreshBoxHookResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), boxHookRefreshTimeout)
	defer cancel()
	return c.client.RefreshBoxHook(ctx, req)
}

// GetBoxRunUserStatus reports, read-only, whether the unprivileged run user on a
// box has a usable agent sign-in: the probe StartBoxRun refuses on, without
// queueing a run (#3274). The error is returned UNWRAPPED so a daemon too old to
// implement the RPC surfaces as gRPC codes.Unimplemented.
func (c *GRPCClient) GetBoxRunUserStatus(username string) (*pb.GetBoxRunUserStatusResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return c.client.GetBoxRunUserStatus(ctx, &pb.GetBoxRunUserStatusRequest{Username: username})
}

// sweepBoxRunCheckoutsTimeout bounds a sweep call: removing large checkouts
// can take far longer than a read.
const sweepBoxRunCheckoutsTimeout = 10 * time.Minute

// SweepBoxRunCheckouts runs the per-run checkout sweep once on a box (#3296);
// dry_run lists what it would remove and removes nothing. The error is
// returned UNWRAPPED so an older daemon surfaces as codes.Unimplemented.
func (c *GRPCClient) SweepBoxRunCheckouts(req *pb.SweepBoxRunCheckoutsRequest) (*pb.SweepBoxRunCheckoutsResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), sweepBoxRunCheckoutsTimeout)
	defer cancel()
	return c.client.SweepBoxRunCheckouts(ctx, req)
}

// writeBoxFileTimeout bounds one WriteBoxFile call: the file is small (at most
// coderun.MaxBoxFileBytes) but crosses the container file API and a box exec.
const writeBoxFileTimeout = 2 * time.Minute

// WriteBoxFile writes one file into a box user's home (#3548). The error is
// returned UNWRAPPED so an older daemon surfaces as codes.Unimplemented.
func (c *GRPCClient) WriteBoxFile(req *pb.WriteBoxFileRequest) (*pb.WriteBoxFileResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), writeBoxFileTimeout)
	defer cancel()
	return c.client.WriteBoxFile(ctx, req)
}

// applyBoxSkillSetsTimeout bounds a skill-set apply: the box fetches the
// installer and the skills bundle from GitHub and copies files as its user.
const applyBoxSkillSetsTimeout = 10 * time.Minute

// ApplyBoxSkillSets re-applies a box's SDLC skill sets (#3374): installs the
// skills of newly listed sets and removes those of sets no longer listed. The
// error is returned UNWRAPPED so an older daemon surfaces as
// codes.Unimplemented and a typed refusal keeps its status details.
func (c *GRPCClient) ApplyBoxSkillSets(req *pb.ApplyBoxSkillSetsRequest) (*pb.ApplyBoxSkillSetsResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), applyBoxSkillSetsTimeout)
	defer cancel()
	return c.client.ApplyBoxSkillSets(ctx, req)
}

// applyBoxBootstrapTimeout bounds a bootstrap apply: the box fetches the
// bundle and runs its apply.sh as the box user.
const applyBoxBootstrapTimeout = 10 * time.Minute

// ApplyBoxBootstrap applies a bootstrap bundle to a running box from the
// daemon (#3694). The error is returned UNWRAPPED so an older daemon surfaces
// as codes.Unimplemented and a typed failure keeps its status details (see
// BootstrapFailureOf).
func (c *GRPCClient) ApplyBoxBootstrap(req *pb.ApplyBoxBootstrapRequest) (*pb.ApplyBoxBootstrapResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), applyBoxBootstrapTimeout)
	defer cancel()
	return c.client.ApplyBoxBootstrap(ctx, req)
}

// TailBoxRunLog reads one window of a box run's log via gRPC (#2123). The
// deadline covers the server's follow_seconds wait.
func (c *GRPCClient) TailBoxRunLog(req *pb.TailBoxRunLogRequest) (*pb.TailBoxRunLogResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return c.client.TailBoxRunLog(ctx, req)
}

// TailBoxLogs reads one window of a box's journal and container logs via
// gRPC (#3643). The deadline covers the server's follow_seconds wait.
func (c *GRPCClient) TailBoxLogs(req *pb.TailBoxLogsRequest) (*pb.TailBoxLogsResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return c.client.TailBoxLogs(ctx, req)
}

// GetRunApprovalKey returns a box's approval public key via gRPC (#2184).
func (c *GRPCClient) GetRunApprovalKey(username string) (*pb.GetRunApprovalKeyResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return c.client.GetRunApprovalKey(ctx, &pb.GetRunApprovalKeyRequest{Username: username})
}

// ListRunInputs lists a box run's open permission requests via gRPC (#2184).
func (c *GRPCClient) ListRunInputs(req *pb.ListRunInputsRequest) (*pb.ListRunInputsResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return c.client.ListRunInputs(ctx, req)
}

// AnswerRunInput answers one permission request via gRPC (#2184). The
// deadline covers the server's wait for the box's response.
func (c *GRPCClient) AnswerRunInput(req *pb.AnswerRunInputRequest) (*pb.AnswerRunInputResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return c.client.AnswerRunInput(ctx, req)
}

// DebugContainer returns a diagnostic report for a container's SSH path.
func (c *GRPCClient) DebugContainer(username string) (*pb.DebugContainerResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	resp, err := c.client.DebugContainer(ctx, &pb.DebugContainerRequest{Username: username})
	if err != nil {
		return nil, fmt.Errorf("failed to debug container: %w", err)
	}
	return resp, nil
}

// GetConsoleLog returns a VM instance's boot-time console ring-buffer log.
func (c *GRPCClient) GetConsoleLog(username string) (*pb.GetConsoleLogResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	resp, err := c.client.GetConsoleLog(ctx, &pb.GetConsoleLogRequest{Username: username})
	if err != nil {
		return nil, fmt.Errorf("failed to get console log: %w", err)
	}
	return resp, nil
}

// InstallStack installs a stack or base script on a running container via gRPC
func (c *GRPCClient) InstallStack(username, stackID string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	req := &pb.InstallStackRequest{
		Username: username,
		StackId:  stackID,
	}

	_, err := c.client.InstallStack(ctx, req)
	if err != nil {
		return fmt.Errorf("failed to install stack: %w", err)
	}

	return nil
}

// GetSystemInfo gets system information via gRPC
func (c *GRPCClient) GetSystemInfo() (*incus.ServerInfo, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	resp, err := c.client.GetSystemInfo(ctx, &pb.GetSystemInfoRequest{})
	if err != nil {
		return nil, fmt.Errorf("failed to get system info: %w", err)
	}

	// Convert to incus.ServerInfo
	info := &incus.ServerInfo{
		Version:              resp.Info.IncusVersion,
		KernelVersion:        resp.Info.KernelVersion,
		TotalMemoryBytes:     resp.Info.TotalMemoryBytes,
		AvailableMemoryBytes: resp.Info.AvailableMemoryBytes,
		CPUBudget: cpuBudgetFromWire(resp.Info.TotalCpus, resp.Info.CommittedCpuCores,
			resp.Info.CoreCommittedCpuCores, resp.Info.CpuAdmissionMode, resp.Info.CpuOvercommitFactor),
		StoragePools: storagePoolsFromWire(resp.Info.StoragePools),
	}

	return info, nil
}

// ManagedBackupKeyConfigured reports whether the daemon has a managed backup
// key, from SystemInfo.managed_backup_key_configured (#3213).
func (c *GRPCClient) ManagedBackupKeyConfigured() (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	resp, err := c.client.GetSystemInfo(ctx, &pb.GetSystemInfoRequest{})
	if err != nil {
		return false, fmt.Errorf("failed to get system info: %w", err)
	}
	return resp.GetInfo().GetManagedBackupKeyConfigured(), nil
}

// ============================================
// App Service Methods
// ============================================

// DeployApp deploys an application via gRPC
func (c *GRPCClient) DeployApp(username, appName string, sourceTarball []byte, port int32, envVars map[string]string, subdomain string) (*pb.App, *pb.DetectedLanguage, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute) // Build can take time
	defer cancel()

	req := &pb.DeployAppRequest{
		Username:      username,
		AppName:       appName,
		SourceTarball: sourceTarball,
		Port:          port,
		EnvVars:       envVars,
		Subdomain:     subdomain,
	}

	resp, err := c.appClient.DeployApp(ctx, req)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to deploy app: %w", err)
	}

	return resp.App, resp.DetectedLanguage, nil
}

// ListRecipes lists all built-in recipes via gRPC.
func (c *GRPCClient) ListRecipes() ([]*pb.Recipe, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	resp, err := c.recipeClient.ListRecipes(ctx, &pb.ListRecipesRequest{})
	if err != nil {
		return nil, fmt.Errorf("failed to list recipes: %w", err)
	}
	return resp.Recipes, nil
}

// GetRecipe fetches a single recipe definition via gRPC.
func (c *GRPCClient) GetRecipe(id string) (*pb.Recipe, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	resp, err := c.recipeClient.GetRecipe(ctx, &pb.GetRecipeRequest{Id: id})
	if err != nil {
		return nil, fmt.Errorf("failed to get recipe: %w", err)
	}
	return resp.Recipe, nil
}

// GetWorkspaceAccess fetches the zero-click bootstrap URL for an
// agent-workspace box via gRPC.
func (c *GRPCClient) GetWorkspaceAccess(name string) (*pb.GetWorkspaceAccessResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	resp, err := c.recipeClient.GetWorkspaceAccess(ctx, &pb.GetWorkspaceAccessRequest{Name: name})
	if err != nil {
		return nil, fmt.Errorf("failed to get workspace access: %w", err)
	}
	return resp, nil
}

// DeployRecipeOptions are a recipe deploy's optional inputs, shared by the
// gRPC and HTTP clients (and so by the CLI and the MCP deploy_recipe tool).
type DeployRecipeOptions struct {
	// GPU is the device ID for passthrough; required for GPU recipes.
	GPU string
	// BackendID and Pool select placement (v1: the local backend only).
	BackendID string
	Pool      string
	// Parameters override the recipe's declared parameters by name.
	Parameters map[string]string
	// GuardrailInput is the dataset and attestation for a guardrail-gated
	// recipe (#2368); nil for an ungated one.
	GuardrailInput *pb.GuardrailGateInput
	// SSHKeys are public keys authorized on the new box at create time
	// (#3514), under CreateContainer's validation and limits. Empty: none.
	SSHKeys []string
	// ToolAccess is recorded on the new box before post_start (#3679), which
	// configures its run user. UNSPECIFIED: none.
	ToolAccess pb.BoxToolAccess
}

// DeployRecipe provisions a new dedicated container from a recipe via gRPC.
func (c *GRPCClient) DeployRecipe(recipeID, name string, opts DeployRecipeOptions) (*pb.DeployRecipeResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute) // image + model pulls can take time
	defer cancel()

	req := &pb.DeployRecipeRequest{
		RecipeId:       recipeID,
		Name:           name,
		Gpu:            opts.GPU,
		BackendId:      opts.BackendID,
		Pool:           opts.Pool,
		Parameters:     opts.Parameters,
		GuardrailInput: opts.GuardrailInput,
		SshKeys:        opts.SSHKeys,
		ToolAccess:     opts.ToolAccess,
	}
	resp, err := c.recipeClient.DeployRecipe(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to deploy recipe: %w", err)
	}
	return resp, nil
}

// ListAgentEngines reports, for each agent engine, whether a run naming it
// would be refused right now (#2223) — via gRPC.
func (c *GRPCClient) ListAgentEngines() (*pb.ListAgentEnginesResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	resp, err := c.agentClient.ListAgentEngines(ctx, &pb.ListAgentEnginesRequest{})
	if err != nil {
		return nil, fmt.Errorf("failed to list agent engines: %w", err)
	}
	return resp, nil
}

// ListAgentSkills lists all built-in agent skills via gRPC.
func (c *GRPCClient) ListAgentSkills() ([]*pb.AgentSkill, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	resp, err := c.agentClient.ListAgentSkills(ctx, &pb.ListAgentSkillsRequest{})
	if err != nil {
		return nil, fmt.Errorf("failed to list agent skills: %w", err)
	}
	return resp.Skills, nil
}

// GetAgentSkill fetches a single agent skill definition via gRPC.
func (c *GRPCClient) GetAgentSkill(id string) (*pb.AgentSkill, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	resp, err := c.agentClient.GetAgentSkill(ctx, &pb.GetAgentSkillRequest{Id: id})
	if err != nil {
		return nil, fmt.Errorf("failed to get agent skill: %w", err)
	}
	return resp.Skill, nil
}

// ProvisionSkillBox creates or reuses a skill's deterministic box
// (agent-<skill_id>) via gRPC, without running it: no token minted, nothing
// seeded, no model call (#2272). Lets a human get the box provisioned ahead
// of any real run, so they can sign in to its coding agent before any
// inference credential exists.
func (c *GRPCClient) ProvisionSkillBox(skillID, backendID, pool string) (*pb.ProvisionSkillBoxResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute) // box deploy can take time
	defer cancel()

	resp, err := c.agentClient.ProvisionSkillBox(ctx, &pb.ProvisionSkillBoxRequest{
		SkillId:   skillID,
		BackendId: backendID,
		Pool:      pool,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to provision skill box: %w", err)
	}
	return resp, nil
}

// GetSkillBoxCredentialStatus reports, via gRPC, whether a skill's
// already-provisioned box has a credential its configured coding engine
// would use — the source NAME only, never a value (#2272, #2030 posture).
func (c *GRPCClient) GetSkillBoxCredentialStatus(skillID string) (*pb.GetSkillBoxCredentialStatusResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	resp, err := c.agentClient.GetSkillBoxCredentialStatus(ctx, &pb.GetSkillBoxCredentialStatusRequest{SkillId: skillID})
	if err != nil {
		return nil, fmt.Errorf("failed to get skill box credential status: %w", err)
	}
	return resp, nil
}

// RunAgentSkill provisions a skill's box, mints a scoped token, runs one task,
// and returns the box via gRPC. gitSource/gitRef/gitCredential (#1859) fetch a
// repo into the run's workspace before the agent starts; empty gitSource
// means no fetch. trackerConnection (#2042) binds the run to one of the
// caller's tracker connections; empty means no binding. engine (#2228) wins
// over the skill's own manifest engine; AGENT_ENGINE_UNSPECIFIED means "use
// the manifest", unchanged pre-#2228 behavior.
func (c *GRPCClient) RunAgentSkill(skillID, backendID, pool, inputJSON, gitSource, gitRef, gitCredential, trackerConnection string, engine pb.AgentEngine) (*pb.RunAgentSkillResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute) // box provisioning can take time
	defer cancel()

	req := &pb.RunAgentSkillRequest{
		SkillId:           skillID,
		BackendId:         backendID,
		Pool:              pool,
		InputJson:         inputJSON,
		GitSource:         gitSource,
		GitRef:            gitRef,
		GitCredential:     gitCredential,
		TrackerConnection: trackerConnection,
		Engine:            engine,
	}
	resp, err := c.agentClient.RunAgentSkill(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to run agent skill: %w", err)
	}
	return resp, nil
}

// EnqueueAgentTask places a task on the pull queue for a skill (prototype).
func (c *GRPCClient) EnqueueAgentTask(skillID, inputJSON string) (*pb.EnqueueAgentTaskResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	resp, err := c.agentClient.EnqueueAgentTask(ctx, &pb.EnqueueAgentTaskRequest{
		SkillId:   skillID,
		InputJson: inputJSON,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to enqueue agent task: %w", err)
	}
	return resp, nil
}

// StartAgentWorker launches a poll-mode worker box for a skill (prototype).
func (c *GRPCClient) StartAgentWorker(skillID, backendID, pool, workerID string) (*pb.StartAgentWorkerResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute) // box provisioning can take time
	defer cancel()

	resp, err := c.agentClient.StartAgentWorker(ctx, &pb.StartAgentWorkerRequest{
		SkillId:   skillID,
		BackendId: backendID,
		Pool:      pool,
		WorkerId:  workerID,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to start agent worker: %w", err)
	}
	return resp, nil
}

// SendAgentTask delegates a task to a running peer agent over A2A via gRPC.
func (c *GRPCClient) SendAgentTask(fromSkillID, toPeerID, inputJSON string) (*pb.AgentArtifact, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	resp, err := c.agentClient.SendAgentTask(ctx, &pb.SendAgentTaskRequest{
		FromSkillId: fromSkillID,
		ToPeerId:    toPeerID,
		InputJson:   inputJSON,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to send agent task: %w", err)
	}
	return resp.Artifact, nil
}

// ListCrews lists all built-in crews via gRPC.
func (c *GRPCClient) ListCrews() ([]*pb.Crew, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := c.crewClient.ListCrews(ctx, &pb.ListCrewsRequest{})
	if err != nil {
		return nil, fmt.Errorf("failed to list crews: %w", err)
	}
	return resp.Crews, nil
}

// GetCrew fetches a single crew definition via gRPC.
func (c *GRPCClient) GetCrew(id string) (*pb.Crew, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := c.crewClient.GetCrew(ctx, &pb.GetCrewRequest{Id: id})
	if err != nil {
		return nil, fmt.Errorf("failed to get crew: %w", err)
	}
	return resp.Crew, nil
}

// RunCrew launches a crew via gRPC. gitSource/gitRef/gitCredential (#1554)
// are fetched into EVERY member's own per-run workspace — see
// RunCrewRequest.git_source in proto/containarium/v1/agent.proto.
// engineOverrides (#2228), keyed by skill_id, wins over that member's own
// manifest engine; a member with no entry (or AGENT_ENGINE_UNSPECIFIED) keeps
// its manifest's own choice, unchanged pre-#2228 behavior.
func (c *GRPCClient) RunCrew(crewID, backendID, pool, inputJSON, gitSource, gitRef, gitCredential string, engineOverrides map[string]pb.AgentEngine, modelOverrides map[string]string) (*pb.CrewRun, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute) // provisions every member box
	defer cancel()
	resp, err := c.crewClient.RunCrew(ctx, &pb.RunCrewRequest{
		CrewId:          crewID,
		BackendId:       backendID,
		Pool:            pool,
		InputJson:       inputJSON,
		GitSource:       gitSource,
		GitRef:          gitRef,
		GitCredential:   gitCredential,
		EngineOverrides: engineOverrides,
		ModelOverrides:  modelOverrides,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to run crew: %w", err)
	}
	return resp.Run, nil
}

// RunCrewGraph dispatches a typed graph through the existing crew RPC.
func (c *GRPCClient) RunCrewGraph(req *pb.RunCrewRequest) (*pb.CrewRun, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	resp, err := c.crewClient.RunCrew(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("run crew graph: %w", err)
	}
	return resp.Run, nil
}

// GetCrewRun fetches a crew run's status via gRPC.
func (c *GRPCClient) GetCrewRun(id string) (*pb.CrewRun, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := c.crewClient.GetCrewRun(ctx, &pb.GetCrewRunRequest{Id: id})
	if err != nil {
		return nil, fmt.Errorf("failed to get crew run: %w", err)
	}
	return resp.Run, nil
}

// PlanTaskGraph runs the planner without executing graph nodes.
func (c *GRPCClient) PlanTaskGraph(req *pb.PlanTaskGraphRequest) (*pb.PlanTaskGraphResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	resp, err := c.crewClient.PlanTaskGraph(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("plan task graph: %w", err)
	}
	return resp, nil
}

// ValidateTaskGraph checks a task graph against the daemon's catalogs via
// gRPC (#2803).
func (c *GRPCClient) ValidateTaskGraph(g *pb.TaskGraph) (*pb.ValidateTaskGraphResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := c.crewClient.ValidateTaskGraph(ctx, &pb.ValidateTaskGraphRequest{Graph: g})
	if err != nil {
		return nil, fmt.Errorf("failed to validate task graph: %w", err)
	}
	return resp, nil
}

// TailRunLog reads one window of a run's journal via gRPC (#2096). The
// deadline covers the server's follow_seconds wait.
func (c *GRPCClient) TailRunLog(req *pb.TailRunLogRequest) (*pb.TailRunLogResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return c.agentClient.TailRunLog(ctx, req)
}

// CreateBackup dumps a tenant's database and stores it off-host via gRPC.
func (c *GRPCClient) CreateBackup(req *pb.CreateBackupRequest) (*pb.CreateBackupResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute) // large dumps + upload can take time
	defer cancel()

	resp, err := c.backupClient.CreateBackup(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to create backup: %w", err)
	}
	return resp, nil
}

// ListBackups lists stored backups via gRPC.
func (c *GRPCClient) ListBackups(username string) ([]*pb.BackupRecord, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	resp, err := c.backupClient.ListBackups(ctx, &pb.ListBackupsRequest{Username: username})
	if err != nil {
		return nil, fmt.Errorf("failed to list backups: %w", err)
	}
	return resp.Records, nil
}

// GetBackup fetches a single backup record via gRPC.
func (c *GRPCClient) GetBackup(id string) (*pb.BackupRecord, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	resp, err := c.backupClient.GetBackup(ctx, &pb.GetBackupRequest{Id: id})
	if err != nil {
		return nil, fmt.Errorf("failed to get backup: %w", err)
	}
	return resp.Record, nil
}

// RestoreBackup restores a stored dump via gRPC.
func (c *GRPCClient) RestoreBackup(req *pb.RestoreBackupRequest) (*pb.RestoreBackupResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute) // download + pg_restore can take time
	defer cancel()

	resp, err := c.backupClient.RestoreBackup(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to restore backup: %w", err)
	}
	return resp, nil
}

// RestoreBoxBackup restores a whole-box backup into a box via gRPC (#3356).
func (c *GRPCClient) RestoreBoxBackup(req *pb.RestoreBoxBackupRequest) (*pb.RestoreBoxBackupResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute) // download + box import can take time
	defer cancel()

	resp, err := c.backupClient.RestoreBoxBackup(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to restore box backup: %w", err)
	}
	return resp, nil
}

// VerifyBackup restore-tests a stored dump via gRPC.
func (c *GRPCClient) VerifyBackup(req *pb.VerifyBackupRequest) (*pb.VerifyBackupResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute) // a restore test is a full restore
	defer cancel()

	resp, err := c.backupClient.VerifyBackup(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to verify backup: %w", err)
	}
	return resp, nil
}

// DeleteBackup removes a stored dump and its index entry via gRPC.
func (c *GRPCClient) DeleteBackup(id string) (*pb.DeleteBackupResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	resp, err := c.backupClient.DeleteBackup(ctx, &pb.DeleteBackupRequest{Id: id})
	if err != nil {
		return nil, fmt.Errorf("failed to delete backup: %w", err)
	}
	return resp, nil
}

// PruneBackups deletes older backups for a tenant, keeping the newest N
// per database (#1839).
func (c *GRPCClient) PruneBackups(req *pb.PruneBackupsRequest) (*pb.PruneBackupsResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	resp, err := c.backupClient.PruneBackups(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to prune backups: %w", err)
	}
	return resp, nil
}

// CreateVolume creates a shared CephFS volume via gRPC.
func (c *GRPCClient) CreateVolume(req *pb.CreateVolumeRequest) (*pb.CreateVolumeResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	return c.volumeClient.CreateVolume(ctx, req)
}

// ListVolumes lists shared volumes (and capability) via gRPC.
func (c *GRPCClient) ListVolumes(pool string) (*pb.ListVolumesResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return c.volumeClient.ListVolumes(ctx, &pb.ListVolumesRequest{Pool: pool})
}

// DeleteVolume deletes a shared volume via gRPC.
func (c *GRPCClient) DeleteVolume(name, pool string, force bool) (*pb.DeleteVolumeResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return c.volumeClient.DeleteVolume(ctx, &pb.DeleteVolumeRequest{Name: name, Pool: pool, Force: force})
}

// AttachVolume mounts a shared volume into a container via gRPC.
func (c *GRPCClient) AttachVolume(req *pb.AttachVolumeRequest) (*pb.AttachVolumeResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	return c.volumeClient.AttachVolume(ctx, req)
}

// DetachVolume unmounts a shared volume from a container via gRPC.
func (c *GRPCClient) DetachVolume(volume, container string) (*pb.DetachVolumeResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return c.volumeClient.DetachVolume(ctx, &pb.DetachVolumeRequest{Volume: volume, Container: container})
}

// SpawnSandbox creates an ephemeral, no-SSH sandbox via gRPC (#1488 Phase
// 1). 60s covers the cold-path floor (image clone + boot + network wait);
// Phase 3's warm-pool claim will be far under this.
func (c *GRPCClient) SpawnSandbox(req *pb.SpawnSandboxRequest) (*pb.SpawnSandboxResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	return c.sandboxClient.SpawnSandbox(ctx, req)
}

// ExecInSandbox runs one command inside a sandbox via gRPC. Longer timeout
// than the other sandbox verbs — the command itself, not the RPC
// round-trip, is what can legitimately take a while.
func (c *GRPCClient) ExecInSandbox(req *pb.ExecInSandboxRequest) (*pb.ExecInSandboxResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	return c.sandboxClient.ExecInSandbox(ctx, req)
}

// WriteFileInSandbox writes a file into a sandbox via gRPC.
func (c *GRPCClient) WriteFileInSandbox(req *pb.WriteFileInSandboxRequest) (*pb.WriteFileInSandboxResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	return c.sandboxClient.WriteFileInSandbox(ctx, req)
}

// ReadFileInSandbox reads a file back out of a sandbox via gRPC.
func (c *GRPCClient) ReadFileInSandbox(sandboxID, path string) (*pb.ReadFileInSandboxResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	return c.sandboxClient.ReadFileInSandbox(ctx, &pb.ReadFileInSandboxRequest{SandboxId: sandboxID, Path: path})
}

// DeleteSandbox destroys a sandbox immediately via gRPC.
func (c *GRPCClient) DeleteSandbox(sandboxID string) (*pb.DeleteSandboxResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return c.sandboxClient.DeleteSandbox(ctx, &pb.DeleteSandboxRequest{SandboxId: sandboxID})
}

// GetPoolStatus reports the warm pool's per-template ready/warming counts
// via gRPC (#1488 Phase 4).
func (c *GRPCClient) GetPoolStatus() (*pb.GetPoolStatusResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return c.sandboxClient.GetPoolStatus(ctx, &pb.GetPoolStatusRequest{})
}

// GetKMSStatus reports the active KMS backend + envelope state via gRPC.
func (c *GRPCClient) GetKMSStatus() (*pb.GetKMSStatusResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.kmsClient.GetKMSStatus(ctx, &pb.GetKMSStatusRequest{})
	if err != nil {
		return nil, fmt.Errorf("get kms status: %w", err)
	}
	return resp, nil
}

// GetEnvelopeCoverage reports secret counts by encryption mode via gRPC.
func (c *GRPCClient) GetEnvelopeCoverage() (*pb.GetEnvelopeCoverageResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.kmsClient.GetEnvelopeCoverage(ctx, &pb.GetEnvelopeCoverageRequest{})
	if err != nil {
		return nil, fmt.Errorf("get envelope coverage: %w", err)
	}
	return resp, nil
}

// MigrateToEnvelope triggers the legacy→envelope re-wrap via gRPC. A
// large backlog can exceed the default deadline; the timeout scales
// loosely with maxRows (0 = unlimited → a generous ceiling).
func (c *GRPCClient) MigrateToEnvelope(req *pb.MigrateToEnvelopeRequest) (*pb.MigrateToEnvelopeResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	resp, err := c.kmsClient.MigrateToEnvelope(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("migrate to envelope: %w", err)
	}
	return resp, nil
}

// GetGuardrailPolicy reads the server-side guardrail policy via gRPC (#2368).
func (c *GRPCClient) GetGuardrailPolicy() (*pb.GetGuardrailPolicyResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.guardrailPolicyClient.GetGuardrailPolicy(ctx, &pb.GetGuardrailPolicyRequest{})
	if err != nil {
		return nil, fmt.Errorf("get guardrail policy: %w", err)
	}
	return resp, nil
}

// GetGuardrailStatus reads the effective response guardrail policy via gRPC
// (#2737).
func (c *GRPCClient) GetGuardrailStatus() (*pb.GetGuardrailStatusResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.guardrailPolicyClient.GetGuardrailStatus(ctx, &pb.GetGuardrailStatusRequest{})
	if err != nil {
		return nil, fmt.Errorf("get guardrail status: %w", err)
	}
	return resp, nil
}

// SetGuardrailHook switches the managed guardrail hook drop-in for one box
// via gRPC (#3762; admin only).
func (c *GRPCClient) SetGuardrailHook(username string, enabled bool) (*pb.GuardrailHookBoxCoverage, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	resp, err := c.guardrailHookClient.SetGuardrailHook(ctx, &pb.SetGuardrailHookRequest{Username: username, Enabled: enabled})
	if err != nil {
		return nil, fmt.Errorf("set guardrail hook: %w", err)
	}
	return resp.GetBox(), nil
}

// SetBoxTraceMode switches a box's agent task trace via gRPC (#4383; admin
// only).
func (c *GRPCClient) SetBoxTraceMode(username string, mode pb.BoxTraceMode) (*pb.GuardrailHookBoxCoverage, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	resp, err := c.guardrailHookClient.SetBoxTraceMode(ctx, &pb.SetBoxTraceModeRequest{Username: username, Mode: mode})
	if err != nil {
		return nil, fmt.Errorf("set box trace mode: %w", err)
	}
	return resp.GetBox(), nil
}

// GetGuardrailHookCoverage reads one box's guardrail hook coverage via gRPC
// (#3762).
func (c *GRPCClient) GetGuardrailHookCoverage(username string) (*pb.GuardrailHookBoxCoverage, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.guardrailHookClient.GetGuardrailHookCoverage(ctx, &pb.GetGuardrailHookCoverageRequest{Username: username})
	if err != nil {
		return nil, fmt.Errorf("get guardrail hook coverage: %w", err)
	}
	return resp.GetBox(), nil
}

// ListGuardrailHookCoverage reads coverage for every box with the hook
// switched on via gRPC (#3762; admin only).
func (c *GRPCClient) ListGuardrailHookCoverage() ([]*pb.GuardrailHookBoxCoverage, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.guardrailHookClient.ListGuardrailHookCoverage(ctx, &pb.ListGuardrailHookCoverageRequest{})
	if err != nil {
		return nil, fmt.Errorf("list guardrail hook coverage: %w", err)
	}
	return resp.GetBoxes(), nil
}

// RedactBoxText redacts text with one box's guardrail engine via gRPC
// (#3969). A refusal is a response, not an error; an error means no text.
func (c *GRPCClient) RedactBoxText(req *pb.RedactBoxTextRequest) (*pb.RedactBoxTextResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	resp, err := c.guardrailHookClient.RedactBoxText(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("redact text: %w", err)
	}
	return resp, nil
}

// SetGuardrailPolicy replaces the server-side guardrail policy via gRPC
// (admin only).
func (c *GRPCClient) SetGuardrailPolicy(req *pb.SetGuardrailPolicyRequest) (*pb.SetGuardrailPolicyResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.guardrailPolicyClient.SetGuardrailPolicy(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("set guardrail policy: %w", err)
	}
	return resp, nil
}

// SetGuardrailBaselineMode switches the baseline response scan between LOG
// and BLOCK via gRPC (#2738; admin only).
func (c *GRPCClient) SetGuardrailBaselineMode(mode pb.GuardrailBaselineMode) (*pb.SetGuardrailBaselineModeResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.guardrailPolicyClient.SetGuardrailBaselineMode(ctx, &pb.SetGuardrailBaselineModeRequest{Mode: mode})
	if err != nil {
		return nil, fmt.Errorf("set guardrail baseline mode: %w", err)
	}
	return resp, nil
}

// retentionCall runs one RetentionService call with the usual timeout (#2875).
func retentionCall[T any](op string, call func(context.Context) (T, error)) (T, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := call(ctx)
	if err != nil {
		var zero T
		return zero, fmt.Errorf("%s: %w", op, err)
	}
	return resp, nil
}

// GetRetentionPolicy reads the retention windows via gRPC (admin only).
func (c *GRPCClient) GetRetentionPolicy() (*pb.GetRetentionPolicyResponse, error) {
	return retentionCall("get retention policy", func(ctx context.Context) (*pb.GetRetentionPolicyResponse, error) {
		return c.retentionClient.GetRetentionPolicy(ctx, &pb.GetRetentionPolicyRequest{})
	})
}

// SetRetentionPolicy changes retention windows via gRPC (admin only).
func (c *GRPCClient) SetRetentionPolicy(req *pb.SetRetentionPolicyRequest) (*pb.SetRetentionPolicyResponse, error) {
	return retentionCall("set retention policy", func(ctx context.Context) (*pb.SetRetentionPolicyResponse, error) {
		return c.retentionClient.SetRetentionPolicy(ctx, req)
	})
}

// ListLegalHolds lists the active legal holds via gRPC (admin only).
func (c *GRPCClient) ListLegalHolds() (*pb.ListLegalHoldsResponse, error) {
	return retentionCall("list legal holds", func(ctx context.Context) (*pb.ListLegalHoldsResponse, error) {
		return c.retentionClient.ListLegalHolds(ctx, &pb.ListLegalHoldsRequest{})
	})
}

// SetLegalHold places a legal hold on an org via gRPC (admin only).
func (c *GRPCClient) SetLegalHold(req *pb.SetLegalHoldRequest) (*pb.SetLegalHoldResponse, error) {
	return retentionCall("set legal hold", func(ctx context.Context) (*pb.SetLegalHoldResponse, error) {
		return c.retentionClient.SetLegalHold(ctx, req)
	})
}

// ReleaseLegalHold releases an org's legal hold via gRPC (admin only).
func (c *GRPCClient) ReleaseLegalHold(orgID string) (*pb.ReleaseLegalHoldResponse, error) {
	return retentionCall("release legal hold", func(ctx context.Context) (*pb.ReleaseLegalHoldResponse, error) {
		return c.retentionClient.ReleaseLegalHold(ctx, &pb.ReleaseLegalHoldRequest{OrgId: orgID})
	})
}

// GetRetentionMode reads the retention mode via gRPC (admin only).
func (c *GRPCClient) GetRetentionMode() (*pb.GetRetentionModeResponse, error) {
	return retentionCall("get retention mode", func(ctx context.Context) (*pb.GetRetentionModeResponse, error) {
		return c.retentionClient.GetRetentionMode(ctx, &pb.GetRetentionModeRequest{})
	})
}

// SetRetentionMode switches the retention mode via gRPC (admin only).
func (c *GRPCClient) SetRetentionMode(req *pb.SetRetentionModeRequest) (*pb.SetRetentionModeResponse, error) {
	return retentionCall("set retention mode", func(ctx context.Context) (*pb.SetRetentionModeResponse, error) {
		return c.retentionClient.SetRetentionMode(ctx, req)
	})
}

// GetRetentionReport reads the retention report via gRPC (admin only);
// refresh runs a count-only preview now instead of returning the last
// periodic report.
func (c *GRPCClient) GetRetentionReport(refresh bool) (*pb.GetRetentionReportResponse, error) {
	return retentionCall("get retention report", func(ctx context.Context) (*pb.GetRetentionReportResponse, error) {
		return c.retentionClient.GetRetentionReport(ctx, &pb.GetRetentionReportRequest{Refresh: refresh})
	})
}

// ListApps lists all applications via gRPC
func (c *GRPCClient) ListApps(username string, stateFilter pb.AppState) ([]*pb.App, int32, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	req := &pb.ListAppsRequest{
		Username:    username,
		StateFilter: stateFilter,
	}

	resp, err := c.appClient.ListApps(ctx, req)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to list apps: %w", err)
	}

	return resp.Apps, resp.TotalCount, nil
}

// GetApp gets information about a specific application via gRPC
func (c *GRPCClient) GetApp(username, appName string) (*pb.App, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	req := &pb.GetAppRequest{
		Username: username,
		AppName:  appName,
	}

	resp, err := c.appClient.GetApp(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to get app: %w", err)
	}

	return resp.App, nil
}

// StopApp stops an application via gRPC
func (c *GRPCClient) StopApp(username, appName string) (*pb.App, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	req := &pb.StopAppRequest{
		Username: username,
		AppName:  appName,
	}

	resp, err := c.appClient.StopApp(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to stop app: %w", err)
	}

	return resp.App, nil
}

// StartApp starts an application via gRPC
func (c *GRPCClient) StartApp(username, appName string) (*pb.App, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	req := &pb.StartAppRequest{
		Username: username,
		AppName:  appName,
	}

	resp, err := c.appClient.StartApp(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to start app: %w", err)
	}

	return resp.App, nil
}

// RestartApp restarts an application via gRPC
func (c *GRPCClient) RestartApp(username, appName string) (*pb.App, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	req := &pb.RestartAppRequest{
		Username: username,
		AppName:  appName,
	}

	resp, err := c.appClient.RestartApp(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to restart app: %w", err)
	}

	return resp.App, nil
}

// DeleteApp deletes an application via gRPC
func (c *GRPCClient) DeleteApp(username, appName string, removeData bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	req := &pb.DeleteAppRequest{
		Username:   username,
		AppName:    appName,
		RemoveData: removeData,
	}

	_, err := c.appClient.DeleteApp(ctx, req)
	if err != nil {
		return fmt.Errorf("failed to delete app: %w", err)
	}

	return nil
}

// GetAppLogs gets application logs via gRPC
func (c *GRPCClient) GetAppLogs(username, appName string, tailLines int32) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	req := &pb.GetAppLogsRequest{
		Username:  username,
		AppName:   appName,
		TailLines: tailLines,
		Follow:    false,
	}

	stream, err := c.appClient.GetAppLogs(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to get app logs: %w", err)
	}

	var logs []string
	for {
		resp, err := stream.Recv()
		if err != nil {
			break // End of stream or error
		}
		logs = append(logs, resp.LogLines...)
	}

	return logs, nil
}

// ============================================
// Network Service Methods
// ============================================

// ListRoutes lists all proxy routes via gRPC
func (c *GRPCClient) ListRoutes(username string, activeOnly bool) ([]*pb.ProxyRoute, int32, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	req := &pb.GetRoutesRequest{
		Username:   username,
		ActiveOnly: activeOnly,
	}

	resp, err := c.networkClient.GetRoutes(ctx, req)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to list routes: %w", err)
	}

	return resp.Routes, resp.TotalCount, nil
}

// AddRoute adds a new proxy route via gRPC
func (c *GRPCClient) AddRoute(domain, targetIP string, targetPort int32, containerName, description string) (*pb.ProxyRoute, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	req := &pb.AddRouteRequest{
		Domain:        domain,
		TargetIp:      targetIP,
		TargetPort:    targetPort,
		ContainerName: containerName,
		Description:   description,
	}

	resp, err := c.networkClient.AddRoute(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to add route: %w", err)
	}

	return resp.Route, nil
}

// UpdateRoute updates an existing proxy route via gRPC
func (c *GRPCClient) UpdateRoute(domain, targetIP string, targetPort int32, containerName, description string) (*pb.ProxyRoute, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	req := &pb.UpdateRouteRequest{
		Domain:        domain,
		TargetIp:      targetIP,
		TargetPort:    targetPort,
		ContainerName: containerName,
		Description:   description,
	}

	resp, err := c.networkClient.UpdateRoute(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to update route: %w", err)
	}

	return resp.Route, nil
}

// DeleteRoute deletes a proxy route via gRPC
func (c *GRPCClient) DeleteRoute(domain string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	req := &pb.DeleteRouteRequest{
		Domain: domain,
	}

	_, err := c.networkClient.DeleteRoute(ctx, req)
	if err != nil {
		return fmt.Errorf("failed to delete route: %w", err)
	}

	return nil
}

// ListPassthroughRoutes lists all TCP/UDP passthrough routes via gRPC
func (c *GRPCClient) ListPassthroughRoutes() ([]*pb.PassthroughRoute, int32, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	resp, err := c.networkClient.ListPassthroughRoutes(ctx, &pb.ListPassthroughRoutesRequest{})
	if err != nil {
		return nil, 0, fmt.Errorf("failed to list passthrough routes: %w", err)
	}

	return resp.Routes, resp.TotalCount, nil
}

// AddPassthroughRoute adds a new TCP/UDP passthrough route via gRPC
func (c *GRPCClient) AddPassthroughRoute(externalPort, targetPort int32, targetIP string, protocol pb.RouteProtocol, containerName, description string) (*pb.PassthroughRoute, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	req := &pb.AddPassthroughRouteRequest{
		ExternalPort:  externalPort,
		TargetIp:      targetIP,
		TargetPort:    targetPort,
		Protocol:      protocol,
		ContainerName: containerName,
		Description:   description,
	}

	resp, err := c.networkClient.AddPassthroughRoute(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to add passthrough route: %w", err)
	}

	return resp.Route, nil
}

// DeletePassthroughRoute deletes a TCP/UDP passthrough route via gRPC
func (c *GRPCClient) DeletePassthroughRoute(externalPort int32, protocol pb.RouteProtocol) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	req := &pb.DeletePassthroughRouteRequest{
		ExternalPort: externalPort,
		Protocol:     protocol,
	}

	_, err := c.networkClient.DeletePassthroughRoute(ctx, req)
	if err != nil {
		return fmt.Errorf("failed to delete passthrough route: %w", err)
	}

	return nil
}

// StartEgressProxy asks the daemon to bridge a host-loopback SOCKS (exposed by
// the caller via `ssh -R`) into a box's netns (#808 egress-via-client). Returns
// the in-box SOCKS address to point the box's apps at.
func (c *GRPCClient) StartEgressProxy(containerName string, upstreamPort, proxyPort int32) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	resp, err := c.networkClient.StartEgressProxy(ctx, &pb.StartEgressProxyRequest{
		ContainerName: containerName,
		UpstreamPort:  upstreamPort,
		ProxyPort:     proxyPort,
	})
	if err != nil {
		return "", fmt.Errorf("failed to start egress proxy: %w", err)
	}
	return resp.GetSocksAddress(), nil
}

// StopEgressProxy tears down the egress-via-client relay for a box.
func (c *GRPCClient) StopEgressProxy(containerName string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if _, err := c.networkClient.StopEgressProxy(ctx, &pb.StopEgressProxyRequest{
		ContainerName: containerName,
	}); err != nil {
		return fmt.Errorf("failed to stop egress proxy: %w", err)
	}
	return nil
}

// --- container snapshots (#1160) ----------------------------------------

// CreateContainerSnapshot snapshots a container's dataset via gRPC.
func (c *GRPCClient) CreateContainerSnapshot(req *pb.CreateContainerSnapshotRequest) (*pb.CreateContainerSnapshotResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	resp, err := c.client.CreateContainerSnapshot(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to create snapshot: %w", err)
	}
	return resp, nil
}

// ListContainerSnapshots lists a container's snapshots via gRPC.
func (c *GRPCClient) ListContainerSnapshots(req *pb.ListContainerSnapshotsRequest) (*pb.ListContainerSnapshotsResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	resp, err := c.client.ListContainerSnapshots(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to list snapshots: %w", err)
	}
	return resp, nil
}

// DeleteContainerSnapshot destroys a snapshot via gRPC.
func (c *GRPCClient) DeleteContainerSnapshot(req *pb.DeleteContainerSnapshotRequest) (*pb.DeleteContainerSnapshotResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	resp, err := c.client.DeleteContainerSnapshot(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to delete snapshot: %w", err)
	}
	return resp, nil
}

// RollbackContainerSnapshot rolls a container back to a snapshot via gRPC.
func (c *GRPCClient) RollbackContainerSnapshot(req *pb.RollbackContainerSnapshotRequest) (*pb.RollbackContainerSnapshotResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	resp, err := c.client.RollbackContainerSnapshot(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to roll back snapshot: %w", err)
	}
	return resp, nil
}

// --- managed Kubernetes clusters (#1413) -------------------------------

// CreateCluster records a new managed cluster (provisioning is
// asynchronous on the daemon).
func (c *GRPCClient) CreateCluster(req *pb.CreateClusterRequest) (*pb.CreateClusterResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	return c.clusterClient.CreateCluster(ctx, req)
}

// ListClusters lists managed clusters (owner "" = the caller's own;
// admins list all).
func (c *GRPCClient) ListClusters(owner string) (*pb.ListClustersResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return c.clusterClient.ListClusters(ctx, &pb.ListClustersRequest{Owner: owner})
}

// GetCluster fetches one managed cluster.
func (c *GRPCClient) GetCluster(name, owner string) (*pb.GetClusterResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return c.clusterClient.GetCluster(ctx, &pb.GetClusterRequest{Name: name, Owner: owner})
}

// DeleteCluster tears down a managed cluster.
func (c *GRPCClient) DeleteCluster(name, owner string) (*pb.DeleteClusterResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	return c.clusterClient.DeleteCluster(ctx, &pb.DeleteClusterRequest{Name: name, Owner: owner})
}

// GetClusterKubeconfig reads a READY cluster's admin kubeconfig.
func (c *GRPCClient) GetClusterKubeconfig(name, owner string) (*pb.GetClusterKubeconfigResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	return c.clusterClient.GetClusterKubeconfig(ctx, &pb.GetClusterKubeconfigRequest{Name: name, Owner: owner})
}

// GetClusterStatus returns nodes, per-group counts, and scale events.
func (c *GRPCClient) GetClusterStatus(name, owner string, eventsLimit int32) (*pb.GetClusterStatusResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return c.clusterClient.GetClusterStatus(ctx, &pb.GetClusterStatusRequest{Name: name, Owner: owner, EventsLimit: eventsLimit})
}

// UpdateClusterNodePool replaces a cluster's node groups.
func (c *GRPCClient) UpdateClusterNodePool(req *pb.UpdateClusterNodePoolRequest) (*pb.UpdateClusterNodePoolResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	return c.clusterClient.UpdateClusterNodePool(ctx, req)
}

// SetTrackerConnection creates or updates a tenant's tracker connection.
// Requires tracker:admin.
func (c *GRPCClient) SetTrackerConnection(req *pb.SetTrackerConnectionRequest) (*pb.TrackerConnection, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.trackerClient.SetTrackerConnection(ctx, req)
	if err != nil {
		return nil, "", fmt.Errorf("set tracker connection: %w", err)
	}
	return resp.Connection, resp.Message, nil
}

// ListTrackerConnections returns every tracker connection a tenant owns.
func (c *GRPCClient) ListTrackerConnections(username string) ([]*pb.TrackerConnection, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.trackerClient.ListTrackerConnections(ctx, &pb.ListTrackerConnectionsRequest{Username: username})
	if err != nil {
		return nil, fmt.Errorf("list tracker connections: %w", err)
	}
	return resp.Connections, nil
}

// DeleteTrackerConnection removes a named tracker connection. Does not
// delete the credential secret it referenced.
func (c *GRPCClient) DeleteTrackerConnection(username, name string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.trackerClient.DeleteTrackerConnection(ctx, &pb.DeleteTrackerConnectionRequest{
		Username: username, Name: name,
	})
	if err != nil {
		return "", fmt.Errorf("delete tracker connection: %w", err)
	}
	return resp.Message, nil
}

// SetTrackerRoute creates or updates a scope -> skill route on a tracker
// connection (#2021). Requires tracker:admin.
func (c *GRPCClient) SetTrackerRoute(req *pb.SetTrackerRouteRequest) (*pb.TrackerRoute, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.trackerClient.SetTrackerRoute(ctx, req)
	if err != nil {
		return nil, "", fmt.Errorf("set tracker route: %w", err)
	}
	return resp.Route, resp.Message, nil
}

// ListTrackerRoutes returns a tracker connection's scope routes (#2021).
func (c *GRPCClient) ListTrackerRoutes(username, connection string) ([]*pb.TrackerRoute, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.trackerClient.ListTrackerRoutes(ctx, &pb.ListTrackerRoutesRequest{Username: username, Connection: connection})
	if err != nil {
		return nil, fmt.Errorf("list tracker routes: %w", err)
	}
	return resp.Routes, nil
}

// DeleteTrackerRoute removes one scope route (#2021).
func (c *GRPCClient) DeleteTrackerRoute(req *pb.DeleteTrackerRouteRequest) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.trackerClient.DeleteTrackerRoute(ctx, req)
	if err != nil {
		return "", fmt.Errorf("delete tracker route: %w", err)
	}
	return resp.Message, nil
}

// DispatchTrackerIssues runs one dispatcher tick (#2022). Same long
// deadline as the HTTP transport: the tick provisions boxes
// synchronously. maxStarts bounds the runs the tick starts (#2270); 0
// is unlimited.
func (c *GRPCClient) DispatchTrackerIssues(username, connection string, maxStarts int32) (*pb.DispatchTrackerIssuesResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), TrackerDispatchTimeout)
	defer cancel()
	resp, err := c.trackerClient.DispatchTrackerIssues(ctx, &pb.DispatchTrackerIssuesRequest{Username: username, Connection: connection, MaxStarts: maxStarts})
	if err != nil {
		return nil, fmt.Errorf("dispatch tracker issues: %w", err)
	}
	return resp, nil
}

// ListTrackerDispatches returns a connection's dispatch rows (#2022).
func (c *GRPCClient) ListTrackerDispatches(username, connection string, state pb.TrackerDispatchState) ([]*pb.TrackerDispatch, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.trackerClient.ListTrackerDispatches(ctx, &pb.ListTrackerDispatchesRequest{Username: username, Connection: connection, State: state})
	if err != nil {
		return nil, fmt.Errorf("list tracker dispatches: %w", err)
	}
	return resp.Dispatches, nil
}

// GetTrackerStatus probes a tracker connection's credential live —
// reachability, validity, scopes, expiry, and breadth. Longer timeout
// than the other tracker calls since it makes a real upstream HTTP
// request to the tracker itself.
func (c *GRPCClient) GetTrackerStatus(username, name string) (*pb.GetTrackerStatusResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.trackerClient.GetTrackerStatus(ctx, &pb.GetTrackerStatusRequest{
		Username: username, Name: name,
	})
	if err != nil {
		return nil, fmt.Errorf("get tracker status: %w", err)
	}
	return resp, nil
}

// GetTrackerIssue reads a single issue, including its comments. Longer
// timeout than the connection-CRUD calls since it reaches the tracker
// itself (potentially two upstream requests — issue plus comments).
func (c *GRPCClient) GetTrackerIssue(req *pb.GetTrackerIssueRequest) (*pb.TrackerIssue, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.trackerClient.GetTrackerIssue(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("get tracker issue: %w", err)
	}
	return resp.Issue, nil
}

// ListTrackerIssues enumerates issues, optionally filtered.
func (c *GRPCClient) ListTrackerIssues(req *pb.ListTrackerIssuesRequest) ([]*pb.TrackerIssue, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.trackerClient.ListTrackerIssues(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("list tracker issues: %w", err)
	}
	return resp.Issues, nil
}

// GetTrackerChange reads a single change request's state and CI
// verdict.
func (c *GRPCClient) GetTrackerChange(req *pb.GetTrackerChangeRequest) (*pb.TrackerChange, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.trackerClient.GetTrackerChange(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("get tracker change: %w", err)
	}
	return resp.Change, nil
}

// SubmitTrackerChange bundles the calling run's committed workspace out
// of its box, pushes it, and opens a change request (#1923). A longer
// timeout than the read verbs: it execs in the box, transfers a bundle,
// and makes an upstream call to open the change — closer to the
// heavier end of this client's RPCs than a plain read.
func (c *GRPCClient) SubmitTrackerChange(req *pb.SubmitTrackerChangeRequest) (*pb.TrackerChange, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	resp, err := c.trackerClient.SubmitTrackerChange(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("submit tracker change: %w", err)
	}
	return resp.Change, nil
}

// SubmitTrackerChangeFiles opens a change request from a file set over
// the connection's broker credential (#3005). Same timeout as
// SubmitTrackerChange: a fetch, a push and an upstream call.
func (c *GRPCClient) SubmitTrackerChangeFiles(req *pb.SubmitTrackerChangeFilesRequest) (*pb.TrackerChange, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	resp, err := c.trackerClient.SubmitTrackerChangeFiles(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("submit tracker change files: %w", err)
	}
	return resp.Change, nil
}

// CommentOnTrackerIssue posts a stamped, sanitized comment on an issue
// or change request.
func (c *GRPCClient) CommentOnTrackerIssue(req *pb.CommentOnTrackerIssueRequest) (*pb.TrackerComment, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.trackerClient.CommentOnTrackerIssue(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("comment on tracker issue: %w", err)
	}
	return resp.Comment, nil
}

// ClaimTrackerIssue attempts to claim an issue for the calling run.
func (c *GRPCClient) ClaimTrackerIssue(req *pb.ClaimTrackerIssueRequest) (*pb.ClaimTrackerIssueResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.trackerClient.ClaimTrackerIssue(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("claim tracker issue: %w", err)
	}
	return resp, nil
}

// SetTrackerIssueLabels adds and/or removes labels on an issue.
func (c *GRPCClient) SetTrackerIssueLabels(req *pb.SetTrackerIssueLabelsRequest) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.trackerClient.SetTrackerIssueLabels(ctx, req)
	if err != nil {
		return "", fmt.Errorf("set tracker issue labels: %w", err)
	}
	return resp.Message, nil
}

// CreateTrackerIssue files a follow-up issue on the connection's
// tracker (#2024).
func (c *GRPCClient) CreateTrackerIssue(req *pb.CreateTrackerIssueRequest) (*pb.TrackerIssue, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.trackerClient.CreateTrackerIssue(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("create tracker issue: %w", err)
	}
	return resp.Issue, nil
}

// --- AnonymousBoxService (#2197) ---------------------------------------

// EnsureAnonymousBox resolves or creates the anonymous VM for a key.
func (c *GRPCClient) EnsureAnonymousBox(req *pb.EnsureAnonymousBoxRequest) (*pb.EnsureAnonymousBoxResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute) // a cold VM boot
	defer cancel()
	return c.anonClient.EnsureAnonymousBox(ctx, req)
}

// ClaimAnonymousBox binds an anonymous box to a tenant via its claim token.
func (c *GRPCClient) ClaimAnonymousBox(req *pb.ClaimAnonymousBoxRequest) (*pb.ClaimAnonymousBoxResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	return c.anonClient.ClaimAnonymousBox(ctx, req)
}

// GetAnonymousDoorConfig returns the door's state and fixed limits.
func (c *GRPCClient) GetAnonymousDoorConfig() (*pb.AnonymousDoorConfig, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return c.anonClient.GetAnonymousDoorConfig(ctx, &pb.GetAnonymousDoorConfigRequest{})
}

// SetAnonymousDoorConfig flips the kill switch / edits bans.
func (c *GRPCClient) SetAnonymousDoorConfig(cfg *pb.AnonymousDoorConfig) (*pb.AnonymousDoorConfig, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return c.anonClient.SetAnonymousDoorConfig(ctx, &pb.SetAnonymousDoorConfigRequest{Config: cfg})
}

// ListAnonymousBoxes lists every live anonymous box on the daemon.
func (c *GRPCClient) ListAnonymousBoxes() (*pb.ListAnonymousBoxesResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return c.anonClient.ListAnonymousBoxes(ctx, &pb.ListAnonymousBoxesRequest{})
}

// applyProtoLifecycle copies the box lifecycle flags a daemon reports, shared
// by the list and get converters so they cannot drift (#2858).
func applyProtoLifecycle(info *incus.ContainerInfo, c *pb.Container) {
	info.MonitoringEnabled = c.MonitoringEnabled
	info.AutoSleepEnabled = c.AutoSleepEnabled
	info.IdleThresholdMinutes = c.IdleThresholdMinutes
	info.PodmanEnabled = c.PodmanEnabled
	if v, ok := toolaccess.ConfigValue(c.ToolAccess); ok {
		info.ToolAccess = v
	}
	// TTL and the last stop (#3977), so `containarium get` can state them.
	if c.TtlExpiresAt != nil {
		info.TTLExpiresAt = c.TtlExpiresAt.AsTime()
	}
	if c.StoppedAt != nil {
		info.StoppedAt = c.StoppedAt.AsTime()
	}
	if v, ok := boxlifecycle.ConfigValue(c.LastStopReason); ok {
		info.StopReason = v
	}
	// Kept from the box's create (#4200), so `containarium get` shows them.
	info.ProvisioningWarnings = c.ProvisioningWarnings
	// Why a failed async create failed (#4250).
	info.ProvisioningError = c.ProvisioningError
	info.BackendID = c.BackendId
	// `prune` skips protected boxes (#284).
	if c.DeletePolicy == pb.DeletePolicy_DELETE_POLICY_PROTECTED {
		info.DeletePolicy = incus.DeletePolicyProtected
	}
	info.DeletePolicyReported = c.DeletePolicyReported
}

// QueryTraceEvents reads one page of a session's agent task trace via gRPC
// (#4384). Follow next_offset for the rest.
func (c *GRPCClient) QueryTraceEvents(req *pb.QueryTraceEventsRequest) (*pb.QueryTraceEventsResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	resp, err := pb.NewTraceServiceClient(c.conn).QueryTraceEvents(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("query trace events: %w", err)
	}
	return resp, nil
}
