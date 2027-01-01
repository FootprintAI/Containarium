package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/footprintai/containarium/internal/limitio"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/footprintai/containarium/internal/boxlifecycle"
	"github.com/footprintai/containarium/internal/boxlogs"
	"github.com/footprintai/containarium/internal/hostport"
	"github.com/footprintai/containarium/internal/runlog"
	"github.com/footprintai/containarium/internal/tokentransport"
	"github.com/footprintai/containarium/internal/toolaccess"
	"github.com/footprintai/containarium/internal/tracemode"
	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/ostype"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"github.com/footprintai/containarium/pkg/version"
	spb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// HTTPClient wraps an HTTP connection to the containarium REST API
type HTTPClient struct {
	baseURL    string
	token      string
	httpClient *http.Client
	// schemelessServer is the endpoint as given, set when https:// was chosen
	// for it, so a failure can name the opt-out.
	schemelessServer string
}

// HTTPClientOption configures the HTTP transport used by the typed client.
type HTTPClientOption func(*HTTPClient)

// WithHTTPClient reuses a caller's transport, TLS trust and timeouts. The
// caller must finish configuring it before making requests.
func WithHTTPClient(httpClient *http.Client) HTTPClientOption {
	return func(c *HTTPClient) {
		if httpClient != nil {
			c.httpClient = httpClient
		}
	}
}

// EnvAllowPlaintextFallback is the insecure opt-out: when set to a truthy value
// (1, true, yes, on), a scheme-less non-loopback "host:port" means http://
// rather than https:// (#3517, #4051), and a token may be sent to a remote
// http:// server (#4400).
const EnvAllowPlaintextFallback = tokentransport.EnvAllowPlaintext

// ServerURL gives a server endpoint its scheme. An endpoint that already has
// one is returned unchanged. A scheme-less one is http:// on loopback or with
// the opt-out, else https://, so a token never crosses the network in clear by
// default; defaultedTLS reports that https:// was chosen here.
func ServerURL(server string) (url string, defaultedTLS bool) {
	if strings.HasPrefix(server, "http://") || strings.HasPrefix(server, "https://") {
		return server, false
	}
	if hostport.IsLoopback(server) || tokentransport.OptedIn() {
		return "http://" + server, false
	}
	return "https://" + server, true
}

// SchemeDefaultError adds, to a failure on an https:// URL that ServerURL
// chose for server, what to set to reach a plaintext server.
func SchemeDefaultError(server string, err error) error {
	return fmt.Errorf("%w (server %q has no scheme, so https:// was used; for a plaintext server use http://%s or set %s=1)",
		err, server, server, EnvAllowPlaintextFallback)
}

// NewHTTPClient creates a new HTTP client
func NewHTTPClient(baseURL string, token string, options ...HTTPClientOption) (*HTTPClient, error) {
	if baseURL == "" {
		return nil, ErrNoServerConfigured
	}

	// Ensure baseURL has proper format
	server := baseURL
	baseURL, defaultedTLS := ServerURL(baseURL)
	// Remove trailing slash
	baseURL = strings.TrimSuffix(baseURL, "/")

	// Pin HTTP/1.1. Go's default client negotiates HTTP/2 via ALPN against
	// an HTTPS server, but a long-running request (a container create can
	// take minutes) carried on an HTTP/2 connection through a fronting TLS
	// edge intermittently gets the connection reset with
	// `remote error: tls: internal error` — the server still completes the
	// work (the box is provisioned), only the response connection dies. The
	// identical request over HTTP/1.1 (e.g. curl's default) is clean. This
	// REST client issues one request per process, so HTTP/2 multiplexing
	// buys nothing here. Clearing TLSNextProto on a cloned default transport
	// is the documented way to force HTTP/1.1 on net/http while keeping the
	// default dial/timeout/proxy behaviour. See FootprintAI/Containarium#422.
	//
	// Clearing TLSNextProto only removes the h2 *handler* — it does NOT
	// constrain ALPN. A fronting edge that defaults to h2 when the client
	// advertises no ALPN protocols (e.g. Cloudflare) then still negotiates
	// HTTP/2, the server sends h2 frames, and the h1 parser chokes on them:
	// `malformed HTTP response "\x00\x00\x12\x04..."` (an h2 SETTINGS frame),
	// deterministically. Pin the ALPN offer to http/1.1 so the edge serves
	// HTTP/1.1 — matching the clean `curl --http1.1` path.
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ForceAttemptHTTP2 = false
	transport.TLSNextProto = map[string]func(authority string, c *tls.Conn) http.RoundTripper{}
	transport.TLSClientConfig = &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
	}

	client := &HTTPClient{
		baseURL: baseURL,
		token:   token,
		httpClient: &http.Client{
			Timeout: 15 * time.Minute, // Match gRPC client timeout for container creation
			// Refuses a token over remote http:// (#4400). A caller's own
			// client (WithHTTPClient) brings its own transport policy.
			Transport: tokentransport.Guard(transport),
		},
	}
	if defaultedTLS {
		client.schemelessServer = server
	}
	for _, option := range options {
		option(client)
	}
	return client, nil
}

// Close closes the HTTP client (no-op for HTTP, kept for interface compatibility)
func (c *HTTPClient) Close() error {
	return nil
}

// doRequest performs an HTTP request with authentication
// body is the encoded JSON request body, or nil for a bodyless request.
//
// It is []byte rather than interface{} deliberately. The old signature
// marshalled whatever it was handed, so handing it an already-encoded
// []byte silently base64-encoded the payload into a JSON string and the
// daemon rejected it with `proto: syntax error (line 1:1): unexpected
// token "<base64>"` — three client methods shipped broken that way
// (#887). Taking bytes makes that mistake unrepresentable: callers encode
// exactly once, at a site where the payload's type is known.
func (c *HTTPClient) doRequest(ctx context.Context, method, path string, body []byte) (*http.Response, error) {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	return c.doRequestBody(ctx, method, path, bodyReader)
}

// doRequestBody is doRequest with a streamed body (nil for none).
func (c *HTTPClient) doRequestBody(ctx context.Context, method, path string, bodyReader io.Reader) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	// Set headers
	req.Header.Set("Content-Type", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	// Advertise the client version so the daemon can log it and, if it
	// chooses, gate on a minimum-supported client. Both the conventional
	// User-Agent and the explicit header are set; a server reads whichever
	// it prefers.
	req.Header.Set("User-Agent", version.UserAgent())
	req.Header.Set(version.ClientVersionHeader, version.GetVersion())

	resp, err := c.httpClient.Do(req)
	if err != nil && c.schemelessServer != "" {
		return nil, SchemeDefaultError(c.schemelessServer, err)
	}
	return resp, err
}

// drainClose fully drains then closes an HTTP response body. Draining
// before Close matters for HTTP/2: a body closed while still unread makes
// Go send a RST_STREAM (plus a PING) to cancel the stream, which
// Cloudflare and similar edges treat as abusive client behaviour and
// answer by tearing down the whole connection (GOAWAY ENHANCE_YOUR_CALM)
// — see FootprintAI/Containarium#422 and
// https://blog.cloudflare.com/go-and-enhance-your-calm/. This REST client
// is pinned to HTTP/1.1 today (where the concern is moot), but draining on
// every path keeps it correct if HTTP/2 is ever re-enabled, and it's a
// no-op cost when the caller already read the body to EOF.
func drainClose(resp *http.Response) {
	if resp == nil || resp.Body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
}

// StatusError is an error answer from the daemon's REST API. Its text is the
// body's error message, and Status lets a caller tell the answers apart.
type StatusError struct {
	Status  int
	Message string
	Err     error
}

func (e *StatusError) Error() string { return e.Message }
func (e *StatusError) Unwrap() error { return e.Err }

// parseResponse reads and parses the response body
func parseResponse[T any](resp *http.Response) (*T, error) {
	defer drainClose(resp)

	bodyBytes, err := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if err != nil {
		if resp.StatusCode >= 400 {
			return nil, &StatusError{
				Status:  resp.StatusCode,
				Message: fmt.Sprintf("request failed with status %d (failed to read response body: %v)", resp.StatusCode, err),
				Err:     err,
			}
		}
		return nil, fmt.Errorf("failed to read response body: %w", err)
	}

	if resp.StatusCode >= 400 {
		// Try to parse error response
		var errResp struct {
			Error string `json:"error"`
			Code  int    `json:"code"`
		}
		if json.Unmarshal(bodyBytes, &errResp) == nil && errResp.Error != "" {
			return nil, &StatusError{Status: resp.StatusCode, Message: errResp.Error}
		}
		return nil, &StatusError{Status: resp.StatusCode, Message: fmt.Sprintf("request failed with status %d: %s", resp.StatusCode, string(bodyBytes))}
	}

	var result T
	if err := json.Unmarshal(bodyBytes, &result); err != nil {
		return nil, fmt.Errorf("failed to parse response: %w", err)
	}

	return &result, nil
}

// Container response types matching the protobuf JSON output
type containerResponse struct {
	Name                 string                    `json:"name"`
	Username             string                    `json:"username"`
	SshHost              string                    `json:"sshHost"`
	State                string                    `json:"state"`
	Resources            *resourceLimits           `json:"resources"`
	Network              *networkInfo              `json:"network"`
	CreatedAt            string                    `json:"createdAt"`
	Labels               map[string]string         `json:"labels"`
	NetworkTenant        string                    `json:"networkTenant"`
	NetworkTenantSource  incus.NetworkTenantSource `json:"networkTenantSource"`
	Image                string                    `json:"image"`
	PodmanEnabled        bool                      `json:"podmanEnabled"`
	GpuDevice            string                    `json:"gpuDevice"`
	GpuDevices           []string                  `json:"gpuDevices"`
	Isolation            string                    `json:"isolation"`  // protojson enum name, e.g. ISOLATION_TYPE_VM
	ToolAccess           string                    `json:"toolAccess"` // protojson enum name, e.g. BOX_TOOL_ACCESS_NONE
	MonitoringEnabled    bool                      `json:"monitoringEnabled"`
	AutoSleepEnabled     bool                      `json:"autoSleepEnabled"`
	IdleThresholdMinutes int32                     `json:"idleThresholdMinutes"`
	// TTL and the last stop (#3977). The gateway emits unset timestamps as
	// null.
	TtlExpiresAt   *time.Time                  `json:"ttlExpiresAt"`
	StoppedAt      *time.Time                  `json:"stoppedAt"`
	LastStopReason boxlifecycle.JSONStopReason `json:"lastStopReason"`
	// Provisioning warnings kept from the box's create (#4200).
	ProvisioningWarnings []string `json:"provisioningWarnings"`
	// Why a failed async create failed (#4250).
	ProvisioningError string `json:"provisioningError"`
	BackendID         string `json:"backendId"`
	DeletePolicy      string `json:"deletePolicy"` // protojson enum name, e.g. DELETE_POLICY_PROTECTED
	// Absent from a daemon that predates it, which reads as false (#4876).
	DeletePolicyReported bool `json:"deletePolicyReported"`
}

type resourceLimits struct {
	CPU    string `json:"cpu"`
	Memory string `json:"memory"`
	Disk   string `json:"disk"`
}

type networkInfo struct {
	IPAddress  string `json:"ipAddress"`
	MACAddress string `json:"macAddress"`
	Interface  string `json:"interface"`
	Bridge     string `json:"bridge"`
}

type listContainersResponse struct {
	Containers []containerResponse `json:"containers"`
}

type createContainerResponse struct {
	Container *containerResponse `json:"container"`
	// DryRun echoes a validate-only request (#2925); Container is nil then.
	DryRun bool `json:"dryRun"`
	// Warnings are provisioning steps that failed without failing the create (#4171).
	Warnings []string `json:"warnings"`
}

type getContainerResponse struct {
	Container *containerResponse `json:"container"`
}

// containerToIncusInfo converts API response to incus.ContainerInfo
func containerToIncusInfo(c *containerResponse) incus.ContainerInfo {
	info := incus.ContainerInfo{
		Name:     c.Name,
		Username: c.Username,
		SSHHost:  c.SshHost,
		State:    c.State,
		Labels:   c.Labels,
		Tenant:   c.NetworkTenant, NetworkTenantSource: c.NetworkTenantSource,
		InstanceType:         ostype.InstanceTypeFromIsolation(pb.IsolationType(pb.IsolationType_value[c.Isolation])),
		MonitoringEnabled:    c.MonitoringEnabled,
		AutoSleepEnabled:     c.AutoSleepEnabled,
		IdleThresholdMinutes: c.IdleThresholdMinutes,
		PodmanEnabled:        c.PodmanEnabled,
	}

	if c.Network != nil {
		info.IPAddress = c.Network.IPAddress
	}

	if c.Resources != nil {
		info.CPU = c.Resources.CPU
		info.Memory = c.Resources.Memory
	}

	info.GPU = c.GpuDevice
	info.GPUs = c.GpuDevices
	if lvl, ok := pb.BoxToolAccess_value[c.ToolAccess]; ok {
		if v, ok := toolaccess.ConfigValue(pb.BoxToolAccess(lvl)); ok {
			info.ToolAccess = v
		}
	}

	info.CreatedAt = parseCreatedAt(c.CreatedAt)

	if c.TtlExpiresAt != nil {
		info.TTLExpiresAt = *c.TtlExpiresAt
	}
	if c.StoppedAt != nil {
		info.StoppedAt = *c.StoppedAt
	}
	if v, ok := boxlifecycle.ConfigValue(pb.StopReason(c.LastStopReason)); ok {
		info.StopReason = v
	}
	info.ProvisioningWarnings = c.ProvisioningWarnings
	info.ProvisioningError = c.ProvisioningError
	info.BackendID = c.BackendID
	// `prune` skips protected boxes (#284).
	if c.DeletePolicy == pb.DeletePolicy_DELETE_POLICY_PROTECTED.String() {
		info.DeletePolicy = incus.DeletePolicyProtected
	}
	info.DeletePolicyReported = c.DeletePolicyReported

	return info
}

// parseCreatedAt parses the wire `createdAt` field, which is the Container
// proto's int64 Unix-seconds field (#2146) — protojson renders an int64 as
// a quoted decimal string (e.g. "1738000000"), not RFC3339. RFC3339 is also
// accepted so the client keeps working if the wire format ever switches to
// google.protobuf.Timestamp. Empty or unparseable input leaves the zero
// time, same as before this fix.
func parseCreatedAt(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	if sec, err := strconv.ParseInt(s, 10, 64); err == nil {
		return time.Unix(sec, 0)
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t
	}
	return time.Time{}
}

// LocalBackendID returns the backend ID of the daemon itself, "" when it has
// none (no peers). Admin-only on the daemon.
func (c *HTTPClient) LocalBackendID() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	resp, err := c.doRequest(ctx, http.MethodGet, "/v1/backends", nil)
	if err != nil {
		return "", fmt.Errorf("list backends: %w", err)
	}
	defer drainClose(resp)
	body, err := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if err != nil {
		return "", fmt.Errorf("list backends: %w", err)
	}
	if resp.StatusCode >= 400 {
		return "", httpError(body, resp.StatusCode, "list backends")
	}
	out := &pb.ListBackendsResponse{}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(body, out); err != nil {
		return "", fmt.Errorf("list backends: %w", err)
	}
	return localBackendID(out), nil
}

// ListContainers lists all containers via HTTP
func (c *HTTPClient) ListContainers() ([]incus.ContainerInfo, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	resp, err := c.doRequest(ctx, http.MethodGet, "/v1/containers", nil)
	if err != nil {
		return nil, fmt.Errorf("failed to list containers: %w", err)
	}

	result, err := parseResponse[listContainersResponse](resp)
	if err != nil {
		return nil, fmt.Errorf("failed to list containers: %w", err)
	}

	var containers []incus.ContainerInfo
	for _, container := range result.Containers {
		containers = append(containers, containerToIncusInfo(&container))
	}

	return containers, nil
}

// CreateContainer creates a container via HTTP
// GitSourceOpts carries the optional create-time git provisioning
// parameters. Zero value (Source == "") means "no git source" and the
// daemon skips provisioning. Kept as a struct so CreateContainer's
// already-long signature doesn't grow four more positional strings.
// EncryptionOpts carries the per-tenant dataset-encryption request
// (#1198). Bundled into a struct rather than added as two more
// positional parameters: CreateContainer already takes eighteen, and a
// bare `encrypted bool` would sit next to `monitoring bool` where a
// transposed argument compiles cleanly and silently creates the wrong
// container.
type EncryptionOpts struct {
	// Encrypted requests a tenant-scoped ZFS key for this container's
	// dataset. The daemon rejects it with FAILED_PRECONDITION when no
	// KeyProvider is configured — it never falls back to plaintext.
	Encrypted bool
	// TenantID scopes the key. Empty or "default" on a single-tenant
	// daemon; any other value is rejected there with INVALID_ARGUMENT.
	TenantID string
}

type GitSourceOpts struct {
	Source        string // clone URL; empty disables git provisioning
	Ref           string // SHA / branch / tag / refs/pull/N/merge; empty = default branch
	Credential    string // bearer token for private repos
	WorkspacePath string // empty defaults to /workspace
}

func (c *HTTPClient) CreateContainer(username, image, cpu, memory, disk string, sshKeys []string, enablePodman bool, stack string, gpus []string, osType pb.OSType, isolation pb.IsolationType, monitoring bool, pool, backendID string, git GitSourceOpts, ttlSeconds int64, idleStopMinutes int32, disableAutoSleep bool, deleteAfterStoppedSeconds int64, storageClass string, enc EncryptionOpts, memoryRequest, cpuRequest, region string, labels map[string]string, networkTenant ...string) (*incus.ContainerInfo, error) {
	if len(networkTenant) > 0 && networkTenant[0] != "" {
		caps, err := c.GetNetworkTenantCapabilities()
		if err != nil {
			return nil, fmt.Errorf("native Tenant capability check: %w", err)
		}
		if err := requireNativeTenantCapability(caps); err != nil {
			return nil, err
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	req := createContainerRequest{
		Username: username,
		Resources: containerResources{
			CPU:           cpu,
			Memory:        memory,
			Disk:          disk,
			StorageClass:  storageClass,
			MemoryRequest: memoryRequest,
			CPURequest:    cpuRequest,
		},
		SSHKeys:      sshKeys,
		Image:        image,
		EnablePodman: enablePodman,
		Stack:        stack,
		GPUs:         gpus,
		OSType:       osType,
		Isolation:    isolation,
		Monitoring:   monitoring,
		Pool:         pool,
		BackendID:    backendID,
		Encrypted:    enc.Encrypted,
		TenantID:     enc.TenantID,
		Region:       region,
	}
	if len(networkTenant) > 0 {
		req.NetworkTenant = networkTenant[0]
	}
	if len(labels) > 0 {
		req.Labels = labels
	}
	// The four git fields travel together: all present (even when empty)
	// when a source is given, all absent otherwise.
	if git.Source != "" {
		req.GitSource = &git.Source
		req.GitRef = &git.Ref
		req.GitCredential = &git.Credential
		req.WorkspacePath = &git.WorkspacePath
	}
	// Birth TTL (#523), idle-stop (#524), stopped→delete (#525): only
	// included when set, so an unset value stays absent on the wire
	// (0 = disabled) rather than forcing a key the daemon would treat the
	// same but that needlessly differs from a plain create's body.
	if ttlSeconds > 0 {
		req.TTLSeconds = ttlSeconds
	}
	req.DisableAutoSleep = disableAutoSleep
	if idleStopMinutes > 0 {
		req.IdleStopMinutes = idleStopMinutes
	}
	if deleteAfterStoppedSeconds > 0 {
		req.DeleteAfterStoppedSeconds = deleteAfterStoppedSeconds
	}
	reqBody, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}

	resp, err := c.doRequest(ctx, http.MethodPost, "/v1/containers", reqBody)
	if err != nil {
		return nil, fmt.Errorf("failed to create container: %w", err)
	}

	result, err := parseResponse[createContainerResponse](resp)
	if err != nil {
		return nil, fmt.Errorf("failed to create container: %w", err)
	}

	if result.Container == nil {
		return nil, fmt.Errorf("no container returned in response")
	}

	info := containerToIncusInfo(result.Container)
	info.Warnings = result.Warnings
	return &info, nil
}

// CreateContainerAsync is GRPCClient.CreateContainerAsync over the REST API
// (#4236). The body is the request message itself (protojson, as
// ValidateCreate sends it) with async set.
func (c *HTTPClient) CreateContainerAsync(req *pb.CreateContainerRequest) (*incus.ContainerInfo, error) {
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
	body, err := protojson.Marshal(async)
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}
	resp, err := c.doRequest(ctx, http.MethodPost, "/v1/containers", body)
	if err != nil {
		return nil, fmt.Errorf("failed to create container: %w", err)
	}
	result, err := parseResponse[createContainerResponse](resp)
	if err != nil {
		return nil, fmt.Errorf("failed to create container: %w", err)
	}
	if result.Container == nil {
		return nil, fmt.Errorf("no container returned in response")
	}
	info := containerToIncusInfo(result.Container)
	info.Warnings = result.Warnings
	return &info, nil
}

// ValidateCreate is GRPCClient.ValidateCreate over the REST API (#2925): it
// POSTs req with dryRun set and requires the daemon to echo it. The body is the
// request message itself (protojson, the camelCase names grpc-gateway accepts),
// not a second hand-written copy of the create fields.
func (c *HTTPClient) ValidateCreate(req *pb.CreateContainerRequest) error {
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
	body, err := protojson.Marshal(dry)
	if err != nil {
		return fmt.Errorf("marshal request: %w", err)
	}
	resp, err := c.doRequest(ctx, http.MethodPost, "/v1/containers", body)
	if err != nil {
		return fmt.Errorf("pre-flight check failed: %w", err)
	}
	result, err := parseResponse[createContainerResponse](resp)
	if err != nil {
		return fmt.Errorf("pre-flight check failed: %w", err)
	}
	if !result.DryRun {
		return errDryRunNotHonoured
	}
	return nil
}

// ToggleAutoSleep writes the per-container auto-sleep opt-in
// metadata via HTTP. See GRPCClient.ToggleAutoSleep for semantics.
func (c *HTTPClient) ToggleAutoSleep(username string, enabled bool, idleThresholdMinutes int32) (*pb.ToggleAutoSleepResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	path := fmt.Sprintf("/v1/containers/%s/auto-sleep", url.PathEscape(username))
	body, err := json.Marshal(toggleAutoSleepRequest{
		Enabled:              enabled,
		IdleThresholdMinutes: idleThresholdMinutes,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}
	resp, err := c.doRequest(ctx, http.MethodPost, path, body)
	if err != nil {
		return nil, fmt.Errorf("toggle auto-sleep: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		var errResp struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(bodyBytes, &errResp) == nil && errResp.Error != "" {
			return nil, fmt.Errorf("%s", errResp.Error)
		}
		return nil, fmt.Errorf("toggle auto-sleep: status %d", resp.StatusCode)
	}

	out := &pb.ToggleAutoSleepResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// SetContainerTTL schedules (durationSeconds > 0) or clears (== 0) a
// container's auto-delete TTL via the REST shim. Used by the containarium-run
// keep-on-failure path so a kept debug box self-reaps (#264 TTL-404).
//
// A 404 (a daemon too old to expose /v1/containers/{name}/ttl) is mapped to
// gRPC codes.Unimplemented so the `containarium ttl` CLI's isUnimplemented
// soft-path fires identically across both transports — the box won't auto-
// delete on an old daemon, but the Action doesn't hard-fail.
func (c *HTTPClient) SetContainerTTL(username string, durationSeconds int64) (*pb.SetContainerTTLResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	path := fmt.Sprintf("/v1/containers/%s/ttl", url.PathEscape(username))
	body, err := json.Marshal(setContainerTTLRequest{DurationSeconds: durationSeconds})
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}
	resp, err := c.doRequest(ctx, http.MethodPost, path, body)
	if err != nil {
		return nil, fmt.Errorf("set ttl: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode == http.StatusNotFound {
		return nil, status.Errorf(codes.Unimplemented, "server does not expose SetContainerTTL (HTTP 404)")
	}
	if resp.StatusCode >= 400 {
		var errResp struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(bodyBytes, &errResp) == nil && errResp.Error != "" {
			return nil, fmt.Errorf("%s", errResp.Error)
		}
		return nil, fmt.Errorf("set ttl: status %d", resp.StatusCode)
	}

	out := &pb.SetContainerTTLResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// SetContainerDeletePolicy protects (DELETE_POLICY_PROTECTED) or unprotects
// (DELETE_POLICY_UNSPECIFIED) a container from the daemon's automated/bulk
// deletion paths via the REST shim (#284).
//
// A 404 (a daemon too old to expose /v1/containers/{name}/delete-policy) is
// mapped to gRPC codes.Unimplemented so the `containarium protect` CLI's
// soft-path fires identically across both transports.
func (c *HTTPClient) SetContainerDeletePolicy(username string, policy pb.DeletePolicy) (*pb.SetContainerDeletePolicyResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	path := fmt.Sprintf("/v1/containers/%s/delete-policy", url.PathEscape(username))
	// Emit the enum by its proto JSON name so grpc-gateway decodes it into the
	// DeletePolicy enum (it accepts the string form; a bare int would also work
	// but the name is self-documenting on the wire).
	body, err := json.Marshal(setContainerDeletePolicyRequest{DeletePolicy: policy.String()})
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}
	resp, err := c.doRequest(ctx, http.MethodPost, path, body)
	if err != nil {
		return nil, fmt.Errorf("set delete policy: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode == http.StatusNotFound {
		return nil, status.Errorf(codes.Unimplemented, "server does not expose SetContainerDeletePolicy (HTTP 404)")
	}
	if resp.StatusCode >= 400 {
		var errResp struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(bodyBytes, &errResp) == nil && errResp.Error != "" {
			return nil, fmt.Errorf("%s", errResp.Error)
		}
		return nil, fmt.Errorf("set delete policy: status %d", resp.StatusCode)
	}

	out := &pb.SetContainerDeletePolicyResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// SetContainerToolAccess records the tool-access level for platform-started
// runs on a container via the REST shim (#2944); BOX_TOOL_ACCESS_UNSPECIFIED
// clears it. A 404 (a daemon too old to expose /v1/containers/{name}/tool-access)
// is mapped to gRPC codes.Unimplemented so callers see the same soft-path across
// both transports.
func (c *HTTPClient) SetContainerToolAccess(username string, level pb.BoxToolAccess) (*pb.SetContainerToolAccessResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	path := fmt.Sprintf("/v1/containers/%s/tool-access", url.PathEscape(username))
	// The enum goes by its proto JSON name so grpc-gateway decodes it into the
	// BoxToolAccess enum.
	body, err := json.Marshal(setContainerToolAccessRequest{ToolAccess: level.String()})
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}
	resp, err := c.doRequest(ctx, http.MethodPost, path, body)
	if err != nil {
		return nil, fmt.Errorf("set tool access: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode == http.StatusNotFound {
		return nil, status.Errorf(codes.Unimplemented, "server does not expose SetContainerToolAccess (HTTP 404)")
	}
	if resp.StatusCode >= 400 {
		var errResp struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(bodyBytes, &errResp) == nil && errResp.Error != "" {
			return nil, fmt.Errorf("%s", errResp.Error)
		}
		return nil, fmt.Errorf("set tool access: status %d", resp.StatusCode)
	}

	out := &pb.SetContainerToolAccessResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// SetContainerAttribution merges labels onto an existing container via the REST
// shim (cloud #746) — the daemon-side primitive the hosted control plane's
// adopt flow (cloud #539) uses to stamp attribution on a pre-existing box. A
// 404 (daemon too old to expose the endpoint) maps to codes.Unimplemented, so a
// caller can soft-path it the same way as SetContainerDeletePolicy.
func (c *HTTPClient) SetContainerAttribution(username string, labels map[string]string) (*pb.SetContainerAttributionResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	path := fmt.Sprintf("/v1/containers/%s/attribution", url.PathEscape(username))
	body, err := json.Marshal(setContainerAttributionRequest{Labels: labels})
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}
	resp, err := c.doRequest(ctx, http.MethodPost, path, body)
	if err != nil {
		return nil, fmt.Errorf("set attribution: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode == http.StatusNotFound {
		return nil, status.Errorf(codes.Unimplemented, "server does not expose SetContainerAttribution (HTTP 404)")
	}
	if resp.StatusCode >= 400 {
		var errResp struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(bodyBytes, &errResp) == nil && errResp.Error != "" {
			return nil, fmt.Errorf("%s", errResp.Error)
		}
		return nil, fmt.Errorf("set attribution: status %d", resp.StatusCode)
	}

	out := &pb.SetContainerAttributionResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// StartContainer starts a stopped container via HTTP. When
// waitForReady is true the daemon blocks until the container's
// primary TCP port accepts (or readyTimeoutSeconds elapses).
func (c *HTTPClient) StartContainer(username string, waitForReady bool, readyTimeoutSeconds int32) (*pb.StartContainerResponse, error) {
	timeout := 60 * time.Second
	if waitForReady && readyTimeoutSeconds > 0 {
		timeout = time.Duration(readyTimeoutSeconds+10) * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	path := fmt.Sprintf("/v1/containers/%s/start", url.PathEscape(username))
	body, err := json.Marshal(startContainerRequest{
		WaitForReady:        waitForReady,
		ReadyTimeoutSeconds: readyTimeoutSeconds,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}
	resp, err := c.doRequest(ctx, http.MethodPost, path, body)
	if err != nil {
		return nil, fmt.Errorf("start container: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		var errResp struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(bodyBytes, &errResp) == nil && errResp.Error != "" {
			return nil, fmt.Errorf("%s", errResp.Error)
		}
		return nil, fmt.Errorf("start container: status %d", resp.StatusCode)
	}

	out := &pb.StartContainerResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// StopContainer stops a running container via HTTP. hold puts an operator
// hold on the box (#3721): it stays stopped until an explicit start.
func (c *HTTPClient) StopContainer(username string, force, hold bool) (*pb.StopContainerResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	path := fmt.Sprintf("/v1/containers/%s/stop", url.PathEscape(username))
	body, err := json.Marshal(stopContainerRequest{Force: force, Hold: hold})
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}
	resp, err := c.doRequest(ctx, http.MethodPost, path, body)
	if err != nil {
		return nil, fmt.Errorf("stop container: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		var errResp struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(bodyBytes, &errResp) == nil && errResp.Error != "" {
			return nil, fmt.Errorf("%s", errResp.Error)
		}
		return nil, fmt.Errorf("stop container: status %d", resp.StatusCode)
	}

	out := &pb.StopContainerResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// ToggleMonitoring enables / disables OTel app telemetry on an
// existing container via HTTP. Returns (message, monitoring_enabled, error).
func (c *HTTPClient) ToggleMonitoring(username string, enabled bool) (string, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	path := fmt.Sprintf("/v1/containers/%s/monitoring", url.PathEscape(username))
	body, err := json.Marshal(toggleMonitoringRequest{Enabled: enabled})
	if err != nil {
		return "", false, fmt.Errorf("marshal request: %w", err)
	}
	resp, err := c.doRequest(ctx, http.MethodPost, path, body)
	if err != nil {
		return "", false, fmt.Errorf("toggle monitoring: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		var errResp struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(bodyBytes, &errResp) == nil && errResp.Error != "" {
			return "", false, fmt.Errorf("%s", errResp.Error)
		}
		return "", false, fmt.Errorf("toggle monitoring: status %d", resp.StatusCode)
	}

	var result struct {
		Message           string `json:"message"`
		MonitoringEnabled bool   `json:"monitoring_enabled"`
	}
	if err := json.Unmarshal(bodyBytes, &result); err != nil {
		return "", false, fmt.Errorf("decode response: %w", err)
	}
	return result.Message, result.MonitoringEnabled, nil
}

// SetMetricsExport enables or disables opt-in export of host/container
// infra metrics to the host cloud's native monitoring (#1069) via HTTP.
// Enabling with an unresolvable provider credential (e.g. no GCP ADC)
// or an unsupported provider (AWS, UNSPECIFIED) fails with the
// server's error message intact — grpc-gateway maps FAILED_PRECONDITION
// and INVALID_ARGUMENT to HTTP 400 and UNIMPLEMENTED to HTTP 501, but
// the CLI only needs the message text, which carries the IAM
// remediation hint for the credential-probe case.
func (c *HTTPClient) SetMetricsExport(enabled bool, provider pb.CloudMetricsProvider, groups []pb.CloudMetricsGroup) (*pb.SetMetricsExportResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Emit the enums by their proto JSON names so grpc-gateway decodes
	// them into CloudMetricsProvider / CloudMetricsGroup (#1081).
	groupNames := make([]string, 0, len(groups))
	for _, g := range groups {
		groupNames = append(groupNames, g.String())
	}
	body, err := json.Marshal(setMetricsExportRequest{
		Enabled:  enabled,
		Provider: provider.String(),
		Groups:   groupNames,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}
	resp, err := c.doRequest(ctx, http.MethodPost, "/v1/system/metrics-export", body)
	if err != nil {
		return nil, fmt.Errorf("set metrics export: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode == http.StatusNotImplemented {
		var errResp struct {
			Error string `json:"error"`
		}
		msg := "server does not support this metrics export provider"
		if json.Unmarshal(bodyBytes, &errResp) == nil && errResp.Error != "" {
			msg = errResp.Error
		}
		return nil, status.Error(codes.Unimplemented, msg)
	}
	if resp.StatusCode >= 400 {
		var errResp struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(bodyBytes, &errResp) == nil && errResp.Error != "" {
			return nil, fmt.Errorf("%s", errResp.Error)
		}
		return nil, fmt.Errorf("set metrics export: status %d", resp.StatusCode)
	}

	out := &pb.SetMetricsExportResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// GetMetricsExport returns the current cloud-native metrics export
// configuration and last-known health via HTTP (#1069).
func (c *HTTPClient) GetMetricsExport() (*pb.GetMetricsExportResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	resp, err := c.doRequest(ctx, http.MethodGet, "/v1/system/metrics-export", nil)
	if err != nil {
		return nil, fmt.Errorf("get metrics export: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		var errResp struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(bodyBytes, &errResp) == nil && errResp.Error != "" {
			return nil, fmt.Errorf("%s", errResp.Error)
		}
		return nil, fmt.Errorf("get metrics export: status %d", resp.StatusCode)
	}

	out := &pb.GetMetricsExportResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// RefreshToken exchanges a refresh token for a new
// (access, refresh) pair. Unauthenticated endpoint —
// the refresh token in the body IS the credential.
// Returns (access, refresh, accessExpUnix, refreshExpUnix, error).
func (c *HTTPClient) RefreshToken(refreshTok string) (string, string, int64, int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// #nosec G117 -- the refresh token IS this request's payload: the
	// caller trades it for a new access token, so it has to be
	// marshalled and sent. It travels over the client's HTTPS transport
	// and is never logged (doRequest logs the path, not the body).
	body, err := json.Marshal(refreshTokenRequest{RefreshToken: refreshTok})
	if err != nil {
		return "", "", 0, 0, fmt.Errorf("marshal request: %w", err)
	}
	resp, err := c.doRequest(ctx, http.MethodPost, "/v1/tokens/refresh", body)
	if err != nil {
		return "", "", 0, 0, fmt.Errorf("refresh token: %w", err)
	}
	defer drainClose(resp)
	b, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return "", "", 0, 0, parseErr(b, resp.StatusCode, "refresh token")
	}
	var result struct {
		AccessToken           string `json:"accessToken"`
		RefreshToken          string `json:"refreshToken"`
		AccessTokenExpiresAt  int64  `json:"accessTokenExpiresAt,string"`
		RefreshTokenExpiresAt int64  `json:"refreshTokenExpiresAt,string"`
	}
	if err := json.Unmarshal(b, &result); err != nil {
		return "", "", 0, 0, fmt.Errorf("decode refresh response: %w", err)
	}
	return result.AccessToken, result.RefreshToken, result.AccessTokenExpiresAt, result.RefreshTokenExpiresAt, nil
}

// Revocation is the CLI-facing shape of one revocation
// row returned by ListRevokedTokens. Timestamps are
// RFC3339 strings, matching the wire format.
type Revocation struct {
	JTI       string `json:"jti"`
	ExpiresAt string `json:"expiresAt"`
	RevokedAt string `json:"revokedAt"`
	Reason    string `json:"reason"`
}

// ListRevokedTokens enumerates active revocations.
// Admin-only on the server side; the daemon checks role +
// tokens:write scope. `limit` 0 → server default (100);
// server caps at 1000.
func (c *HTTPClient) ListRevokedTokens(limit int32, includeExpired bool, jtiPrefix string) ([]Revocation, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	q := url.Values{}
	if limit > 0 {
		q.Set("limit", fmt.Sprintf("%d", limit))
	}
	if includeExpired {
		q.Set("includeExpired", "true")
	}
	if jtiPrefix != "" {
		q.Set("jtiPrefix", jtiPrefix)
	}
	path := "/v1/tokens/revoked"
	if encoded := q.Encode(); encoded != "" {
		path += "?" + encoded
	}
	resp, err := c.doRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, fmt.Errorf("list revoked tokens: %w", err)
	}
	defer drainClose(resp)
	b, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, parseErr(b, resp.StatusCode, "list revoked tokens")
	}
	var result struct {
		Revocations []Revocation `json:"revocations"`
	}
	if err := json.Unmarshal(b, &result); err != nil {
		return nil, fmt.Errorf("decode revocations: %w", err)
	}
	return result.Revocations, nil
}

// UnscopedTokenReport is the CLI-facing shape of
// GetUnscopedTokenReport's response (#1679).
type UnscopedTokenReport struct {
	// grpc-gateway renders proto int64 as a quoted decimal string (#3250).
	UnscopedCallCount int64  `json:"unscopedCallCount,string"`
	Since             string `json:"since"`
	StrictModeEnabled bool   `json:"strictModeEnabled"`
}

// GetUnscopedTokenReport reports how many recent calls used a
// token with no scopes claim — the measurement to check before
// arming CONTAINARIUM_STRICT_SCOPES. Admin-only on the server
// side; the daemon checks role or tokens:read scope.
func (c *HTTPClient) GetUnscopedTokenReport() (UnscopedTokenReport, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.doRequest(ctx, http.MethodGet, "/v1/tokens/unscoped-report", nil)
	if err != nil {
		return UnscopedTokenReport{}, fmt.Errorf("get unscoped token report: %w", err)
	}
	defer drainClose(resp)
	b, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return UnscopedTokenReport{}, parseErr(b, resp.StatusCode, "get unscoped token report")
	}
	var result UnscopedTokenReport
	if err := json.Unmarshal(b, &result); err != nil {
		return UnscopedTokenReport{}, fmt.Errorf("decode unscoped token report: %w", err)
	}
	return result, nil
}

// RevokeToken adds a JWT's jti to the daemon's revocation
// list. Phase 1.2 follow-up — admin-only on the server side.
// `reason` is free-form and recorded for forensics; pass ""
// to let the daemon default it.
func (c *HTTPClient) RevokeToken(jti, reason, expiresAt string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	body, err := json.Marshal(revokeTokenRequest{
		JTI:       jti,
		Reason:    reason,
		ExpiresAt: expiresAt,
	})
	if err != nil {
		return "", fmt.Errorf("marshal request: %w", err)
	}
	resp, err := c.doRequest(ctx, http.MethodPost, "/v1/tokens/revoke", body)
	if err != nil {
		return "", fmt.Errorf("revoke token: %w", err)
	}
	defer drainClose(resp)
	b, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return "", parseErr(b, resp.StatusCode, "revoke token")
	}
	var result struct {
		Message string `json:"message"`
	}
	_ = json.Unmarshal(b, &result)
	return result.Message, nil
}

// ExchangeDelegatedToken trades this client's own credential for a token
// that acts FOR `subject` (containarium-cloud#1427). The caller must hold
// the tokens:delegate scope, and the returned token can never carry more
// scopes than the caller already had.
//
// Returns the token, its real expiry (read from the token's own exp claim
// by the daemon, so it is safe to cache against), and the scopes actually
// granted — which may be narrower than those requested.
func (c *HTTPClient) ExchangeDelegatedToken(subject string, scopes, roles []string, expiresIn time.Duration) (string, time.Time, []string, []string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	body, err := json.Marshal(exchangeDelegatedTokenRequest{
		Subject:          subject,
		Scopes:           scopes,
		Roles:            roles,
		ExpiresInSeconds: int64(expiresIn / time.Second),
	})
	if err != nil {
		return "", time.Time{}, nil, nil, fmt.Errorf("marshal request: %w", err)
	}
	resp, err := c.doRequest(ctx, http.MethodPost, "/v1/tokens/delegate", body)
	if err != nil {
		return "", time.Time{}, nil, nil, fmt.Errorf("exchange delegated token: %w", err)
	}
	defer drainClose(resp)
	b, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return "", time.Time{}, nil, nil, parseErr(b, resp.StatusCode, "exchange delegated token")
	}
	// protojson renders google.protobuf.Timestamp as an RFC3339 string.
	var result struct {
		Token         string   `json:"token"`
		ExpiresAt     string   `json:"expiresAt"`
		GrantedScopes []string `json:"grantedScopes"`
		GrantedRoles  []string `json:"grantedRoles"`
	}
	if err := json.Unmarshal(b, &result); err != nil {
		return "", time.Time{}, nil, nil, fmt.Errorf("decode delegate response: %w", err)
	}
	var expiresAt time.Time
	if result.ExpiresAt != "" {
		// A malformed timestamp is not fatal: the token itself is usable and
		// carries its own exp. The caller loses only the ability to cache.
		expiresAt, _ = time.Parse(time.RFC3339, result.ExpiresAt)
	}
	return result.Token, expiresAt, result.GrantedScopes, result.GrantedRoles, nil
}

// SetSecret creates or updates a tenant secret via HTTP.
// `delivery` is one of "" (server normalizes to env), "env",
// or "file" (Phase 4.3 — Phase A lands the field; Phase B
// switches behavior on it).
func (c *HTTPClient) SetSecret(username, name, value, delivery string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	body, err := json.Marshal(setSecretRequest{
		Username: username,
		Name:     name,
		Value:    value,
		Delivery: delivery,
	})
	if err != nil {
		return "", fmt.Errorf("marshal request: %w", err)
	}
	resp, err := c.doRequest(ctx, http.MethodPost, "/v1/secrets", body)
	if err != nil {
		return "", fmt.Errorf("set secret: %w", err)
	}
	defer drainClose(resp)
	b, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return "", parseErr(b, resp.StatusCode, "set secret")
	}
	var result struct {
		Message string `json:"message"`
	}
	_ = json.Unmarshal(b, &result)
	return result.Message, nil
}

// GetSecret reads a single secret's plaintext value via HTTP.
func (c *HTTPClient) GetSecret(username, name string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	path := fmt.Sprintf("/v1/secrets/%s/%s", url.PathEscape(username), url.PathEscape(name))
	resp, err := c.doRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return "", fmt.Errorf("get secret: %w", err)
	}
	defer drainClose(resp)
	b, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return "", parseErr(b, resp.StatusCode, "get secret")
	}
	var result struct {
		Value string `json:"value"`
	}
	_ = json.Unmarshal(b, &result)
	return result.Value, nil
}

// ListSecrets returns metadata for every secret owned by the tenant.
// Each entry is the name/version/timestamps tuple — values are only
// readable via GetSecret per-name.
//
// Decoded with protojson into the generated SecretMetadata, matching what
// GRPCClient.ListSecrets returns, so both transports hand callers the
// same type. The previous []map[string]interface{} return let a
// field-name mismatch pass unnoticed: grpc-gateway is configured with
// UseProtoNames=false, so it emits `updatedAt`, while the CLI read
// `updated_at` and printed <nil> (#1219).
func (c *HTTPClient) ListSecrets(username string) ([]*pb.SecretMetadata, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	path := fmt.Sprintf("/v1/secrets/%s", url.PathEscape(username))
	resp, err := c.doRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, fmt.Errorf("list secrets: %w", err)
	}
	defer drainClose(resp)
	b, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, parseErr(b, resp.StatusCode, "list secrets")
	}
	var result pb.ListSecretsResponse
	// Unknown fields are tolerated so a newer daemon adding a field does
	// not break an older CLI; a malformed body is still an error, which
	// the old code discarded.
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(b, &result); err != nil {
		return nil, fmt.Errorf("decode secrets response: %w", err)
	}
	return result.GetSecrets(), nil
}

// DeleteSecret removes a tenant secret via HTTP.
func (c *HTTPClient) DeleteSecret(username, name string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	path := fmt.Sprintf("/v1/secrets/%s/%s", url.PathEscape(username), url.PathEscape(name))
	resp, err := c.doRequest(ctx, http.MethodDelete, path, nil)
	if err != nil {
		return fmt.Errorf("delete secret: %w", err)
	}
	defer drainClose(resp)
	b, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return parseErr(b, resp.StatusCode, "delete secret")
	}
	return nil
}

// RefreshSecrets re-stamps the tenant's secrets into the LXC env.
func (c *HTTPClient) RefreshSecrets(username string) (string, int32, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	path := fmt.Sprintf("/v1/secrets/%s/refresh", url.PathEscape(username))
	resp, err := c.doRequest(ctx, http.MethodPost, path, []byte("{}"))
	if err != nil {
		return "", 0, fmt.Errorf("refresh secrets: %w", err)
	}
	defer drainClose(resp)
	b, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return "", 0, parseErr(b, resp.StatusCode, "refresh secrets")
	}
	var result struct {
		Message string `json:"message"`
		Stamped int32  `json:"stamped"`
	}
	_ = json.Unmarshal(b, &result)
	return result.Message, result.Stamped, nil
}

// SetTenantKMSKey sets (or, with an empty keyResourceName, clears) a
// tenant's per-tenant KMS key via HTTP (#1630). Admin role + explicit
// secrets:write scope required on the token.
func (c *HTTPClient) SetTenantKMSKey(username, keyResourceName string) (string, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	body, err := json.Marshal(setTenantKMSKeyRequest{KekResourceName: keyResourceName})
	if err != nil {
		return "", false, fmt.Errorf("marshal request: %w", err)
	}
	path := fmt.Sprintf("/v1/secrets/%s/kms-key", url.PathEscape(username))
	resp, err := c.doRequest(ctx, http.MethodPost, path, body)
	if err != nil {
		return "", false, fmt.Errorf("set tenant kms key: %w", err)
	}
	defer drainClose(resp)
	b, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return "", false, parseErr(b, resp.StatusCode, "set tenant kms key")
	}
	var result struct {
		Message      string `json:"message"`
		HasTenantKey bool   `json:"hasTenantKey"`
	}
	_ = json.Unmarshal(b, &result)
	return result.Message, result.HasTenantKey, nil
}

// parseErr is a tiny helper used across the secrets HTTP methods to
// surface the server's structured error body (`{"error":"..."}`)
// when present, falling back to the status code otherwise.
func parseErr(body []byte, status int, op string) error {
	var errResp struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &errResp) == nil && errResp.Error != "" {
		return fmt.Errorf("%s", errResp.Error)
	}
	return fmt.Errorf("%s: status %d", op, status)
}

// ResizeContainer changes a container's CPU / memory / disk via HTTP.
// Empty string for any field means "no change". Disk can only grow.
// memoryRequest/cpuRequest are the K8s scheduler-request counterparts to
// memory/cpu (K8s backend only, ignored on LXC); empty leaves the existing
// request alone, even when the matching limit changes.
func (c *HTTPClient) ResizeContainer(username, cpu, memory, disk, memoryRequest, cpuRequest string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	path := fmt.Sprintf("/v1/containers/%s/resize", url.PathEscape(username))
	body, err := json.Marshal(resizeContainerRequest{
		CPU:           cpu,
		Memory:        memory,
		Disk:          disk,
		MemoryRequest: memoryRequest,
		CPURequest:    cpuRequest,
	})
	if err != nil {
		return "", fmt.Errorf("marshal request: %w", err)
	}
	resp, err := c.doRequest(ctx, http.MethodPut, path, body)
	if err != nil {
		return "", fmt.Errorf("resize container: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		var errResp struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(bodyBytes, &errResp) == nil && errResp.Error != "" {
			return "", fmt.Errorf("%s", errResp.Error)
		}
		return "", fmt.Errorf("resize container: status %d", resp.StatusCode)
	}

	var result struct {
		Message string `json:"message"`
	}
	if err := json.Unmarshal(bodyBytes, &result); err != nil {
		return "", fmt.Errorf("decode response: %w", err)
	}
	return result.Message, nil
}

// DeleteContainer deletes a container via HTTP
func (c *HTTPClient) DeleteContainer(username string, force bool) error {
	_, err := c.DeleteContainerWithResponse(username, force)
	return err
}

// DeleteContainerWithResponse is DeleteContainer that also returns the daemon's
// reply, which says whether a forced delete left a newer create in place
// (#4794).
func (c *HTTPClient) DeleteContainerWithResponse(username string, force bool) (*pb.DeleteContainerResponse, error) {
	return c.DeleteContainerOn(username, "", force)
}

// DeleteContainerOn deletes the user's box on backendID only (#4803); with ""
// the daemon decides, as DeleteContainerWithResponse.
func (c *HTTPClient) DeleteContainerOn(username, backendID string, force bool) (*pb.DeleteContainerResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	query := url.Values{}
	if force {
		query.Set("force", "true")
	}
	if backendID != "" {
		query.Set("backend_id", backendID)
	}
	path := fmt.Sprintf("/v1/containers/%s", url.PathEscape(username))
	if len(query) > 0 {
		path += "?" + query.Encode()
	}

	resp, err := c.doRequest(ctx, http.MethodDelete, path, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to delete container: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, readErr := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		var errResp struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(bodyBytes, &errResp) == nil && errResp.Error != "" {
			return nil, fmt.Errorf("%s", errResp.Error)
		}
		return nil, fmt.Errorf("failed to delete container: status %d", resp.StatusCode)
	}

	// The box is deleted by now: a body that cannot be read only loses the
	// reply's detail.
	ok := &pb.DeleteContainerResponse{}
	if readErr != nil || (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(bodyBytes, ok) != nil {
		return &pb.DeleteContainerResponse{}, nil
	}
	return ok, nil
}

// StartEgressProxy asks the control plane (or daemon) to bridge a host-loopback
// SOCKS (exposed by the caller via ssh -R) into a box's netns (#808). Returns
// the in-box SOCKS address. HTTP counterpart of GRPCClient.StartEgressProxy.
func (c *HTTPClient) StartEgressProxy(containerName string, upstreamPort, proxyPort int32) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	body, err := json.Marshal(startEgressProxyRequest{
		ContainerName: containerName,
		UpstreamPort:  upstreamPort,
		ProxyPort:     proxyPort,
	})
	if err != nil {
		return "", fmt.Errorf("marshal request: %w", err)
	}
	resp, err := c.doRequest(ctx, http.MethodPost, "/v1/network/egress-proxy", body)
	if err != nil {
		return "", fmt.Errorf("failed to start egress proxy: %w", err)
	}
	defer drainClose(resp)

	if resp.StatusCode >= 400 {
		bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
		var errResp struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(bodyBytes, &errResp) == nil && errResp.Error != "" {
			return "", fmt.Errorf("%s", errResp.Error)
		}
		return "", fmt.Errorf("failed to start egress proxy: status %d", resp.StatusCode)
	}

	var out struct {
		SocksAddress string `json:"socksAddress"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", fmt.Errorf("failed to decode egress proxy response: %w", err)
	}
	return out.SocksAddress, nil
}

// StopEgressProxy tears down the egress-via-client relay for a box. Idempotent
// (a 404 — already gone — is success).
func (c *HTTPClient) StopEgressProxy(containerName string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	resp, err := c.doRequest(ctx, http.MethodDelete, "/v1/network/egress-proxy/"+url.PathEscape(containerName), nil)
	if err != nil {
		return fmt.Errorf("failed to stop egress proxy: %w", err)
	}
	defer drainClose(resp)

	if resp.StatusCode >= 400 && resp.StatusCode != http.StatusNotFound {
		return fmt.Errorf("failed to stop egress proxy: status %d", resp.StatusCode)
	}
	return nil
}

// GetContainer gets information about a specific container via HTTP
func (c *HTTPClient) GetContainer(username string) (*incus.ContainerInfo, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	path := fmt.Sprintf("/v1/containers/%s", url.PathEscape(username))
	resp, err := c.doRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to get container: %w", err)
	}

	result, err := parseResponse[getContainerResponse](resp)
	if err != nil {
		return nil, fmt.Errorf("failed to get container: %w", err)
	}

	if result.Container == nil {
		return nil, fmt.Errorf("no container returned in response")
	}

	info := containerToIncusInfo(result.Container)

	return &info, nil
}

// AddCollaborator adds a collaborator to a container via HTTP.
func (c *HTTPClient) AddCollaborator(ownerUsername, collaboratorUsername string, sshPublicKeys []string, grantSudo, grantContainerRuntime bool) (*pb.AddCollaboratorResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	req := &pb.AddCollaboratorRequest{
		OwnerUsername:         ownerUsername,
		CollaboratorUsername:  collaboratorUsername,
		SshPublicKeys:         sshPublicKeys,
		GrantSudo:             grantSudo,
		GrantContainerRuntime: grantContainerRuntime,
	}
	body, err := protojson.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}

	path := fmt.Sprintf("/v1/containers/%s/collaborators", url.PathEscape(ownerUsername))
	resp, err := c.doRequest(ctx, http.MethodPost, path, json.RawMessage(body))
	if err != nil {
		return nil, fmt.Errorf("failed to add collaborator: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "add collaborator")
	}
	out := &pb.AddCollaboratorResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// RemoveCollaborator removes a collaborator from a container via HTTP.
func (c *HTTPClient) RemoveCollaborator(ownerUsername, collaboratorUsername string) (*pb.RemoveCollaboratorResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	path := fmt.Sprintf("/v1/containers/%s/collaborators/%s", url.PathEscape(ownerUsername), url.PathEscape(collaboratorUsername))
	resp, err := c.doRequest(ctx, http.MethodDelete, path, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to remove collaborator: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "remove collaborator")
	}
	out := &pb.RemoveCollaboratorResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// ListCollaborators lists collaborators for a container via HTTP.
func (c *HTTPClient) ListCollaborators(ownerUsername string) (*pb.ListCollaboratorsResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	path := fmt.Sprintf("/v1/containers/%s/collaborators", url.PathEscape(ownerUsername))
	resp, err := c.doRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to list collaborators: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "list collaborators")
	}
	out := &pb.ListCollaboratorsResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// GetBoxHook reads which agent-box a box would run under a policy (#4336).
func (c *HTTPClient) GetBoxHook(username string) (*pb.GetBoxHookResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.doRequest(ctx, http.MethodGet, fmt.Sprintf("/v1/containers/%s/box-hook", url.PathEscape(username)), nil)
	if err != nil {
		return nil, fmt.Errorf("get box hook: %w", err)
	}
	defer drainClose(resp)
	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "get box hook")
	}
	out := &pb.GetBoxHookResponse{}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// RefreshBoxHook replaces a box's agent-box with a release (#4481). The daemon
// downloads the binary during the call, so it outlasts the default timeout.
func (c *HTTPClient) RefreshBoxHook(req *pb.RefreshBoxHookRequest) (*pb.RefreshBoxHookResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), boxHookRefreshTimeout)
	defer cancel()
	payload, err := protojson.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	long := *c
	hc := *c.httpClient
	hc.Timeout = boxHookRefreshTimeout
	long.httpClient = &hc
	resp, err := long.doRequest(ctx, http.MethodPost, fmt.Sprintf("/v1/containers/%s/box-hook:refresh", url.PathEscape(req.GetUsername())), payload)
	if err != nil {
		return nil, fmt.Errorf("refresh box hook: %w", err)
	}
	defer drainClose(resp)
	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "refresh box hook")
	}
	out := &pb.RefreshBoxHookResponse{}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// boxHookRefreshTimeout outlasts the daemon's download plus a peer forward.
const boxHookRefreshTimeout = 8 * time.Minute

// ListBoxRuns lists a box's code-run records via HTTP (#2123).
func (c *HTTPClient) ListBoxRuns(username string) ([]*pb.BoxRun, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.doRequest(ctx, http.MethodGet, runlog.BoxRunsPath(username), nil)
	if err != nil {
		return nil, fmt.Errorf("list box runs: %w", err)
	}
	defer drainClose(resp)
	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "list box runs")
	}
	out := &pb.ListBoxRunsResponse{}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out.GetRuns(), nil
}

// GetBoxRunUserStatus is the REST form of GRPCClient.GetBoxRunUserStatus (#3274).
// A 404 (a daemon too old to expose the route) maps to codes.Unimplemented so
// callers see the same soft path across both transports.
func (c *HTTPClient) GetBoxRunUserStatus(username string) (*pb.GetBoxRunUserStatusResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	path := fmt.Sprintf("/v1/containers/%s/run-user/status", url.PathEscape(username))
	resp, err := c.doRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, fmt.Errorf("get box run user status: %w", err)
	}
	defer drainClose(resp)
	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode == http.StatusNotFound {
		return nil, status.Errorf(codes.Unimplemented, "server does not expose GetBoxRunUserStatus (HTTP 404)")
	}
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "get box run user status")
	}
	out := &pb.GetBoxRunUserStatusResponse{}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// SweepBoxRunCheckouts is the REST form of GRPCClient.SweepBoxRunCheckouts
// (#3296). A 404 (a daemon too old to expose the route) maps to
// codes.Unimplemented, as on the gRPC transport.
func (c *HTTPClient) SweepBoxRunCheckouts(req *pb.SweepBoxRunCheckoutsRequest) (*pb.SweepBoxRunCheckoutsResponse, error) {
	body, err := protojson.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), sweepBoxRunCheckoutsTimeout)
	defer cancel()
	path := fmt.Sprintf("/v1/containers/%s/code-run-checkouts:sweep", url.PathEscape(req.GetUsername()))
	resp, err := c.doRequest(ctx, http.MethodPost, path, body)
	if err != nil {
		return nil, fmt.Errorf("sweep box run checkouts: %w", err)
	}
	defer drainClose(resp)
	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode == http.StatusNotFound && !bytes.Contains(bodyBytes, []byte(`"code"`)) {
		return nil, status.Errorf(codes.Unimplemented, "server does not expose SweepBoxRunCheckouts (HTTP 404)")
	}
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "sweep box run checkouts")
	}
	out := &pb.SweepBoxRunCheckoutsResponse{}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// ApplyBoxSkillSets is the REST form of GRPCClient.ApplyBoxSkillSets (#3374).
// A 404 (a daemon too old to expose the route) maps to codes.Unimplemented,
// as on the gRPC transport.
func (c *HTTPClient) ApplyBoxSkillSets(req *pb.ApplyBoxSkillSetsRequest) (*pb.ApplyBoxSkillSetsResponse, error) {
	body, err := protojson.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), applyBoxSkillSetsTimeout)
	defer cancel()
	path := fmt.Sprintf("/v1/containers/%s/skill-sets:apply", url.PathEscape(req.GetUsername()))
	resp, err := c.doRequest(ctx, http.MethodPost, path, body)
	if err != nil {
		return nil, fmt.Errorf("apply box skill sets: %w", err)
	}
	defer drainClose(resp)
	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode == http.StatusNotFound && !bytes.Contains(bodyBytes, []byte(`"code"`)) {
		return nil, status.Errorf(codes.Unimplemented, "server does not expose ApplyBoxSkillSets (HTTP 404)")
	}
	if resp.StatusCode >= 400 {
		if err := typedStatusError(bodyBytes); err != nil && SkillSetsRefusalOf(err) != pb.BoxSkillSetsRefusal_BOX_SKILL_SETS_REFUSAL_UNSPECIFIED {
			return nil, err
		}
		return nil, httpError(bodyBytes, resp.StatusCode, "apply box skill sets")
	}
	out := &pb.ApplyBoxSkillSetsResponse{}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// ApplyBoxBootstrap is the REST form of GRPCClient.ApplyBoxBootstrap (#3694).
// The gateway mux's own 404 (a daemon too old to expose the route) maps to
// codes.Unimplemented, as on the gRPC transport; any other error keeps its
// gRPC code and its details (bootstrapHTTPError). The bundle URL travels only in the request body,
// and no error built here quotes it.
func (c *HTTPClient) ApplyBoxBootstrap(req *pb.ApplyBoxBootstrapRequest) (*pb.ApplyBoxBootstrapResponse, error) {
	body, err := protojson.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), applyBoxBootstrapTimeout)
	defer cancel()
	path := fmt.Sprintf("/v1/containers/%s/bootstrap:apply", url.PathEscape(req.GetName()))
	resp, err := c.doRequest(ctx, http.MethodPost, path, body)
	if err != nil {
		return nil, fmt.Errorf("apply bootstrap bundle: %w", err)
	}
	defer drainClose(resp)
	bodyBytes, err := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if errors.Is(err, limitio.ErrTooLarge) {
		return nil, fmt.Errorf("apply bootstrap bundle: response body: %w", err)
	}
	if resp.StatusCode >= 400 {
		return nil, bootstrapHTTPError(resp.StatusCode, bodyBytes)
	}
	out := &pb.ApplyBoxBootstrapResponse{}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// WriteBoxFile is the REST form of GRPCClient.WriteBoxFile (#3548). A daemon
// too old to expose the route maps to codes.Unimplemented, as on the gRPC
// transport, and a refusal keeps its gRPC code (boxFileHTTPError).
func (c *HTTPClient) WriteBoxFile(req *pb.WriteBoxFileRequest) (*pb.WriteBoxFileResponse, error) {
	body, err := protojson.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), writeBoxFileTimeout)
	defer cancel()
	resp, err := c.doRequest(ctx, http.MethodPut, fmt.Sprintf("/v1/containers/%s/files", url.PathEscape(req.GetUsername())), body)
	if err != nil {
		return nil, fmt.Errorf("write box file: %w", err)
	}
	defer drainClose(resp)
	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		// Keeps the gRPC code so a refusal stays typed (http_box_files.go).
		return nil, boxFileHTTPError(resp.StatusCode, bodyBytes, "WriteBoxFile")
	}
	out := &pb.WriteBoxFileResponse{}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// TailBoxRunLog reads one window of a box run's log via HTTP (#2123).
func (c *HTTPClient) TailBoxRunLog(req *pb.TailBoxRunLogRequest) (*pb.TailBoxRunLogResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.doRequest(ctx, http.MethodGet, runlog.BoxQuery(req), nil)
	if err != nil {
		return nil, fmt.Errorf("tail box run log: %w", err)
	}
	defer drainClose(resp)
	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "tail box run log")
	}
	out := &pb.TailBoxRunLogResponse{}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// TailBoxLogs reads one window of a box's journal and container logs via
// HTTP (#3643).
func (c *HTTPClient) TailBoxLogs(req *pb.TailBoxLogsRequest) (*pb.TailBoxLogsResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.doRequest(ctx, http.MethodGet, boxlogs.Path(req), nil)
	if err != nil {
		return nil, fmt.Errorf("tail box logs: %w", err)
	}
	defer drainClose(resp)
	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "tail box logs")
	}
	out := &pb.TailBoxLogsResponse{}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// GetRunApprovalKey returns a box's approval public key via HTTP (#2184).
func (c *HTTPClient) GetRunApprovalKey(username string) (*pb.GetRunApprovalKeyResponse, error) {
	out := &pb.GetRunApprovalKeyResponse{}
	return out, c.doProto(http.MethodGet, runlog.RunApprovalKeyPath(username), nil, out, "get run approval key")
}

// ListRunInputs lists a box run's open permission requests via HTTP (#2184).
func (c *HTTPClient) ListRunInputs(req *pb.ListRunInputsRequest) (*pb.ListRunInputsResponse, error) {
	out := &pb.ListRunInputsResponse{}
	return out, c.doProto(http.MethodGet, runlog.RunInputsPath(req.GetUsername(), req.GetRunName()), nil, out, "list run inputs")
}

// AnswerRunInput answers one permission request via HTTP (#2184).
func (c *HTTPClient) AnswerRunInput(req *pb.AnswerRunInputRequest) (*pb.AnswerRunInputResponse, error) {
	body, err := protojson.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	out := &pb.AnswerRunInputResponse{}
	return out, c.doProto(http.MethodPost, runlog.RunInputAnswerPath(req.GetUsername(), req.GetRunName(), req.GetRequestId()), body, out, "answer run input")
}

// doProto sends one request and decodes a proto JSON response into out.
func (c *HTTPClient) doProto(method, path string, body []byte, out proto.Message, what string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.doRequest(ctx, method, path, body)
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	defer drainClose(resp)
	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return httpError(bodyBytes, resp.StatusCode, what)
	}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(bodyBytes, out); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	return nil
}

// DebugContainer returns a diagnostic report for a container's SSH path.
func (c *HTTPClient) DebugContainer(username string) (*pb.DebugContainerResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	path := fmt.Sprintf("/v1/containers/%s/debug", url.PathEscape(username))
	resp, err := c.doRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to debug container: %w", err)
	}
	defer drainClose(resp)

	body, err := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("debug container request failed (%d): %s", resp.StatusCode, string(body))
	}

	out := &pb.DebugContainerResponse{}
	if err := protojson.Unmarshal(body, out); err != nil {
		return nil, fmt.Errorf("failed to parse response: %w", err)
	}
	return out, nil
}

// GetConsoleLog returns a VM instance's boot-time console ring-buffer log.
func (c *HTTPClient) GetConsoleLog(username string) (*pb.GetConsoleLogResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	path := fmt.Sprintf("/v1/containers/%s/console-log", url.PathEscape(username))
	resp, err := c.doRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to get console log: %w", err)
	}
	defer drainClose(resp)

	body, err := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("console log request failed (%d): %s", resp.StatusCode, string(body))
	}

	out := &pb.GetConsoleLogResponse{}
	if err := protojson.Unmarshal(body, out); err != nil {
		return nil, fmt.Errorf("failed to parse response: %w", err)
	}
	return out, nil
}

// GetSystemInfo gets system information via HTTP
func (c *HTTPClient) GetSystemInfo() (*incus.ServerInfo, error) {
	info, err := c.getSystemInfo()
	if err != nil {
		return nil, err
	}
	return &incus.ServerInfo{
		Version:              info.IncusVersion,
		KernelVersion:        info.KernelVersion,
		TotalMemoryBytes:     info.TotalMemoryBytes,
		AvailableMemoryBytes: info.AvailableMemoryBytes,
		CPUBudget: cpuBudgetFromWire(info.TotalCpus, info.CommittedCpuCores,
			info.CoreCommittedCpuCores, info.CpuAdmissionMode, info.CpuOvercommitFactor),
		StoragePools: storagePoolsFromWire(info.StoragePools),
	}, nil
}

// getSystemInfo shares the generated response decoder with backup status.
// DiscardUnknown keeps older clients compatible with newer daemons (#3292).
func (c *HTTPClient) getSystemInfo() (*pb.SystemInfo, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	resp, err := c.doRequest(ctx, http.MethodGet, "/v1/system/info", nil)
	if err != nil {
		return nil, fmt.Errorf("failed to get system info: %w", err)
	}

	defer drainClose(resp)
	body, err := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to get system info: failed to read response body: %w", err)
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("failed to get system info: %w", httpError(body, resp.StatusCode, "get system info"))
	}
	var result pb.GetSystemInfoResponse
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(body, &result); err != nil {
		return nil, fmt.Errorf("failed to get system info: failed to parse response: %w", err)
	}

	if result.Info == nil {
		return nil, fmt.Errorf("no system info returned in response")
	}

	return result.Info, nil
}

// ManagedBackupKeyConfigured reports whether the daemon has a managed backup
// key, from SystemInfo.managed_backup_key_configured (#3213).
func (c *HTTPClient) ManagedBackupKeyConfigured() (bool, error) {
	info, err := c.getSystemInfo()
	if err != nil {
		return false, err
	}
	return info.ManagedBackupKeyConfigured, nil
}

// InstallStack installs a stack or base script on a running container via HTTP
func (c *HTTPClient) InstallStack(username, stackID string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	path := fmt.Sprintf("/v1/containers/%s/install-stack", url.PathEscape(username))
	reqBody, err := json.Marshal(installStackRequest{StackID: stackID})
	if err != nil {
		return fmt.Errorf("marshal request: %w", err)
	}

	resp, err := c.doRequest(ctx, http.MethodPost, path, reqBody)
	if err != nil {
		return fmt.Errorf("failed to install stack: %w", err)
	}
	defer drainClose(resp)

	if resp.StatusCode >= 400 {
		bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
		var errResp struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(bodyBytes, &errResp) == nil && errResp.Error != "" {
			return fmt.Errorf("%s", errResp.Error)
		}
		return fmt.Errorf("failed to install stack: status %d", resp.StatusCode)
	}

	return nil
}

// ListRecipes lists all built-in recipes via HTTP.
func (c *HTTPClient) ListRecipes() ([]*pb.Recipe, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	resp, err := c.doRequest(ctx, http.MethodGet, "/v1/recipes", nil)
	if err != nil {
		return nil, fmt.Errorf("list recipes: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "list recipes")
	}
	out := &pb.ListRecipesResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out.Recipes, nil
}

// GetRecipe fetches a single recipe definition via HTTP.
func (c *HTTPClient) GetRecipe(id string) (*pb.Recipe, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	path := fmt.Sprintf("/v1/recipes/%s", url.PathEscape(id))
	resp, err := c.doRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, fmt.Errorf("get recipe: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "get recipe")
	}
	out := &pb.GetRecipeResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out.Recipe, nil
}

// GetWorkspaceAccess fetches the zero-click bootstrap URL for an
// agent-workspace box via HTTP.
func (c *HTTPClient) GetWorkspaceAccess(name string) (*pb.GetWorkspaceAccessResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	path := fmt.Sprintf("/v1/recipes/workspace/%s/access", url.PathEscape(name))
	resp, err := c.doRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, fmt.Errorf("get workspace access: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "get workspace access")
	}
	out := &pb.GetWorkspaceAccessResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// DeployRecipe provisions a new dedicated container from a recipe via HTTP.
func (c *HTTPClient) DeployRecipe(recipeID, name string, opts DeployRecipeOptions) (*pb.DeployRecipeResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute) // image + model pulls can take time
	defer cancel()

	path := fmt.Sprintf("/v1/recipes/%s/deploy", url.PathEscape(recipeID))
	reqBody := deployRecipeRequest{
		RecipeID:   recipeID,
		Name:       name,
		GPU:        opts.GPU,
		BackendID:  opts.BackendID,
		Pool:       opts.Pool,
		Parameters: opts.Parameters,
		SSHKeys:    opts.SSHKeys,
		ToolAccess: opts.ToolAccess,
	}
	if opts.GuardrailInput != nil {
		raw, err := protojson.Marshal(opts.GuardrailInput)
		if err != nil {
			return nil, fmt.Errorf("marshal guardrail_input: %w", err)
		}
		reqBody.GuardrailInput = raw
	}
	body, err := json.Marshal(reqBody)
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}
	resp, err := c.doRequest(ctx, http.MethodPost, path, body)
	if err != nil {
		return nil, fmt.Errorf("deploy recipe: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "deploy recipe")
	}
	out := &pb.DeployRecipeResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// ListAgentEngines reports, for each agent engine, whether a run naming it
// would be refused right now (#2223) — via HTTP.
func (c *HTTPClient) ListAgentEngines() (*pb.ListAgentEnginesResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	resp, err := c.doRequest(ctx, http.MethodGet, "/v1/agent-engines", nil)
	if err != nil {
		return nil, fmt.Errorf("list agent engines: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "list agent engines")
	}
	out := &pb.ListAgentEnginesResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// ListAgentSkills lists all built-in agent skills via HTTP.
func (c *HTTPClient) ListAgentSkills() ([]*pb.AgentSkill, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	resp, err := c.doRequest(ctx, http.MethodGet, "/v1/agent-skills", nil)
	if err != nil {
		return nil, fmt.Errorf("list agent skills: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "list agent skills")
	}
	out := &pb.ListAgentSkillsResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out.Skills, nil
}

// GetAgentSkill fetches a single agent skill definition via HTTP.
func (c *HTTPClient) GetAgentSkill(id string) (*pb.AgentSkill, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	path := fmt.Sprintf("/v1/agent-skills/%s", url.PathEscape(id))
	resp, err := c.doRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, fmt.Errorf("get agent skill: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "get agent skill")
	}
	out := &pb.GetAgentSkillResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out.Skill, nil
}

// ProvisionSkillBox creates or reuses a skill's deterministic box
// (agent-<skill_id>) via HTTP, without running it: no token minted, nothing
// seeded, no model call (#2272).
func (c *HTTPClient) ProvisionSkillBox(skillID, backendID, pool string) (*pb.ProvisionSkillBoxResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute) // box deploy can take time
	defer cancel()

	path := fmt.Sprintf("/v1/agent-skills/%s/provision-box", url.PathEscape(skillID))
	body, err := json.Marshal(provisionSkillBoxRequest{SkillID: skillID, BackendID: backendID, Pool: pool})
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}
	resp, err := c.doRequest(ctx, http.MethodPost, path, body)
	if err != nil {
		return nil, fmt.Errorf("provision skill box: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "provision skill box")
	}
	out := &pb.ProvisionSkillBoxResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// GetSkillBoxCredentialStatus reports, via HTTP, whether a skill's
// already-provisioned box has a credential its configured coding engine
// would use — the source NAME only, never a value (#2272, #2030 posture).
func (c *HTTPClient) GetSkillBoxCredentialStatus(skillID string) (*pb.GetSkillBoxCredentialStatusResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	path := fmt.Sprintf("/v1/agent-skills/%s/credential-status", url.PathEscape(skillID))
	resp, err := c.doRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, fmt.Errorf("get skill box credential status: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "get skill box credential status")
	}
	out := &pb.GetSkillBoxCredentialStatusResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// RunAgentSkill provisions a skill's box, mints a scoped token, runs one task,
// and returns the box via HTTP. gitSource/gitRef/gitCredential (#1859) fetch a
// repo into the run's workspace before the agent starts; empty gitSource
// means no fetch. trackerConnection (#2042) binds the run to one of the
// caller's tracker connections; empty means no binding. engine (#2228) wins
// over the skill's own manifest engine; AGENT_ENGINE_UNSPECIFIED means "use
// the manifest", unchanged pre-#2228 behavior.
func (c *HTTPClient) RunAgentSkill(skillID, backendID, pool, inputJSON, gitSource, gitRef, gitCredential, trackerConnection string, engine pb.AgentEngine) (*pb.RunAgentSkillResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute) // box provisioning can take time
	defer cancel()

	path := fmt.Sprintf("/v1/agent-skills/%s/run", url.PathEscape(skillID))
	body, err := json.Marshal(runAgentSkillRequest{
		SkillID:           skillID,
		BackendID:         backendID,
		Pool:              pool,
		InputJSON:         inputJSON,
		GitSource:         gitSource,
		GitRef:            gitRef,
		GitCredential:     gitCredential,
		TrackerConnection: trackerConnection,
		Engine:            engineJSON(engine),
	})
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}
	resp, err := c.doRequest(ctx, http.MethodPost, path, body)
	if err != nil {
		return nil, fmt.Errorf("run agent skill: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "run agent skill")
	}
	out := &pb.RunAgentSkillResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// EnqueueAgentTask places a task on the pull queue for a skill (prototype).
func (c *HTTPClient) EnqueueAgentTask(skillID, inputJSON string) (*pb.EnqueueAgentTaskResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	body, err := json.Marshal(enqueueAgentTaskRequest{
		SkillID:   skillID,
		InputJSON: inputJSON,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}
	resp, err := c.doRequest(ctx, http.MethodPost, "/v1/agent-tasks", body)
	if err != nil {
		return nil, fmt.Errorf("enqueue agent task: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "enqueue agent task")
	}
	out := &pb.EnqueueAgentTaskResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// StartAgentWorker launches a poll-mode worker box for a skill (prototype).
func (c *HTTPClient) StartAgentWorker(skillID, backendID, pool, workerID string) (*pb.StartAgentWorkerResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute) // box provisioning can take time
	defer cancel()

	path := fmt.Sprintf("/v1/agent-skills/%s/worker", url.PathEscape(skillID))
	body, err := json.Marshal(startAgentWorkerRequest{
		SkillID:   skillID,
		BackendID: backendID,
		Pool:      pool,
		WorkerID:  workerID,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}
	resp, err := c.doRequest(ctx, http.MethodPost, path, body)
	if err != nil {
		return nil, fmt.Errorf("start agent worker: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "start agent worker")
	}
	out := &pb.StartAgentWorkerResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// SendAgentTask delegates a task to a running peer agent over A2A via HTTP.
func (c *HTTPClient) SendAgentTask(fromSkillID, toPeerID, inputJSON string) (*pb.AgentArtifact, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	path := fmt.Sprintf("/v1/agent-skills/%s/call", url.PathEscape(toPeerID))
	body, err := json.Marshal(sendAgentTaskRequest{
		FromSkillID: fromSkillID,
		ToPeerID:    toPeerID,
		InputJSON:   inputJSON,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}
	resp, err := c.doRequest(ctx, http.MethodPost, path, body)
	if err != nil {
		return nil, fmt.Errorf("send agent task: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "send agent task")
	}
	out := &pb.SendAgentTaskResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out.Artifact, nil
}

// ListCrews lists all built-in crews via HTTP.
func (c *HTTPClient) ListCrews() ([]*pb.Crew, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := c.doRequest(ctx, http.MethodGet, "/v1/crews", nil)
	if err != nil {
		return nil, fmt.Errorf("list crews: %w", err)
	}
	defer drainClose(resp)
	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "list crews")
	}
	out := &pb.ListCrewsResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out.Crews, nil
}

// GetCrew fetches a single crew definition via HTTP.
func (c *HTTPClient) GetCrew(id string) (*pb.Crew, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := c.doRequest(ctx, http.MethodGet, fmt.Sprintf("/v1/crews/%s", url.PathEscape(id)), nil)
	if err != nil {
		return nil, fmt.Errorf("get crew: %w", err)
	}
	defer drainClose(resp)
	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "get crew")
	}
	out := &pb.GetCrewResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out.Crew, nil
}

// RunCrew launches a crew via HTTP. gitSource/gitRef/gitCredential (#1554)
// are fetched into EVERY member's own per-run workspace. engineOverrides
// (#2228), keyed by skill_id, wins over that member's own manifest engine; a
// member with no entry (or AGENT_ENGINE_UNSPECIFIED) keeps its manifest's own
// choice, unchanged pre-#2228 behavior.
func (c *HTTPClient) RunCrew(crewID, backendID, pool, inputJSON, gitSource, gitRef, gitCredential string, engineOverrides map[string]pb.AgentEngine, modelOverrides map[string]string) (*pb.CrewRun, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute) // provisions every member box
	defer cancel()
	path := fmt.Sprintf("/v1/crews/%s/run", url.PathEscape(crewID))
	body, err := json.Marshal(runCrewRequest{
		CrewID:          crewID,
		BackendID:       backendID,
		Pool:            pool,
		InputJSON:       inputJSON,
		GitSource:       gitSource,
		GitRef:          gitRef,
		GitCredential:   gitCredential,
		EngineOverrides: engineOverridesJSON(engineOverrides),
		ModelOverrides:  modelOverrides,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}
	resp, err := c.doRequest(ctx, http.MethodPost, path, body)
	if err != nil {
		return nil, fmt.Errorf("run crew: %w", err)
	}
	defer drainClose(resp)
	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "run crew")
	}
	out := &pb.RunCrewResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out.Run, nil
}

// RunCrewGraph dispatches a typed graph through the existing crew endpoint.
func (c *HTTPClient) RunCrewGraph(req *pb.RunCrewRequest) (*pb.CrewRun, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	body, err := protojson.Marshal(req)
	if err != nil {
		return nil, err
	}
	resp, err := c.doRequest(ctx, http.MethodPost, fmt.Sprintf("/v1/crews/%s/run", url.PathEscape(req.CrewId)), body)
	if err != nil {
		return nil, err
	}
	defer drainClose(resp)
	data, err := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		return nil, httpError(data, resp.StatusCode, "run crew graph")
	}
	out := &pb.RunCrewResponse{}
	if err := protojson.Unmarshal(data, out); err != nil {
		return nil, err
	}
	return out.Run, nil
}

// GetCrewRun fetches a crew run's status via HTTP.
func (c *HTTPClient) GetCrewRun(id string) (*pb.CrewRun, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := c.doRequest(ctx, http.MethodGet, fmt.Sprintf("/v1/crew-runs/%s", url.PathEscape(id)), nil)
	if err != nil {
		return nil, fmt.Errorf("get crew run: %w", err)
	}
	defer drainClose(resp)
	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "get crew run")
	}
	out := &pb.GetCrewRunResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out.Run, nil
}

// PlanTaskGraph runs the planner without executing graph nodes.
func (c *HTTPClient) PlanTaskGraph(req *pb.PlanTaskGraphRequest) (*pb.PlanTaskGraphResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	body, err := protojson.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode planner request: %w", err)
	}
	resp, err := c.doRequest(ctx, http.MethodPost, "/v1/task-graphs:plan", body)
	if err != nil {
		return nil, fmt.Errorf("plan task graph: %w", err)
	}
	defer drainClose(resp)
	data, err := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if err != nil {
		return nil, fmt.Errorf("read planner response: %w", err)
	}
	if resp.StatusCode >= 400 {
		return nil, httpError(data, resp.StatusCode, "plan task graph")
	}
	out := &pb.PlanTaskGraphResponse{}
	if err := protojson.Unmarshal(data, out); err != nil {
		return nil, fmt.Errorf("decode planner response: %w", err)
	}
	return out, nil
}

// ValidateTaskGraph checks a task graph against the daemon's catalogs via
// HTTP (#2803).
func (c *HTTPClient) ValidateTaskGraph(g *pb.TaskGraph) (*pb.ValidateTaskGraphResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	body, err := protojson.Marshal(&pb.ValidateTaskGraphRequest{Graph: g})
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	resp, err := c.doRequest(ctx, http.MethodPost, "/v1/task-graphs:validate", body)
	if err != nil {
		return nil, fmt.Errorf("validate task graph: %w", err)
	}
	defer drainClose(resp)
	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "validate task graph")
	}
	out := &pb.ValidateTaskGraphResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// TailRunLog reads one window of a run's journal via HTTP (#2096).
func (c *HTTPClient) TailRunLog(req *pb.TailRunLogRequest) (*pb.TailRunLogResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.doRequest(ctx, http.MethodGet, runlog.Query(req), nil)
	if err != nil {
		return nil, fmt.Errorf("tail run log: %w", err)
	}
	defer drainClose(resp)
	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "tail run log")
	}
	out := &pb.TailRunLogResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// CreateBackup dumps a tenant's database and stores it off-host via HTTP.
func (c *HTTPClient) CreateBackup(req *pb.CreateBackupRequest) (*pb.CreateBackupResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()

	body, err := protojson.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	resp, err := c.doRequest(ctx, http.MethodPost, "/v1/backups", json.RawMessage(body))
	if err != nil {
		return nil, fmt.Errorf("create backup: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "create backup")
	}
	out := &pb.CreateBackupResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// ListBackups lists stored backups via HTTP.
func (c *HTTPClient) ListBackups(username string) ([]*pb.BackupRecord, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	path := "/v1/backups"
	if username != "" {
		path += "?username=" + url.QueryEscape(username)
	}
	resp, err := c.doRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, fmt.Errorf("list backups: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "list backups")
	}
	out := &pb.ListBackupsResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out.Records, nil
}

// GetBackup fetches a single backup record via HTTP.
func (c *HTTPClient) GetBackup(id string) (*pb.BackupRecord, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	path := fmt.Sprintf("/v1/backups/%s", url.PathEscape(id))
	resp, err := c.doRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, fmt.Errorf("get backup: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "get backup")
	}
	out := &pb.GetBackupResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out.Record, nil
}

// RestoreBackup restores a stored dump via HTTP.
func (c *HTTPClient) RestoreBackup(req *pb.RestoreBackupRequest) (*pb.RestoreBackupResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()

	body, err := protojson.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	path := fmt.Sprintf("/v1/backups/%s/restore", url.PathEscape(req.Id))
	resp, err := c.doRequest(ctx, http.MethodPost, path, json.RawMessage(body))
	if err != nil {
		return nil, fmt.Errorf("restore backup: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "restore backup")
	}
	out := &pb.RestoreBackupResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// RestoreBoxBackup restores a whole-box backup into a box via HTTP (#3356).
func (c *HTTPClient) RestoreBoxBackup(req *pb.RestoreBoxBackupRequest) (*pb.RestoreBoxBackupResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()

	body, err := protojson.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	path := fmt.Sprintf("/v1/backups/%s/restore-box", url.PathEscape(req.Id))
	resp, err := c.doRequest(ctx, http.MethodPost, path, json.RawMessage(body))
	if err != nil {
		return nil, fmt.Errorf("restore box backup: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "restore box backup")
	}
	out := &pb.RestoreBoxBackupResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// VerifyBackup restore-tests a stored dump via HTTP.
func (c *HTTPClient) VerifyBackup(req *pb.VerifyBackupRequest) (*pb.VerifyBackupResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()

	body, err := protojson.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	path := fmt.Sprintf("/v1/backups/%s/verify", url.PathEscape(req.Id))
	resp, err := c.doRequest(ctx, http.MethodPost, path, json.RawMessage(body))
	if err != nil {
		return nil, fmt.Errorf("verify backup: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "verify backup")
	}
	out := &pb.VerifyBackupResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// DeleteBackup removes a stored dump and its index entry via HTTP.
func (c *HTTPClient) DeleteBackup(id string) (*pb.DeleteBackupResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	path := fmt.Sprintf("/v1/backups/%s", url.PathEscape(id))
	resp, err := c.doRequest(ctx, http.MethodDelete, path, nil)
	if err != nil {
		return nil, fmt.Errorf("delete backup: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "delete backup")
	}
	out := &pb.DeleteBackupResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// PruneBackups deletes older backups for a tenant via HTTP, keeping the
// newest N per database (#1839).
func (c *HTTPClient) PruneBackups(req *pb.PruneBackupsRequest) (*pb.PruneBackupsResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	body, err := protojson.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	resp, err := c.doRequest(ctx, http.MethodPost, "/v1/backups/prune", json.RawMessage(body))
	if err != nil {
		return nil, fmt.Errorf("prune backups: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "prune backups")
	}
	out := &pb.PruneBackupsResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// GetKMSStatus reports the active KMS backend + envelope state via HTTP.
func (c *HTTPClient) GetKMSStatus() (*pb.GetKMSStatusResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	resp, err := c.doRequest(ctx, http.MethodGet, "/v1/kms/status", nil)
	if err != nil {
		return nil, fmt.Errorf("get kms status: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "get kms status")
	}
	out := &pb.GetKMSStatusResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// GetEnvelopeCoverage reports secret counts by encryption mode via HTTP.
func (c *HTTPClient) GetEnvelopeCoverage() (*pb.GetEnvelopeCoverageResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	resp, err := c.doRequest(ctx, http.MethodGet, "/v1/kms/envelope-coverage", nil)
	if err != nil {
		return nil, fmt.Errorf("get envelope coverage: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "get envelope coverage")
	}
	out := &pb.GetEnvelopeCoverageResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// MigrateToEnvelope triggers the legacy→envelope re-wrap via HTTP.
func (c *HTTPClient) MigrateToEnvelope(req *pb.MigrateToEnvelopeRequest) (*pb.MigrateToEnvelopeResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	body, err := protojson.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	resp, err := c.doRequest(ctx, http.MethodPost, "/v1/kms/migrate-to-envelope", json.RawMessage(body))
	if err != nil {
		return nil, fmt.Errorf("migrate to envelope: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "migrate to envelope")
	}
	out := &pb.MigrateToEnvelopeResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// GetGuardrailPolicy reads the server-side guardrail policy via HTTP (#2368).
func (c *HTTPClient) GetGuardrailPolicy() (*pb.GetGuardrailPolicyResponse, error) {
	out := &pb.GetGuardrailPolicyResponse{}
	if err := c.guardrailPolicyCall(http.MethodGet, "/v1/guardrail/policy", nil, out, "get guardrail policy"); err != nil {
		return nil, err
	}
	return out, nil
}

// GetGuardrailStatus reads the effective response guardrail policy via HTTP
// (#2737).
func (c *HTTPClient) GetGuardrailStatus() (*pb.GetGuardrailStatusResponse, error) {
	out := &pb.GetGuardrailStatusResponse{}
	if err := c.guardrailPolicyCall(http.MethodGet, "/v1/guardrail/status", nil, out, "get guardrail status"); err != nil {
		return nil, err
	}
	return out, nil
}

// SetGuardrailHook switches the managed guardrail hook drop-in for one box
// via HTTP (#3762; admin only).
func (c *HTTPClient) SetGuardrailHook(username string, enabled bool) (*pb.GuardrailHookBoxCoverage, error) {
	body, err := protojson.Marshal(&pb.SetGuardrailHookRequest{Enabled: enabled})
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	out := &pb.SetGuardrailHookResponse{}
	if err := c.guardrailPolicyCall(http.MethodPut, "/v1/containers/"+url.PathEscape(username)+"/guardrail-hook", body, out, "set guardrail hook"); err != nil {
		return nil, err
	}
	return out.GetBox(), nil
}

// SetBoxTraceMode switches a box's agent task trace via HTTP (#4383; admin
// only).
func (c *HTTPClient) SetBoxTraceMode(username string, mode pb.BoxTraceMode) (*pb.GuardrailHookBoxCoverage, error) {
	body, err := protojson.Marshal(&pb.SetBoxTraceModeRequest{Mode: mode})
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	out := &pb.SetBoxTraceModeResponse{}
	if err := c.guardrailPolicyCall(http.MethodPut, tracemode.Path(username), body, out, "set box trace mode"); err != nil {
		return nil, err
	}
	return out.GetBox(), nil
}

// GetGuardrailHookCoverage reads one box's guardrail hook coverage via HTTP
// (#3762).
func (c *HTTPClient) GetGuardrailHookCoverage(username string) (*pb.GuardrailHookBoxCoverage, error) {
	out := &pb.GetGuardrailHookCoverageResponse{}
	if err := c.guardrailPolicyCall(http.MethodGet, "/v1/containers/"+url.PathEscape(username)+"/guardrail-hook", nil, out, "get guardrail hook coverage"); err != nil {
		return nil, err
	}
	return out.GetBox(), nil
}

// ListGuardrailHookCoverage reads coverage for every box with the hook
// switched on via HTTP (#3762; admin only).
func (c *HTTPClient) ListGuardrailHookCoverage() ([]*pb.GuardrailHookBoxCoverage, error) {
	out := &pb.ListGuardrailHookCoverageResponse{}
	if err := c.guardrailPolicyCall(http.MethodGet, "/v1/guardrail/hook-coverage", nil, out, "list guardrail hook coverage"); err != nil {
		return nil, err
	}
	return out.GetBoxes(), nil
}

// RedactBoxText redacts text with one box's guardrail engine via HTTP
// (#3969). A refusal is a response, not an error; an error means no text.
func (c *HTTPClient) RedactBoxText(req *pb.RedactBoxTextRequest) (*pb.RedactBoxTextResponse, error) {
	// The box is in the path; the body is the rest of the request.
	body, err := protojson.Marshal(&pb.RedactBoxTextRequest{Text: req.GetText(), RedactKinds: req.GetRedactKinds(), BlockKinds: req.GetBlockKinds()})
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	out := &pb.RedactBoxTextResponse{}
	if err := c.guardrailPolicyCall(http.MethodPost, "/v1/containers/"+url.PathEscape(req.GetUsername())+"/guardrail-redact", body, out, "redact text"); err != nil {
		return nil, err
	}
	return out, nil
}

// SetGuardrailPolicy replaces the server-side guardrail policy via HTTP
// (admin only).
func (c *HTTPClient) SetGuardrailPolicy(req *pb.SetGuardrailPolicyRequest) (*pb.SetGuardrailPolicyResponse, error) {
	body, err := protojson.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	out := &pb.SetGuardrailPolicyResponse{}
	if err := c.guardrailPolicyCall(http.MethodPut, "/v1/guardrail/policy", body, out, "set guardrail policy"); err != nil {
		return nil, err
	}
	return out, nil
}

// SetGuardrailBaselineMode switches the baseline response scan between LOG
// and BLOCK via HTTP (#2738; admin only).
func (c *HTTPClient) SetGuardrailBaselineMode(mode pb.GuardrailBaselineMode) (*pb.SetGuardrailBaselineModeResponse, error) {
	body, err := protojson.Marshal(&pb.SetGuardrailBaselineModeRequest{Mode: mode})
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	out := &pb.SetGuardrailBaselineModeResponse{}
	if err := c.guardrailPolicyCall(http.MethodPut, "/v1/guardrail/baseline", body, out, "set guardrail baseline mode"); err != nil {
		return nil, err
	}
	return out, nil
}

// retentionHTTPCall runs one RetentionService call through the gateway (#2875).
func retentionHTTPCall[T proto.Message](c *HTTPClient, method, path string, req proto.Message, out T, op string) (T, error) {
	var body []byte
	if req != nil {
		var err error
		if body, err = protojson.Marshal(req); err != nil {
			var zero T
			return zero, fmt.Errorf("encode request: %w", err)
		}
	}
	if err := c.guardrailPolicyCall(method, path, body, out, op); err != nil {
		var zero T
		return zero, err
	}
	return out, nil
}

// GetRetentionPolicy reads the retention windows via HTTP (admin only).
func (c *HTTPClient) GetRetentionPolicy() (*pb.GetRetentionPolicyResponse, error) {
	return retentionHTTPCall(c, http.MethodGet, "/v1/retention/policy", nil, &pb.GetRetentionPolicyResponse{}, "get retention policy")
}

// SetRetentionPolicy changes retention windows via HTTP (admin only).
func (c *HTTPClient) SetRetentionPolicy(req *pb.SetRetentionPolicyRequest) (*pb.SetRetentionPolicyResponse, error) {
	return retentionHTTPCall(c, http.MethodPut, "/v1/retention/policy", req, &pb.SetRetentionPolicyResponse{}, "set retention policy")
}

// ListLegalHolds lists the active legal holds via HTTP (admin only).
func (c *HTTPClient) ListLegalHolds() (*pb.ListLegalHoldsResponse, error) {
	return retentionHTTPCall(c, http.MethodGet, "/v1/retention/holds", nil, &pb.ListLegalHoldsResponse{}, "list legal holds")
}

// GetRetentionMode reads the retention mode via HTTP (admin only).
func (c *HTTPClient) GetRetentionMode() (*pb.GetRetentionModeResponse, error) {
	return retentionHTTPCall(c, http.MethodGet, "/v1/retention/mode", nil, &pb.GetRetentionModeResponse{}, "get retention mode")
}

// SetRetentionMode switches the retention mode via HTTP (admin only).
func (c *HTTPClient) SetRetentionMode(req *pb.SetRetentionModeRequest) (*pb.SetRetentionModeResponse, error) {
	return retentionHTTPCall(c, http.MethodPut, "/v1/retention/mode", req, &pb.SetRetentionModeResponse{}, "set retention mode")
}

// GetRetentionReport reads the retention report via HTTP (admin only);
// refresh runs a count-only preview now instead of returning the last
// periodic report.
func (c *HTTPClient) GetRetentionReport(refresh bool) (*pb.GetRetentionReportResponse, error) {
	path := "/v1/retention/report"
	if refresh {
		path += "?refresh=true"
	}
	return retentionHTTPCall(c, http.MethodGet, path, nil, &pb.GetRetentionReportResponse{}, "get retention report")
}

// SetLegalHold places a legal hold on an org via HTTP (admin only). The org
// travels in the path.
func (c *HTTPClient) SetLegalHold(req *pb.SetLegalHoldRequest) (*pb.SetLegalHoldResponse, error) {
	return retentionHTTPCall(c, http.MethodPut, "/v1/retention/holds/"+url.PathEscape(req.GetOrgId()),
		&pb.SetLegalHoldRequest{Reason: req.GetReason()}, &pb.SetLegalHoldResponse{}, "set legal hold")
}

// ReleaseLegalHold releases an org's legal hold via HTTP (admin only).
func (c *HTTPClient) ReleaseLegalHold(orgID string) (*pb.ReleaseLegalHoldResponse, error) {
	return retentionHTTPCall(c, http.MethodDelete, "/v1/retention/holds/"+url.PathEscape(orgID), nil, &pb.ReleaseLegalHoldResponse{}, "release legal hold")
}

func (c *HTTPClient) guardrailPolicyCall(method, path string, body []byte, out proto.Message, op string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.doRequest(ctx, method, path, body)
	if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	defer drainClose(resp)
	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return httpError(bodyBytes, resp.StatusCode, op)
	}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(bodyBytes, out); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	return nil
}

// typedStatusError decodes a grpc-gateway error body ({code, message,
// details}) into a gRPC status error carrying its details, or nil when the
// body is not one. Callers use it only to recover a typed reason; every other
// error keeps httpError's plain message.
func typedStatusError(body []byte) error {
	var st spb.Status
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(body, &st); err != nil || st.GetCode() == 0 {
		return nil
	}
	return status.ErrorProto(&st)
}

// httpError extracts a JSON {"error": ...} message from a gateway error body,
// falling back to the status code.
func httpError(bodyBytes []byte, statusCode int, op string) error {
	var errResp struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if json.Unmarshal(bodyBytes, &errResp) == nil {
		if errResp.Error != "" {
			return fmt.Errorf("%s", errResp.Error)
		}
		if errResp.Message != "" {
			return fmt.Errorf("%s", errResp.Message)
		}
	}
	return fmt.Errorf("%s: status %d", op, statusCode)
}

// labelResponse is the response from label operations
type labelResponse struct {
	Container string            `json:"container"`
	Labels    map[string]string `json:"labels"`
	Message   string            `json:"message,omitempty"`
}

// SetLabels sets labels on a container via HTTP
func (c *HTTPClient) SetLabels(username string, labels map[string]string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	path := fmt.Sprintf("/v1/containers/%s/labels", url.PathEscape(username))
	reqBody, err := json.Marshal(setLabelsRequest{Labels: labels})
	if err != nil {
		return fmt.Errorf("marshal request: %w", err)
	}

	resp, err := c.doRequest(ctx, http.MethodPut, path, reqBody)
	if err != nil {
		return fmt.Errorf("failed to set labels: %w", err)
	}
	defer drainClose(resp)

	if resp.StatusCode >= 400 {
		bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
		var errResp struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(bodyBytes, &errResp) == nil && errResp.Error != "" {
			return fmt.Errorf("%s", errResp.Error)
		}
		return fmt.Errorf("failed to set labels: status %d", resp.StatusCode)
	}

	return nil
}

// RemoveLabel removes a label from a container via HTTP
func (c *HTTPClient) RemoveLabel(username string, key string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	path := fmt.Sprintf("/v1/containers/%s/labels/%s", url.PathEscape(username), url.PathEscape(key))

	resp, err := c.doRequest(ctx, http.MethodDelete, path, nil)
	if err != nil {
		return fmt.Errorf("failed to remove label: %w", err)
	}
	defer drainClose(resp)

	if resp.StatusCode >= 400 {
		bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
		var errResp struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(bodyBytes, &errResp) == nil && errResp.Error != "" {
			return fmt.Errorf("%s", errResp.Error)
		}
		return fmt.Errorf("failed to remove label: status %d", resp.StatusCode)
	}

	return nil
}

// GetLabels gets labels for a container via HTTP
func (c *HTTPClient) GetLabels(username string) (map[string]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	path := fmt.Sprintf("/v1/containers/%s/labels", url.PathEscape(username))
	resp, err := c.doRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to get labels: %w", err)
	}

	result, err := parseResponse[labelResponse](resp)
	if err != nil {
		return nil, fmt.Errorf("failed to get labels: %w", err)
	}

	return result.Labels, nil
}

// --- Proxy routes (#909) ---------------------------------------------------
//
// These mirror the GRPCClient route methods 1:1 so the CLI can pick either
// transport behind one seam. The REST surface already exists via grpc-gateway
// (GET/POST/DELETE /v1/network/routes[...]); only the typed HTTP client was
// missing, which made expose-port / route add|list|delete gRPC-only.

// AddRoute registers a domain → target IP:port mapping in the sentinel reverse
// proxy (POST /v1/network/routes). Mirrors GRPCClient.AddRoute.
func (c *HTTPClient) AddRoute(domain, targetIP string, targetPort int32, containerName, description string) (*pb.ProxyRoute, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	body, err := json.Marshal(addRouteRequest{
		Domain:        domain,
		TargetIP:      targetIP,
		TargetPort:    targetPort,
		ContainerName: containerName,
		Description:   description,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}
	resp, err := c.doRequest(ctx, http.MethodPost, "/v1/network/routes", body)
	if err != nil {
		return nil, fmt.Errorf("add route: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpErr("add route", resp.StatusCode, bodyBytes)
	}
	out := &pb.AddRouteResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode add-route response: %w", err)
	}
	return out.GetRoute(), nil
}

// ListRoutes returns the proxy routes (GET /v1/network/routes), optionally
// filtered by username / active-only via query params. Mirrors
// GRPCClient.ListRoutes.
func (c *HTTPClient) ListRoutes(username string, activeOnly bool) ([]*pb.ProxyRoute, int32, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	q := url.Values{}
	if username != "" {
		q.Set("username", username)
	}
	if activeOnly {
		q.Set("active_only", "true")
	}
	path := "/v1/network/routes"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	resp, err := c.doRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("list routes: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, 0, httpErr("list routes", resp.StatusCode, bodyBytes)
	}
	out := &pb.GetRoutesResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, 0, fmt.Errorf("decode list-routes response: %w", err)
	}
	return out.GetRoutes(), out.GetTotalCount(), nil
}

// DeleteRoute removes the proxy route for a domain (DELETE
// /v1/network/routes/{domain}). Mirrors GRPCClient.DeleteRoute.
func (c *HTTPClient) DeleteRoute(domain string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	path := "/v1/network/routes/" + url.PathEscape(domain)
	resp, err := c.doRequest(ctx, http.MethodDelete, path, nil)
	if err != nil {
		return fmt.Errorf("delete route: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return httpErr("delete route", resp.StatusCode, bodyBytes)
	}
	return nil
}

// --- Passthrough routes (#1550) --------------------------------------------
//
// TCP/UDP passthrough routes (raw L4, no TLS termination) mirror the proxy
// route methods above but talk to /v1/network/passthrough[...]. These RPCs
// existed server-side with no external caller until this issue; see
// AddPassthroughRoute/ListPassthroughRoutes/DeletePassthroughRoute in
// internal/server/network_server.go.

// ListPassthroughRoutes returns the TCP/UDP passthrough routes (GET
// /v1/network/passthrough). Mirrors GRPCClient.ListPassthroughRoutes.
func (c *HTTPClient) ListPassthroughRoutes() ([]*pb.PassthroughRoute, int32, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	resp, err := c.doRequest(ctx, http.MethodGet, "/v1/network/passthrough", nil)
	if err != nil {
		return nil, 0, fmt.Errorf("list passthrough routes: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, 0, httpErr("list passthrough routes", resp.StatusCode, bodyBytes)
	}
	out := &pb.ListPassthroughRoutesResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, 0, fmt.Errorf("decode list-passthrough-routes response: %w", err)
	}
	return out.GetRoutes(), out.GetTotalCount(), nil
}

// AddPassthroughRoute registers a TCP/UDP port-forwarding rule (POST
// /v1/network/passthrough). Mirrors GRPCClient.AddPassthroughRoute.
func (c *HTTPClient) AddPassthroughRoute(externalPort, targetPort int32, targetIP string, protocol pb.RouteProtocol, containerName, description string) (*pb.PassthroughRoute, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	body, err := json.Marshal(addPassthroughRouteRequest{
		ExternalPort:  externalPort,
		TargetIP:      targetIP,
		TargetPort:    targetPort,
		Protocol:      protocol,
		ContainerName: containerName,
		Description:   description,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}
	resp, err := c.doRequest(ctx, http.MethodPost, "/v1/network/passthrough", body)
	if err != nil {
		return nil, fmt.Errorf("add passthrough route: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpErr("add passthrough route", resp.StatusCode, bodyBytes)
	}
	out := &pb.AddPassthroughRouteResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode add-passthrough-route response: %w", err)
	}
	return out.GetRoute(), nil
}

// DeletePassthroughRoute removes a TCP/UDP passthrough route (DELETE
// /v1/network/passthrough/{external_port}?protocol=...). Protocol travels as
// a query param (grpc-gateway accepts either the enum name or its numeric
// value; we send the name for readability). Mirrors
// GRPCClient.DeletePassthroughRoute.
func (c *HTTPClient) DeletePassthroughRoute(externalPort int32, protocol pb.RouteProtocol) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	q := url.Values{}
	q.Set("protocol", protocol.String())
	path := fmt.Sprintf("/v1/network/passthrough/%d?%s", externalPort, q.Encode())
	resp, err := c.doRequest(ctx, http.MethodDelete, path, nil)
	if err != nil {
		return fmt.Errorf("delete passthrough route: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return httpErr("delete passthrough route", resp.StatusCode, bodyBytes)
	}
	return nil
}

// httpErr builds an error from a >=400 REST response, preferring the daemon's
// {"error": ...} body over a bare status code.
func httpErr(op string, status int, body []byte) error {
	var e struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &e) == nil {
		if e.Error != "" {
			return fmt.Errorf("%s: %s", op, e.Error)
		}
		if e.Message != "" {
			return fmt.Errorf("%s: %s", op, e.Message)
		}
	}
	return fmt.Errorf("%s: status %d", op, status)
}

// --- container snapshots (#1160) ----------------------------------------

// CreateContainerSnapshot snapshots a container's dataset via HTTP.
func (c *HTTPClient) CreateContainerSnapshot(req *pb.CreateContainerSnapshotRequest) (*pb.CreateContainerSnapshotResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	body, err := protojson.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	path := fmt.Sprintf("/v1/containers/%s/snapshots", url.PathEscape(req.GetUsername()))
	resp, err := c.doRequest(ctx, http.MethodPost, path, json.RawMessage(body))
	if err != nil {
		return nil, fmt.Errorf("create snapshot: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "create snapshot")
	}
	out := &pb.CreateContainerSnapshotResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// ListContainerSnapshots lists a container's snapshots via HTTP.
func (c *HTTPClient) ListContainerSnapshots(req *pb.ListContainerSnapshotsRequest) (*pb.ListContainerSnapshotsResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	path := fmt.Sprintf("/v1/containers/%s/snapshots", url.PathEscape(req.GetUsername()))
	resp, err := c.doRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, fmt.Errorf("list snapshots: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "list snapshots")
	}
	out := &pb.ListContainerSnapshotsResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// DeleteContainerSnapshot destroys a snapshot via HTTP.
func (c *HTTPClient) DeleteContainerSnapshot(req *pb.DeleteContainerSnapshotRequest) (*pb.DeleteContainerSnapshotResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	path := fmt.Sprintf("/v1/containers/%s/snapshots/%s",
		url.PathEscape(req.GetUsername()), url.PathEscape(req.GetName()))
	resp, err := c.doRequest(ctx, http.MethodDelete, path, nil)
	if err != nil {
		return nil, fmt.Errorf("delete snapshot: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "delete snapshot")
	}
	out := &pb.DeleteContainerSnapshotResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// RollbackContainerSnapshot rolls a container back to a snapshot via HTTP.
func (c *HTTPClient) RollbackContainerSnapshot(req *pb.RollbackContainerSnapshotRequest) (*pb.RollbackContainerSnapshotResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	body, err := protojson.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	path := fmt.Sprintf("/v1/containers/%s/snapshots/%s/rollback",
		url.PathEscape(req.GetUsername()), url.PathEscape(req.GetName()))
	resp, err := c.doRequest(ctx, http.MethodPost, path, json.RawMessage(body))
	if err != nil {
		return nil, fmt.Errorf("rollback snapshot: %w", err)
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return nil, httpError(bodyBytes, resp.StatusCode, "rollback snapshot")
	}
	out := &pb.RollbackContainerSnapshotResponse{}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// --- managed Kubernetes clusters (#1413) -------------------------------

func clusterQuery(owner string) string {
	if owner == "" {
		return ""
	}
	return "?owner=" + url.QueryEscape(owner)
}

// clusterDo runs one REST call against the cluster surface and decodes
// the protojson response into out.
func (c *HTTPClient) clusterDo(method, path, label string, reqBody []byte, out proto.Message) error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	resp, err := c.doRequest(ctx, method, path, reqBody)
	if err != nil {
		return fmt.Errorf("%s: %w", label, err)
	}
	defer drainClose(resp)
	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		return httpError(bodyBytes, resp.StatusCode, label)
	}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	return nil
}

// CreateCluster records a new managed cluster via REST.
func (c *HTTPClient) CreateCluster(req *pb.CreateClusterRequest) (*pb.CreateClusterResponse, error) {
	body, err := protojson.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	out := &pb.CreateClusterResponse{}
	if err := c.clusterDo(http.MethodPost, "/v1/clusters", "create cluster", body, out); err != nil {
		return nil, err
	}
	return out, nil
}

// ListClusters lists managed clusters via REST.
func (c *HTTPClient) ListClusters(owner string) (*pb.ListClustersResponse, error) {
	out := &pb.ListClustersResponse{}
	if err := c.clusterDo(http.MethodGet, "/v1/clusters"+clusterQuery(owner), "list clusters", nil, out); err != nil {
		return nil, err
	}
	return out, nil
}

// GetCluster fetches one managed cluster via REST.
func (c *HTTPClient) GetCluster(name, owner string) (*pb.GetClusterResponse, error) {
	out := &pb.GetClusterResponse{}
	path := "/v1/clusters/" + url.PathEscape(name) + clusterQuery(owner)
	if err := c.clusterDo(http.MethodGet, path, "get cluster", nil, out); err != nil {
		return nil, err
	}
	return out, nil
}

// DeleteCluster tears down a managed cluster via REST.
func (c *HTTPClient) DeleteCluster(name, owner string) (*pb.DeleteClusterResponse, error) {
	out := &pb.DeleteClusterResponse{}
	path := "/v1/clusters/" + url.PathEscape(name) + clusterQuery(owner)
	if err := c.clusterDo(http.MethodDelete, path, "delete cluster", nil, out); err != nil {
		return nil, err
	}
	return out, nil
}

// GetClusterKubeconfig reads a READY cluster's admin kubeconfig via REST.
func (c *HTTPClient) GetClusterKubeconfig(name, owner string) (*pb.GetClusterKubeconfigResponse, error) {
	out := &pb.GetClusterKubeconfigResponse{}
	path := "/v1/clusters/" + url.PathEscape(name) + "/kubeconfig" + clusterQuery(owner)
	if err := c.clusterDo(http.MethodGet, path, "get kubeconfig", nil, out); err != nil {
		return nil, err
	}
	return out, nil
}

// GetClusterStatus returns nodes, per-group counts, and scale events via REST.
func (c *HTTPClient) GetClusterStatus(name, owner string, eventsLimit int32) (*pb.GetClusterStatusResponse, error) {
	out := &pb.GetClusterStatusResponse{}
	path := "/v1/clusters/" + url.PathEscape(name) + "/status" + clusterQuery(owner)
	if eventsLimit > 0 {
		sep := "?"
		if owner != "" {
			sep = "&"
		}
		path += fmt.Sprintf("%sevents_limit=%d", sep, eventsLimit)
	}
	if err := c.clusterDo(http.MethodGet, path, "get cluster status", nil, out); err != nil {
		return nil, err
	}
	return out, nil
}

// UpdateClusterNodePool replaces a cluster's node groups via REST.
func (c *HTTPClient) UpdateClusterNodePool(req *pb.UpdateClusterNodePoolRequest) (*pb.UpdateClusterNodePoolResponse, error) {
	body, err := protojson.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	out := &pb.UpdateClusterNodePoolResponse{}
	path := "/v1/clusters/" + url.PathEscape(req.Name) + "/node-pool"
	if err := c.clusterDo(http.MethodPost, path, "update node pool", body, out); err != nil {
		return nil, err
	}
	return out, nil
}

// trackerDo is doRequest + typed protojson decode, same shape as
// clusterDo — building the request body with protojson.Marshal on the
// generated type (rather than a hand-written struct with JSON tags kept
// in sync by hand) is what closes the class of bug #1219 was: a field
// name that drifts from the proto silently drops the value instead of
// failing to compile.
func (c *HTTPClient) trackerDo(method, path, label string, reqBody []byte, out proto.Message) error {
	return c.trackerDoTimeout(30*time.Second, method, path, label, reqBody, out)
}

// trackerDoTimeout is trackerDo with an explicit deadline, for calls
// (the dispatch tick) that provision boxes synchronously.
func (c *HTTPClient) trackerDoTimeout(timeout time.Duration, method, path, label string, reqBody []byte, out proto.Message) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	resp, err := c.doRequest(ctx, method, path, reqBody)
	if err != nil {
		return fmt.Errorf("%s: %w", label, err)
	}
	defer drainClose(resp)
	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode >= 400 {
		err := httpError(bodyBytes, resp.StatusCode, label)
		if resp.StatusCode == http.StatusUnauthorized {
			return &unauthorizedError{error: err, status: &HTTPStatusError{Status: resp.StatusCode, Body: string(bodyBytes)}}
		}
		return err
	}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(bodyBytes, out); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	return nil
}

// unauthorizedError is a 401 that reads as httpError wrote it and still carries
// the status, so the MCP tools wrapping this client can name the token source
// (#3975).
type unauthorizedError struct {
	error
	status *HTTPStatusError
}

func (e *unauthorizedError) Unwrap() error { return e.status }

// SetTrackerConnection creates or updates a tenant's tracker connection
// via REST. Requires tracker:admin.
func (c *HTTPClient) SetTrackerConnection(req *pb.SetTrackerConnectionRequest) (*pb.TrackerConnection, string, error) {
	body, err := protojson.Marshal(req)
	if err != nil {
		return nil, "", fmt.Errorf("encode request: %w", err)
	}
	out := &pb.SetTrackerConnectionResponse{}
	if err := c.trackerDo(http.MethodPost, "/v1/tracker/connections", "set tracker connection", body, out); err != nil {
		return nil, "", err
	}
	return out.Connection, out.Message, nil
}

// ListTrackerConnections returns every tracker connection a tenant owns, via REST.
func (c *HTTPClient) ListTrackerConnections(username string) ([]*pb.TrackerConnection, error) {
	out := &pb.ListTrackerConnectionsResponse{}
	path := "/v1/tracker/connections/" + url.PathEscape(username)
	if err := c.trackerDo(http.MethodGet, path, "list tracker connections", nil, out); err != nil {
		return nil, err
	}
	return out.Connections, nil
}

// DeleteTrackerConnection removes a named tracker connection via REST.
// Does not delete the credential secret it referenced.
func (c *HTTPClient) DeleteTrackerConnection(username, name string) (string, error) {
	out := &pb.DeleteTrackerConnectionResponse{}
	path := "/v1/tracker/connections/" + url.PathEscape(username) + "/" + url.PathEscape(name)
	if err := c.trackerDo(http.MethodDelete, path, "delete tracker connection", nil, out); err != nil {
		return "", err
	}
	return out.Message, nil
}

// trackerRoutesPath is the REST collection for a connection's scope
// routes (#2021), matching tracker.proto's google.api.http mapping.
func trackerRoutesPath(username, connection string) string {
	return "/v1/tracker/connections/" + url.PathEscape(username) + "/" + url.PathEscape(connection) + "/routes"
}

// SetTrackerRoute creates or updates a scope -> skill route via REST
// (#2021). Requires tracker:admin.
func (c *HTTPClient) SetTrackerRoute(req *pb.SetTrackerRouteRequest) (*pb.TrackerRoute, string, error) {
	body, err := protojson.Marshal(req)
	if err != nil {
		return nil, "", fmt.Errorf("encode request: %w", err)
	}
	out := &pb.SetTrackerRouteResponse{}
	path := trackerRoutesPath(req.Username, req.Connection) + "/" + url.PathEscape(req.Scope)
	if err := c.trackerDo(http.MethodPut, path, "set tracker route", body, out); err != nil {
		return nil, "", err
	}
	return out.Route, out.Message, nil
}

// ListTrackerRoutes returns a connection's scope routes via REST (#2021).
func (c *HTTPClient) ListTrackerRoutes(username, connection string) ([]*pb.TrackerRoute, error) {
	out := &pb.ListTrackerRoutesResponse{}
	if err := c.trackerDo(http.MethodGet, trackerRoutesPath(username, connection), "list tracker routes", nil, out); err != nil {
		return nil, err
	}
	return out.Routes, nil
}

// DeleteTrackerRoute removes one scope route via REST (#2021).
func (c *HTTPClient) DeleteTrackerRoute(req *pb.DeleteTrackerRouteRequest) (string, error) {
	out := &pb.DeleteTrackerRouteResponse{}
	path := trackerRoutesPath(req.Username, req.Connection) + "/" + url.PathEscape(req.Scope)
	if err := c.trackerDo(http.MethodDelete, path, "delete tracker route", nil, out); err != nil {
		return "", err
	}
	return out.Message, nil
}

// TrackerDispatchTimeout bounds one dispatch tick. A tick provisions a
// box per started issue synchronously, so it gets far longer than the
// other tracker calls.
const TrackerDispatchTimeout = 10 * time.Minute

// DispatchTrackerIssues runs one dispatcher tick via REST (#2022).
// Requires tracker:admin and agents:run. maxStarts bounds the runs the
// tick starts (#2270); 0 is unlimited.
func (c *HTTPClient) DispatchTrackerIssues(username, connection string, maxStarts int32) (*pb.DispatchTrackerIssuesResponse, error) {
	body, err := protojson.Marshal(&pb.DispatchTrackerIssuesRequest{Username: username, Connection: connection, MaxStarts: maxStarts})
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	out := &pb.DispatchTrackerIssuesResponse{}
	path := "/v1/tracker/connections/" + url.PathEscape(username) + "/" + url.PathEscape(connection) + "/dispatch"
	if err := c.trackerDoTimeout(TrackerDispatchTimeout, http.MethodPost, path, "dispatch tracker issues", body, out); err != nil {
		return nil, err
	}
	return out, nil
}

// ListTrackerDispatches returns a connection's dispatch rows via REST
// (#2022), newest first. UNSPECIFIED state sends no filter.
func (c *HTTPClient) ListTrackerDispatches(username, connection string, state pb.TrackerDispatchState) ([]*pb.TrackerDispatch, error) {
	path := "/v1/tracker/connections/" + url.PathEscape(username) + "/" + url.PathEscape(connection) + "/dispatches"
	if state != pb.TrackerDispatchState_TRACKER_DISPATCH_STATE_UNSPECIFIED {
		path += "?" + url.Values{"state": {state.String()}}.Encode()
	}
	out := &pb.ListTrackerDispatchesResponse{}
	if err := c.trackerDo(http.MethodGet, path, "list tracker dispatches", nil, out); err != nil {
		return nil, err
	}
	return out.Dispatches, nil
}

// GetTrackerStatus probes a tracker connection's credential live via
// REST — reachability, validity, scopes, expiry, and breadth.
func (c *HTTPClient) GetTrackerStatus(username, name string) (*pb.GetTrackerStatusResponse, error) {
	out := &pb.GetTrackerStatusResponse{}
	path := "/v1/tracker/connections/" + url.PathEscape(username) + "/" + url.PathEscape(name) + "/status"
	if err := c.trackerDo(http.MethodGet, path, "get tracker status", nil, out); err != nil {
		return nil, err
	}
	return out, nil
}

// GetTrackerIssue reads a single issue, including its comments, via
// REST.
func (c *HTTPClient) GetTrackerIssue(req *pb.GetTrackerIssueRequest) (*pb.TrackerIssue, error) {
	out := &pb.GetTrackerIssueResponse{}
	path := fmt.Sprintf("/v1/tracker/connections/%s/%s/issues/%d", url.PathEscape(req.Username), url.PathEscape(req.Connection), req.Number)
	if err := c.trackerDo(http.MethodGet, path, "get tracker issue", nil, out); err != nil {
		return nil, err
	}
	return out.Issue, nil
}

// ListTrackerIssues enumerates issues, optionally filtered, via REST.
func (c *HTTPClient) ListTrackerIssues(req *pb.ListTrackerIssuesRequest) ([]*pb.TrackerIssue, error) {
	out := &pb.ListTrackerIssuesResponse{}
	q := url.Values{}
	if req.State != pb.TrackerIssueState_TRACKER_ISSUE_STATE_UNSPECIFIED {
		q.Set("state", req.State.String())
	}
	for _, l := range req.Labels {
		q.Add("labels", l)
	}
	if req.Search != "" {
		q.Set("search", req.Search)
	}
	path := fmt.Sprintf("/v1/tracker/connections/%s/%s/issues", url.PathEscape(req.Username), url.PathEscape(req.Connection))
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	if err := c.trackerDo(http.MethodGet, path, "list tracker issues", nil, out); err != nil {
		return nil, err
	}
	return out.Issues, nil
}

// GetTrackerChange reads a single change request's state and CI
// verdict, via REST.
func (c *HTTPClient) GetTrackerChange(req *pb.GetTrackerChangeRequest) (*pb.TrackerChange, error) {
	out := &pb.GetTrackerChangeResponse{}
	path := fmt.Sprintf("/v1/tracker/connections/%s/%s/changes/%d", url.PathEscape(req.Username), url.PathEscape(req.Connection), req.Number)
	if err := c.trackerDo(http.MethodGet, path, "get tracker change", nil, out); err != nil {
		return nil, err
	}
	return out.Change, nil
}

// SubmitTrackerChange bundles the calling run's committed workspace out
// of its box, pushes it, and opens a change request (#1923), via REST.
func (c *HTTPClient) SubmitTrackerChange(req *pb.SubmitTrackerChangeRequest) (*pb.TrackerChange, error) {
	body, err := protojson.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	out := &pb.SubmitTrackerChangeResponse{}
	path := fmt.Sprintf("/v1/tracker/connections/%s/%s/changes", url.PathEscape(req.Username), url.PathEscape(req.Connection))
	if err := c.trackerDo(http.MethodPost, path, "submit tracker change", body, out); err != nil {
		return nil, err
	}
	return out.Change, nil
}

// SubmitTrackerChangeFiles opens a change request from a file set over
// the connection's broker credential (#3005), via REST.
func (c *HTTPClient) SubmitTrackerChangeFiles(req *pb.SubmitTrackerChangeFilesRequest) (*pb.TrackerChange, error) {
	body, err := protojson.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	out := &pb.SubmitTrackerChangeFilesResponse{}
	path := fmt.Sprintf("/v1/tracker/connections/%s/%s/changes:files", url.PathEscape(req.Username), url.PathEscape(req.Connection))
	if err := c.trackerDo(http.MethodPost, path, "submit tracker change files", body, out); err != nil {
		return nil, err
	}
	return out.Change, nil
}

// CommentOnTrackerIssue posts a stamped, sanitized comment on an issue
// or change request, via REST.
func (c *HTTPClient) CommentOnTrackerIssue(req *pb.CommentOnTrackerIssueRequest) (*pb.TrackerComment, error) {
	body, err := protojson.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	out := &pb.CommentOnTrackerIssueResponse{}
	path := fmt.Sprintf("/v1/tracker/connections/%s/%s/issues/%d/comments", url.PathEscape(req.Username), url.PathEscape(req.Connection), req.Number)
	if err := c.trackerDo(http.MethodPost, path, "comment on tracker issue", body, out); err != nil {
		return nil, err
	}
	return out.Comment, nil
}

// ClaimTrackerIssue attempts to claim an issue for the calling run, via REST.
func (c *HTTPClient) ClaimTrackerIssue(req *pb.ClaimTrackerIssueRequest) (*pb.ClaimTrackerIssueResponse, error) {
	body, err := protojson.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	out := &pb.ClaimTrackerIssueResponse{}
	path := fmt.Sprintf("/v1/tracker/connections/%s/%s/issues/%d/claim", url.PathEscape(req.Username), url.PathEscape(req.Connection), req.Number)
	if err := c.trackerDo(http.MethodPost, path, "claim tracker issue", body, out); err != nil {
		return nil, err
	}
	return out, nil
}

// SetTrackerIssueLabels adds and/or removes labels on an issue, via REST.
func (c *HTTPClient) SetTrackerIssueLabels(req *pb.SetTrackerIssueLabelsRequest) (string, error) {
	body, err := protojson.Marshal(req)
	if err != nil {
		return "", fmt.Errorf("encode request: %w", err)
	}
	out := &pb.SetTrackerIssueLabelsResponse{}
	path := fmt.Sprintf("/v1/tracker/connections/%s/%s/issues/%d/labels", url.PathEscape(req.Username), url.PathEscape(req.Connection), req.Number)
	if err := c.trackerDo(http.MethodPost, path, "set tracker issue labels", body, out); err != nil {
		return "", err
	}
	return out.Message, nil
}

// CreateTrackerIssue files a follow-up issue on the connection's
// tracker, via REST (#2024).
func (c *HTTPClient) CreateTrackerIssue(req *pb.CreateTrackerIssueRequest) (*pb.TrackerIssue, error) {
	body, err := protojson.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	out := &pb.CreateTrackerIssueResponse{}
	path := fmt.Sprintf("/v1/tracker/connections/%s/%s/issues", url.PathEscape(req.Username), url.PathEscape(req.Connection))
	if err := c.trackerDo(http.MethodPost, path, "create tracker issue", body, out); err != nil {
		return nil, err
	}
	return out.Issue, nil
}

// --- AnonymousBoxService (#2197) ---------------------------------------

// anonCall is the shared shape of the five AnonymousBoxService calls: a
// protojson body in (nil for GET), a protojson message out, the daemon's
// {"error": …} surfaced verbatim, and a 404 reported as Unimplemented so a
// pre-#2197 daemon reads as "no such service" rather than "no such box".
func (c *HTTPClient) anonCall(method, path string, in proto.Message, out proto.Message, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	var body []byte
	if in != nil {
		var err error
		if body, err = protojson.Marshal(in); err != nil {
			return fmt.Errorf("marshal request: %w", err)
		}
	}
	resp, err := c.doRequest(ctx, method, path, body)
	if err != nil {
		return err
	}
	defer drainClose(resp)

	bodyBytes, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode == http.StatusNotFound {
		return status.Errorf(codes.Unimplemented, "server does not expose AnonymousBoxService (HTTP 404)")
	}
	if resp.StatusCode >= 400 {
		var errResp struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		if json.Unmarshal(bodyBytes, &errResp) == nil {
			if errResp.Error != "" {
				return fmt.Errorf("%s", errResp.Error)
			}
			if errResp.Message != "" {
				return fmt.Errorf("%s", errResp.Message)
			}
		}
		return fmt.Errorf("%s %s: status %d", method, path, resp.StatusCode)
	}
	if err := protojson.Unmarshal(bodyBytes, out); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	return nil
}

// EnsureAnonymousBox resolves or creates the anonymous VM for a key.
func (c *HTTPClient) EnsureAnonymousBox(req *pb.EnsureAnonymousBoxRequest) (*pb.EnsureAnonymousBoxResponse, error) {
	out := &pb.EnsureAnonymousBoxResponse{}
	if err := c.anonCall(http.MethodPost, "/v1/anon/boxes:ensure", req, out, 5*time.Minute); err != nil {
		return nil, fmt.Errorf("ensure anonymous box: %w", err)
	}
	return out, nil
}

// ClaimAnonymousBox binds an anonymous box to a tenant via its claim token.
func (c *HTTPClient) ClaimAnonymousBox(req *pb.ClaimAnonymousBoxRequest) (*pb.ClaimAnonymousBoxResponse, error) {
	out := &pb.ClaimAnonymousBoxResponse{}
	if err := c.anonCall(http.MethodPost, "/v1/anon/boxes:claim", req, out, 2*time.Minute); err != nil {
		return nil, fmt.Errorf("claim anonymous box: %w", err)
	}
	return out, nil
}

// GetAnonymousDoorConfig returns the door's state and fixed limits.
func (c *HTTPClient) GetAnonymousDoorConfig() (*pb.AnonymousDoorConfig, error) {
	out := &pb.AnonymousDoorConfig{}
	if err := c.anonCall(http.MethodGet, "/v1/anon/door", nil, out, 30*time.Second); err != nil {
		return nil, fmt.Errorf("get anonymous door config: %w", err)
	}
	return out, nil
}

// SetAnonymousDoorConfig flips the kill switch / edits bans.
func (c *HTTPClient) SetAnonymousDoorConfig(cfg *pb.AnonymousDoorConfig) (*pb.AnonymousDoorConfig, error) {
	out := &pb.AnonymousDoorConfig{}
	// body: "config" on the RPC — the wire body is the config message itself.
	if err := c.anonCall(http.MethodPut, "/v1/anon/door", cfg, out, 30*time.Second); err != nil {
		return nil, fmt.Errorf("set anonymous door config: %w", err)
	}
	return out, nil
}

// ListAnonymousBoxes lists every live anonymous box on the daemon.
func (c *HTTPClient) ListAnonymousBoxes() (*pb.ListAnonymousBoxesResponse, error) {
	out := &pb.ListAnonymousBoxesResponse{}
	if err := c.anonCall(http.MethodGet, "/v1/anon/boxes", nil, out, 30*time.Second); err != nil {
		return nil, fmt.Errorf("list anonymous boxes: %w", err)
	}
	return out, nil
}

// TraceEventsPath is the grpc-gateway path and query for req, shared with the
// MCP server's client so the two cannot drift: prompt, limit, offset and the
// after cursor as the after.* parameters the gateway maps onto the request.
func TraceEventsPath(req *pb.QueryTraceEventsRequest) string {
	q := url.Values{}
	if req.GetPromptId() != "" {
		q.Set("prompt_id", req.GetPromptId())
	}
	if req.GetLimit() != 0 {
		q.Set("limit", strconv.Itoa(int(req.GetLimit())))
	}
	if req.GetOffset() != 0 {
		q.Set("offset", strconv.Itoa(int(req.GetOffset())))
	}
	if a := req.GetAfter(); a != nil {
		q.Set("after.occurred_at", a.GetOccurredAt().AsTime().UTC().Format(time.RFC3339Nano))
		q.Set("after.event_id", a.GetEventId())
	}
	path := "/v1/traces/" + url.PathEscape(req.GetContainerName()) + "/sessions/" + url.PathEscape(req.GetSessionId()) + "/events"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	return path
}

// QueryTraceEvents reads one page of a session's agent task trace via HTTP
// (#4384). Follow next_after, or next_offset from an older daemon, for the
// rest.
func (c *HTTPClient) QueryTraceEvents(req *pb.QueryTraceEventsRequest) (*pb.QueryTraceEventsResponse, error) {
	path := TraceEventsPath(req)
	out := &pb.QueryTraceEventsResponse{}
	if err := c.guardrailPolicyCall(http.MethodGet, path, nil, out, "query trace events"); err != nil {
		return nil, err
	}
	return out, nil
}
