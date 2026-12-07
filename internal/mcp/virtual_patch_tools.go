package mcp

import (
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"

	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/footprintai/containarium/internal/client"
	"github.com/footprintai/containarium/internal/wafpolicy"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// virtualPatchTools is the MCP side of virtual patches (#4105): thin wrappers
// over the client `containarium waf patch` dials, printing with the CLI's own
// printers so every result carries the same scope notice. The daemon requires
// the admin role for every one of them.
func virtualPatchTools() []Tool {
	object := func(required []string, props map[string]interface{}) map[string]interface{} {
		schema := map[string]interface{}{"type": "object", "properties": props, "additionalProperties": false}
		if len(required) > 0 {
			schema["required"] = required
		}
		return schema
	}
	typed := func(kind, description string) map[string]interface{} {
		return map[string]interface{}{"type": kind, "description": description}
	}
	byID := object([]string{"id"}, map[string]interface{}{"id": typed("string", "Virtual patch id.")})
	tools := []Tool{
		{
			Name: "create_virtual_patch",
			Description: "Create a virtual patch: a temporary ingress WAF rule blocking the exploit of the " +
				"CVE of one pentest finding on one route hostname. Rules come from a catalog reviewed in " +
				"the Containarium repository; a CVE with no entry has no virtual patch. Refused, with the " +
				"reason, when the host does not run the ingress WAF, the route is TLS passthrough or gRPC, " +
				"the host is exempt from the tenant's ingress WAF, or it does not route to the finding's " +
				"container. Adding a patch for the same host and CVE replaces the earlier one. On a host " +
				"whose enforce switch is not armed it only records matches (DETECTING). Admin-only. " +
				"Mirrors `containarium waf patch add`.\n\n" + wafpolicy.PatchScopeNotice,
			InputSchema: object([]string{"finding_id", "host"}, map[string]interface{}{
				"finding_id": typed("integer", "Id of the pentest finding."),
				"host":       typed("string", "Route hostname to patch."),
				"expires": typed("string", "Lifetime, whole days (14d) or a duration (36h); "+
					"default 14d, at most 90d."),
				"keep_until_expiry": typed("boolean", "Do not release the patch early when package scans "+
					"confirm the fix (default false)."),
			}),
			Handler: handleCreateVirtualPatch,
		},
		{
			Name: "list_virtual_patches",
			Description: "List virtual patches, their state and what they do not cover. Admin-only. " +
				"Mirrors `containarium waf patch list`.",
			InputSchema: object(nil, map[string]interface{}{
				"tenant":           typed("string", "Only this tenant's patches."),
				"include_inactive": typed("boolean", "Also list expired, released and removed patches."),
			}),
			Handler: handleListVirtualPatches,
		},
		{
			Name: "get_virtual_patch",
			Description: "Show one virtual patch, its state and what it does not cover. Admin-only. " +
				"Mirrors `containarium waf patch get`.",
			InputSchema: byID,
			Handler:     handleGetVirtualPatch,
		},
		{
			Name: "remove_virtual_patch",
			Description: "Stop enforcing a virtual patch (the record is kept as REMOVED). The exploit is " +
				"no longer blocked. Admin-only. Mirrors `containarium waf patch rm`.",
			InputSchema: byID,
			Handler:     handleRemoveVirtualPatch,
		},
	}
	for i := range tools {
		tools[i].Handler = refuseUnknownArgs(tools[i].InputSchema, tools[i].Handler)
	}
	return tools
}

// refuseUnknownArgs refuses an argument name the schema does not declare, as
// the CLI refuses an unknown flag: ignored, a misspelled "expires" would
// silently take the default.
func refuseUnknownArgs(schema map[string]interface{}, next ToolHandler) ToolHandler {
	props, _ := schema["properties"].(map[string]interface{})
	return func(c API, args map[string]interface{}) (string, error) {
		for _, name := range slices.Sorted(maps.Keys(args)) {
			if _, ok := props[name]; !ok {
				return "", fmt.Errorf("unknown argument %q", name)
			}
		}
		return next(c, args)
	}
}

// optionalArg reads an argument that may be omitted. A wrongly typed value is an
// error: read as omitted it would silently take the default.
func optionalArg[T any](args map[string]interface{}, key, want string) (T, error) {
	var zero T
	raw, ok := args[key]
	if !ok || raw == nil {
		return zero, nil
	}
	v, ok := raw.(T)
	if !ok {
		return zero, fmt.Errorf("%s must be %s", key, want)
	}
	return v, nil
}

func requiredStringArg(args map[string]interface{}, key string) (string, error) {
	v, err := optionalArg[string](args, key, "a string")
	if err == nil && v == "" {
		err = fmt.Errorf("%s is required", key)
	}
	return v, err
}

// findingIDArg accepts only a whole positive number below 2^53, where a JSON
// number is exact, so no rounded or truncated value names a different finding.
func findingIDArg(args map[string]interface{}) (int64, error) {
	const maxExact = 1 << 53
	f, ok := args["finding_id"].(float64)
	if !ok || f != math.Trunc(f) || f < 1 || f >= maxExact {
		return 0, fmt.Errorf("finding_id is required: the whole, positive id of a pentest finding")
	}
	return int64(f), nil
}

func createVirtualPatchRequest(args map[string]interface{}) (*pb.CreateVirtualPatchRequest, error) {
	finding, err := findingIDArg(args)
	if err != nil {
		return nil, err
	}
	host, err := requiredStringArg(args, "host")
	if err != nil {
		return nil, err
	}
	expires, err := optionalArg[string](args, "expires", "a string like 14d or 36h")
	if err != nil {
		return nil, err
	}
	ttl, err := wafpolicy.ParsePatchLifetime(expires)
	if err != nil {
		return nil, err
	}
	keep, err := optionalArg[bool](args, "keep_until_expiry", "true or false")
	if err != nil {
		return nil, err
	}
	req := &pb.CreateVirtualPatchRequest{FindingId: finding, Host: host, KeepUntilExpiry: keep}
	if ttl > 0 {
		req.Ttl = durationpb.New(ttl)
	}
	return req, nil
}

func virtualPatchAPI(c API) (wafpolicy.VirtualPatchAPI, error) {
	api, ok := c.(wafpolicy.VirtualPatchAPI)
	if !ok {
		return nil, fmt.Errorf("virtual patch API unavailable")
	}
	return api, nil
}

func printedVirtualPatch(p *pb.VirtualPatch) (string, error) {
	var b strings.Builder
	err := wafpolicy.PrintPatch(&b, p)
	return b.String(), err
}

func handleCreateVirtualPatch(c API, args map[string]interface{}) (string, error) {
	req, err := createVirtualPatchRequest(args)
	if err != nil {
		return "", err
	}
	api, err := virtualPatchAPI(c)
	if err != nil {
		return "", err
	}
	resp, err := api.CreateVirtualPatch(req)
	if err != nil {
		return "", fmt.Errorf("add virtual patch: %w", err)
	}
	return printedVirtualPatch(resp.GetPatch())
}

func handleListVirtualPatches(c API, args map[string]interface{}) (string, error) {
	tenant, err := optionalArg[string](args, "tenant", "a string")
	if err != nil {
		return "", err
	}
	all, err := optionalArg[bool](args, "include_inactive", "true or false")
	if err != nil {
		return "", err
	}
	api, err := virtualPatchAPI(c)
	if err != nil {
		return "", err
	}
	resp, err := api.ListVirtualPatches(&pb.ListVirtualPatchesRequest{Tenant: tenant, IncludeInactive: all})
	if err != nil {
		return "", fmt.Errorf("list virtual patches: %w", err)
	}
	var b strings.Builder
	err = wafpolicy.PrintPatches(&b, resp.GetPatches())
	return b.String(), err
}

func handleGetVirtualPatch(c API, args map[string]interface{}) (string, error) {
	id, err := requiredStringArg(args, "id")
	if err != nil {
		return "", err
	}
	api, err := virtualPatchAPI(c)
	if err != nil {
		return "", err
	}
	resp, err := api.GetVirtualPatch(&pb.GetVirtualPatchRequest{Id: id})
	if err != nil {
		return "", fmt.Errorf("get virtual patch: %w", err)
	}
	return printedVirtualPatch(resp.GetPatch())
}

func handleRemoveVirtualPatch(c API, args map[string]interface{}) (string, error) {
	id, err := requiredStringArg(args, "id")
	if err != nil {
		return "", err
	}
	api, err := virtualPatchAPI(c)
	if err != nil {
		return "", err
	}
	resp, err := api.DeleteVirtualPatch(&pb.DeleteVirtualPatchRequest{Id: id})
	if err != nil {
		return "", fmt.Errorf("remove virtual patch: %w", err)
	}
	return printedVirtualPatch(resp.GetPatch())
}

// ---------- the CLI's client, over this client's transport ----------

var _ wafpolicy.VirtualPatchAPI = (*Client)(nil)

// newVirtualPatchAPI builds the CLI's typed client from this MCP client's
// transport, base URL and current token. A variable so a test can fake it.
var newVirtualPatchAPI = func(c *Client) (client.VirtualPatchClient, error) {
	if c.tlsConfigErr != nil {
		return nil, fmt.Errorf("MCP client refuses to send request: %w", c.tlsConfigErr)
	}
	token, err := c.readToken()
	if err != nil {
		return nil, fmt.Errorf("authenticate: %w", err)
	}
	return client.NewHTTPClient(c.baseURL, token, client.WithHTTPClient(c.httpClient))
}

func (c *Client) CreateVirtualPatch(req *pb.CreateVirtualPatchRequest) (*pb.CreateVirtualPatchResponse, error) {
	api, err := newVirtualPatchAPI(c)
	if err != nil {
		return nil, err
	}
	defer func() { _ = api.Close() }()
	return api.CreateVirtualPatch(req)
}

func (c *Client) ListVirtualPatches(req *pb.ListVirtualPatchesRequest) (*pb.ListVirtualPatchesResponse, error) {
	api, err := newVirtualPatchAPI(c)
	if err != nil {
		return nil, err
	}
	defer func() { _ = api.Close() }()
	return api.ListVirtualPatches(req)
}

func (c *Client) GetVirtualPatch(req *pb.GetVirtualPatchRequest) (*pb.GetVirtualPatchResponse, error) {
	api, err := newVirtualPatchAPI(c)
	if err != nil {
		return nil, err
	}
	defer func() { _ = api.Close() }()
	return api.GetVirtualPatch(req)
}

func (c *Client) DeleteVirtualPatch(req *pb.DeleteVirtualPatchRequest) (*pb.DeleteVirtualPatchResponse, error) {
	api, err := newVirtualPatchAPI(c)
	if err != nil {
		return nil, err
	}
	defer func() { _ = api.Close() }()
	return api.DeleteVirtualPatch(req)
}
