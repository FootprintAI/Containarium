package mcp

import (
	"encoding/json"
	"fmt"
	"net/url"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/footprintai/containarium/internal/filepolicy"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

const filePolicyPath = "/v1/security/file-policy"

// filePolicyTools (#4006, design #4002): get / set over the file-policy REST
// routes that `containarium security file-policy get|set|clear` calls. Thin
// wrappers: the requests are built by internal/filepolicy, the same functions
// the CLI uses, so the two cannot drift. The mode and operations are validated
// to proto enums here, never sent as free text. Clearing an override is
// `clear_override` on set, as for the process policy.
func filePolicyTools() []Tool {
	return []Tool{
		{
			Name: "security_file_policy_get",
			Description: "Show a box's file policy: which paths it may not open or execute, and which " +
				"programs are excepted. Returns the stored policy and the effective policy after " +
				"override -> backend default -> built-in {LOG_ONLY, no entries}. Without `container` " +
				"reads the backend default; with `container` reads that container's override. " +
				"Read-only. Mirrors `containarium security file-policy get`.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"container": map[string]interface{}{
						"type":        "string",
						"description": "Container whose override to read; omit for the backend default.",
					},
				},
			},
			Handler: handleSecurityFilePolicyGet,
		},
		{
			Name: "security_file_policy_set",
			Description: "Set which paths a box may not open or execute. Replaces the policy at that " +
				"level wholesale: name ALL entries. Without `container` this writes the backend " +
				"default; with `container` an override for that box (`clear_override` removes it). " +
				"`mode` is log-only (record matches) or enforce (refuse them); refusal ALSO needs the " +
				"daemon switch CONTAINARIUM_FILE_POLICY_ENFORCE=1, so enforce on its own only records. " +
				"Each entry is OP:PATH or OP:PATH=EXE,EXE where OP is open or exec and the programs " +
				"after = may touch the path anyway (matched by the program's inode). An unset mode " +
				"never enforces. Admin-only. Mirrors `containarium security file-policy set|clear`.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"mode": map[string]interface{}{
						"type":        "string",
						"enum":        []string{"log-only", "enforce"},
						"description": "log-only records matches; enforce refuses them (also needs the daemon switch). Omit to inherit.",
					},
					"entries": map[string]interface{}{
						"type":        "array",
						"items":       map[string]interface{}{"type": "string"},
						"description": "Entries as OP:PATH or OP:PATH=EXE,EXE, e.g. open:/home/dev/.ssh/id_ed25519=/usr/bin/ssh",
					},
					"container": map[string]interface{}{
						"type":        "string",
						"description": "Write this container's override instead of the backend default.",
					},
					"clear_override": map[string]interface{}{
						"type":        "boolean",
						"description": "Remove the container's override (requires container; give no mode or entries).",
					},
					"exec_allow": map[string]interface{}{
						"type":  "array",
						"items": map[string]interface{}{"type": "string"},
						"description": "PATH or PATH=SHA256 (requires container). The box may run only these programs, " +
							"their ELF loader and libraries, each pinned by content; a copy of one is refused.",
					},
				},
			},
			Handler: handleSecurityFilePolicySet,
		},
	}
}

// filePolicySetInput is the typed shape of security_file_policy_set's arguments,
// decoded once at the JSON-RPC boundary. It is filepolicy.SetInput with JSON tags.
type filePolicySetInput struct {
	Mode          string   `json:"mode"`
	Entries       []string `json:"entries"`
	Container     string   `json:"container"`
	ClearOverride bool     `json:"clear_override"`
	ExecAllow     []string `json:"exec_allow"`
}

func handleSecurityFilePolicyGet(client API, args map[string]interface{}) (string, error) {
	resp, err := client.GetFilePolicy(getStringArg(args, "container", ""))
	if err != nil {
		return "", fmt.Errorf("get file policy: %w", err)
	}
	return marshalProto(resp)
}

func handleSecurityFilePolicySet(client API, args map[string]interface{}) (string, error) {
	raw, err := json.Marshal(args)
	if err != nil {
		return "", fmt.Errorf("invalid arguments: %w", err)
	}
	var in filePolicySetInput
	if err := json.Unmarshal(raw, &in); err != nil {
		return "", fmt.Errorf("invalid arguments: %w", err)
	}
	req, err := filepolicy.BuildSetRequest(filepolicy.SetInput(in))
	if err != nil {
		return "", err
	}
	resp, err := client.SetFilePolicy(req)
	if err != nil {
		return "", fmt.Errorf("set file policy: %w", err)
	}
	return marshalProto(resp)
}

func (c *Client) filePolicyRoundTrip(method, path string, req, out proto.Message) error {
	var body interface{}
	if req != nil {
		b, err := protojson.Marshal(req)
		if err != nil {
			return fmt.Errorf("failed to marshal request: %w", err)
		}
		body = b // []byte is passed through as already-encoded JSON
	}
	respBody, err := c.doRequest(method, path, body)
	if err != nil {
		return err
	}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(respBody, out); err != nil {
		return fmt.Errorf("failed to unmarshal response: %w", err)
	}
	return nil
}

// GetFilePolicy reads GET /v1/security/file-policy[?container=].
func (c *Client) GetFilePolicy(container string) (*pb.GetFilePolicyResponse, error) {
	path := filePolicyPath
	if container != "" {
		path += "?" + url.Values{"container": {container}}.Encode()
	}
	out := &pb.GetFilePolicyResponse{}
	if err := c.filePolicyRoundTrip("GET", path, nil, out); err != nil {
		return nil, err
	}
	return out, nil
}

// SetFilePolicy writes PUT /v1/security/file-policy.
func (c *Client) SetFilePolicy(req *pb.SetFilePolicyRequest) (*pb.SetFilePolicyResponse, error) {
	out := &pb.SetFilePolicyResponse{}
	if err := c.filePolicyRoundTrip("PUT", filePolicyPath, req, out); err != nil {
		return nil, err
	}
	return out, nil
}
