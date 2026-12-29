package client

// `containarium app` over the REST API (#4747): the AppService routes, with
// the request and response messages generated from app.proto. The method set
// matches GRPCClient's, so the CLI picks a transport once.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/footprintai/containarium/internal/limitio"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

const (
	appCallTimeout      = 30 * time.Second
	appDeployTimeout    = 10 * time.Minute // as GRPCClient.DeployApp: the build can take time
	appLifecycleTimeout = 2 * time.Minute
)

func appPath(username, appName string) string {
	return "/v1/apps/" + url.PathEscape(username) + "/" + url.PathEscape(appName)
}

// appCall sends in (nil for a bodyless request) and decodes the answer into out.
func (c *HTTPClient) appCall(timeout time.Duration, method, path string, in, out proto.Message, op string) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	var body []byte
	if in != nil {
		var err error
		if body, err = protojson.Marshal(in); err != nil {
			return fmt.Errorf("%s: marshal request: %w", op, err)
		}
	}
	resp, err := c.doRequest(ctx, method, path, body)
	if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	defer drainClose(resp)
	respBody, err := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if err != nil {
		return fmt.Errorf("%s: read response: %w", op, err)
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("%s: %w", op, httpError(respBody, resp.StatusCode, "request failed"))
	}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(respBody, out); err != nil {
		return fmt.Errorf("%s: decode response: %w", op, err)
	}
	return nil
}

// DeployApp deploys an application via HTTP.
func (c *HTTPClient) DeployApp(username, appName string, sourceTarball []byte, port int32, envVars map[string]string, subdomain string) (*pb.App, *pb.DetectedLanguage, error) {
	out := &pb.DeployAppResponse{}
	err := c.appCall(appDeployTimeout, http.MethodPost, "/v1/apps", &pb.DeployAppRequest{
		Username:      username,
		AppName:       appName,
		SourceTarball: sourceTarball,
		Port:          port,
		EnvVars:       envVars,
		Subdomain:     subdomain,
	}, out, "failed to deploy app")
	if err != nil {
		return nil, nil, err
	}
	return out.App, out.DetectedLanguage, nil
}

// ListApps lists applications via HTTP.
func (c *HTTPClient) ListApps(username string, stateFilter pb.AppState) ([]*pb.App, int32, error) {
	q := url.Values{}
	if username != "" {
		q.Set("username", username)
	}
	if stateFilter != pb.AppState_APP_STATE_UNSPECIFIED {
		q.Set("state_filter", stateFilter.String())
	}
	path := "/v1/apps"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	out := &pb.ListAppsResponse{}
	if err := c.appCall(appCallTimeout, http.MethodGet, path, nil, out, "failed to list apps"); err != nil {
		return nil, 0, err
	}
	return out.Apps, out.TotalCount, nil
}

// GetApp gets application details via HTTP.
func (c *HTTPClient) GetApp(username, appName string) (*pb.App, error) {
	out := &pb.GetAppResponse{}
	if err := c.appCall(appCallTimeout, http.MethodGet, appPath(username, appName), nil, out, "failed to get app"); err != nil {
		return nil, err
	}
	return out.App, nil
}

// StopApp stops an application via HTTP.
func (c *HTTPClient) StopApp(username, appName string) (*pb.App, error) {
	out := &pb.StopAppResponse{}
	if err := c.appCall(appLifecycleTimeout, http.MethodPost, appPath(username, appName)+"/stop",
		&pb.StopAppRequest{Username: username, AppName: appName}, out, "failed to stop app"); err != nil {
		return nil, err
	}
	return out.App, nil
}

// StartApp starts a stopped application via HTTP.
func (c *HTTPClient) StartApp(username, appName string) (*pb.App, error) {
	out := &pb.StartAppResponse{}
	if err := c.appCall(appLifecycleTimeout, http.MethodPost, appPath(username, appName)+"/start",
		&pb.StartAppRequest{Username: username, AppName: appName}, out, "failed to start app"); err != nil {
		return nil, err
	}
	return out.App, nil
}

// RestartApp restarts an application via HTTP.
func (c *HTTPClient) RestartApp(username, appName string) (*pb.App, error) {
	out := &pb.RestartAppResponse{}
	if err := c.appCall(appLifecycleTimeout, http.MethodPost, appPath(username, appName)+"/restart",
		&pb.RestartAppRequest{Username: username, AppName: appName}, out, "failed to restart app"); err != nil {
		return nil, err
	}
	return out.App, nil
}

// DeleteApp deletes an application via HTTP.
func (c *HTTPClient) DeleteApp(username, appName string, removeData bool) error {
	path := appPath(username, appName)
	if removeData {
		path += "?remove_data=" + strconv.FormatBool(removeData)
	}
	return c.appCall(appLifecycleTimeout, http.MethodDelete, path, nil, &pb.DeleteAppResponse{}, "failed to delete app")
}

// appLogsChunk is one message of the gateway's server-stream encoding: a
// response under "result", or a status under "error".
type appLogsChunk struct {
	Result json.RawMessage `json:"result"`
	Error  json.RawMessage `json:"error"`
}

// GetAppLogs gets application logs via HTTP.
func (c *HTTPClient) GetAppLogs(username, appName string, tailLines int32) ([]string, error) {
	const op = "failed to get logs"
	ctx, cancel := context.WithTimeout(context.Background(), appCallTimeout)
	defer cancel()

	path := appPath(username, appName) + "/logs?tail_lines=" + strconv.FormatInt(int64(tailLines), 10)
	resp, err := c.doRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	defer drainClose(resp)
	body, err := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if err != nil {
		return nil, fmt.Errorf("%s: read response: %w", op, err)
	}

	var lines []string
	dec := json.NewDecoder(bytes.NewReader(body))
	for {
		var chunk appLogsChunk
		if err := dec.Decode(&chunk); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			// Not a stream: an error from in front of the gateway.
			if resp.StatusCode >= 400 {
				return nil, fmt.Errorf("%s: %w", op, httpError(body, resp.StatusCode, "request failed"))
			}
			return nil, fmt.Errorf("%s: decode response: %w", op, err)
		}
		if streamErr := typedStatusError(chunk.Error); streamErr != nil {
			return nil, fmt.Errorf("%s: %s", op, status.Convert(streamErr).Message())
		}
		if len(chunk.Result) == 0 {
			continue
		}
		out := &pb.GetAppLogsResponse{}
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(chunk.Result, out); err != nil {
			return nil, fmt.Errorf("%s: decode response: %w", op, err)
		}
		lines = append(lines, out.LogLines...)
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("%s: %w", op, httpError(body, resp.StatusCode, "request failed"))
	}
	return lines, nil
}
