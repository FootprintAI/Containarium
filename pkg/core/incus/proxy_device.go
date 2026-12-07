package incus

import (
	"fmt"
	"reflect"

	"github.com/lxc/incus/v7/shared/api"
)

// ProxyDevice is a unix-socket proxy that makes a host socket reachable from
// inside one container: the container gets a listening socket at Listen, and
// every connection to it is forwarded by Incus (running as the daemon's root,
// outside the container) to the host socket at Connect. The container cannot
// change the device or reach any other host path through it.
type ProxyDevice struct {
	// Listen is the socket path created inside the container.
	Listen string
	// Connect is the host socket the connections are forwarded to.
	Connect string
}

// toMap is the Incus device config. The socket is world-writable inside the
// container (mode 0666, owned by root) on purpose: it exposes one stateless
// detection service to that container alone, and the box user and the
// agent's run user must both be able to open it.
func (p ProxyDevice) toMap() map[string]string {
	return map[string]string{
		"type":    "proxy",
		"listen":  "unix:" + p.Listen,
		"connect": "unix:" + p.Connect,
		"bind":    "container",
		"mode":    "0666",
		"uid":     "0",
		"gid":     "0",
	}
}

// setProxyDevice makes inst's instance-local device name equal to want and
// reports whether that changed anything. A device that differs is replaced
// whole, never merged, so a stale key cannot survive.
func setProxyDevice(inst *api.Instance, name string, want ProxyDevice) bool {
	m := want.toMap()
	if cur, ok := inst.Devices[name]; ok && reflect.DeepEqual(cur, m) {
		return false
	}
	if inst.Devices == nil {
		inst.Devices = map[string]map[string]string{}
	}
	inst.Devices[name] = m
	return true
}

// dropDevice removes the instance-local device name and reports whether it
// was there.
func dropDevice(inst *api.Instance, name string) bool {
	if _, ok := inst.Devices[name]; !ok {
		return false
	}
	delete(inst.Devices, name)
	return true
}

// EnsureProxyDevice makes sure containerName has an instance-local proxy
// device named name that forwards a socket inside it to a host socket
// (ProxyDevice). It is idempotent: an equal device is a no-op and issues no
// update, so a reconciler can call it every pass. It works on a running
// container: Incus hot-plugs proxy devices.
func (c *Client) EnsureProxyDevice(containerName, name string, want ProxyDevice) error {
	if name == "" || want.Listen == "" || want.Connect == "" {
		return fmt.Errorf("ensure proxy device on %s: a name, a listen path and a connect path are required", containerName)
	}
	inst, etag, err := c.server.GetInstance(containerName)
	if err != nil {
		return fmt.Errorf("failed to get container %s: %w", containerName, err)
	}
	if !setProxyDevice(inst, name, want) {
		return nil
	}
	return c.updateInstanceDevices(containerName, inst, etag, "ensure proxy device "+name)
}

// RemoveDevice removes the instance-local device name from containerName. A
// device that is not there is not an error.
func (c *Client) RemoveDevice(containerName, name string) error {
	inst, etag, err := c.server.GetInstance(containerName)
	if err != nil {
		return fmt.Errorf("failed to get container %s: %w", containerName, err)
	}
	if !dropDevice(inst, name) {
		return nil
	}
	return c.updateInstanceDevices(containerName, inst, etag, "remove device "+name)
}
