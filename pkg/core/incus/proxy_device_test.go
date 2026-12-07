package incus

import (
	"reflect"
	"testing"

	"github.com/lxc/incus/v7/shared/api"
)

func TestProxyDeviceMap(t *testing.T) {
	got := ProxyDevice{Listen: "/var/lib/x/engine.sock", Connect: "/run/engines/t1.sock"}.toMap()
	want := map[string]string{
		"type": "proxy", "listen": "unix:/var/lib/x/engine.sock", "connect": "unix:/run/engines/t1.sock",
		"bind": "container", "mode": "0666", "uid": "0", "gid": "0",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("toMap = %v, want %v", got, want)
	}
}

func TestSetProxyDevice(t *testing.T) {
	want := ProxyDevice{Listen: "/a.sock", Connect: "/b.sock"}
	t.Run("adds when absent", func(t *testing.T) {
		inst := &api.Instance{}
		if !setProxyDevice(inst, "eng", want) {
			t.Fatal("reported no change for a new device")
		}
		if !reflect.DeepEqual(inst.Devices["eng"], want.toMap()) {
			t.Fatalf("device = %v", inst.Devices["eng"])
		}
	})
	t.Run("equal device is a no-op", func(t *testing.T) {
		inst := &api.Instance{Devices: map[string]map[string]string{"eng": want.toMap()}}
		if setProxyDevice(inst, "eng", want) {
			t.Fatal("reported a change for an equal device")
		}
	})
	t.Run("a drifted device is replaced, not merged", func(t *testing.T) {
		drift := want.toMap()
		drift["connect"] = "unix:/other.sock"
		drift["extra"] = "kept?"
		inst := &api.Instance{Devices: map[string]map[string]string{"eng": drift}}
		if !setProxyDevice(inst, "eng", want) {
			t.Fatal("reported no change for a drifted device")
		}
		if !reflect.DeepEqual(inst.Devices["eng"], want.toMap()) {
			t.Fatalf("device = %v, want exactly %v", inst.Devices["eng"], want.toMap())
		}
	})
}

func TestDropDevice(t *testing.T) {
	inst := &api.Instance{Devices: map[string]map[string]string{"eng": {"type": "proxy"}, "eth0": {"type": "nic"}}}
	if !dropDevice(inst, "eng") {
		t.Fatal("reported no change removing a present device")
	}
	if _, ok := inst.Devices["eng"]; ok || inst.Devices["eth0"] == nil {
		t.Fatalf("devices after drop: %v", inst.Devices)
	}
	if dropDevice(inst, "eng") {
		t.Fatal("reported a change removing an absent device")
	}
	if dropDevice(&api.Instance{}, "eng") {
		t.Fatal("reported a change on an instance with no devices")
	}
}
