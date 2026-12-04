//go:build embed_bpf

package netbpf

import (
	"bytes"
	"testing"
)

// In a -tags embed_bpf build all three compiled objects are baked in and are
// ELF files. The release pipeline builds this way after `make build-bpf`, so
// this is what proves the openwatch object actually ships (#3914).
func TestEmbeddedObjects_AllThreePresentAndELF(t *testing.T) {
	for name, obj := range map[string][]byte{
		"netpolicy": EmbeddedObject(),
		"execwatch": EmbeddedExecObject(),
		"openwatch": EmbeddedOpenObject(),
	} {
		if len(obj) == 0 {
			t.Errorf("%s: no embedded object in an embed_bpf build", name)
			continue
		}
		if !bytes.HasPrefix(obj, []byte("\x7fELF")) {
			t.Errorf("%s: embedded object is not an ELF file", name)
		}
	}
}
