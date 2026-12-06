package sentinel

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// DefaultCordonStorePath is where the cordon set is persisted (#3508), next to
// the dynamic tunnel-token store, so a sentinel restart does not silently
// reopen the window a cordon closed.
const DefaultCordonStorePath = "/etc/containarium/backend-cordons.json"

// LoadCordonStore reads the persisted cordon set (backend id to reason). A
// missing or empty file is an empty set, not an error.
func LoadCordonStore(path string) (map[string]string, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- fixed, operator-controlled path
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read cordon store %s: %w", path, err)
	}
	if len(b) == 0 {
		return nil, nil
	}
	var out map[string]string
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("parse cordon store %s: %w", path, err)
	}
	return out, nil
}

// SaveCordonStore writes the cordon set atomically (temp file, then rename),
// 0600, like the tunnel-token store.
func SaveCordonStore(path string, cordons map[string]string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create cordon store dir %s: %w", dir, err)
	}
	b, err := json.Marshal(cordons)
	if err != nil {
		return fmt.Errorf("marshal cordon store: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".backend-cordons-*.json.tmp")
	if err != nil {
		return fmt.Errorf("create temp cordon store: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }() // no-op once renamed
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp cordon store: %w", err)
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp cordon store: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp cordon store: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename cordon store into place: %w", err)
	}
	return nil
}
