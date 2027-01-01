package cmd

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/footprintai/containarium/pkg/core/incus"
)

func TestWaitForContainerReady_TimeoutIncludesLastReadError(t *testing.T) {
	readErr := errors.New("peer backend unavailable (503)")
	_, err := waitForContainerReady(func(string) (*incus.ContainerInfo, error) {
		return nil, readErr
	}, "alice", -time.Second)
	if err == nil {
		t.Fatal("expected timeout error, got nil")
	}
	if !strings.Contains(err.Error(), readErr.Error()) {
		t.Fatalf("timeout error %q does not include last read error %q", err.Error(), readErr.Error())
	}
	if !errors.Is(err, readErr) {
		t.Fatalf("timeout error does not wrap last read error: %v", err)
	}
}
