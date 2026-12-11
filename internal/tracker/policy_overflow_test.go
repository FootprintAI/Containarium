package tracker

import (
	"math"
	"testing"
	"time"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func TestPolicyFromProto_RunTimeoutOverflow(t *testing.T) {
	maxSecs := int64(math.MaxInt64 / int64(time.Second))
	tests := []struct {
		name string
		secs int64
		want time.Duration
	}{
		{"unset keeps the default", 0, DefaultRunTimeout},
		{"in range", 90, 90 * time.Second},
		{"largest exact", maxSecs, time.Duration(maxSecs) * time.Second},
		{"one past would wrap", maxSecs + 1, time.Duration(math.MaxInt64)},
		{"MaxInt64", math.MaxInt64, time.Duration(math.MaxInt64)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := PolicyFromProto(&pb.TrackerPolicy{RunTimeoutSeconds: tt.secs}).RunTimeout
			if got != tt.want {
				t.Fatalf("RunTimeout for %d secs = %v, want %v", tt.secs, got, tt.want)
			}
		})
	}
}
