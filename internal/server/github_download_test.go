package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A download that takes much longer than the idle limit succeeds as long as
// data keeps coming (#4797).
func TestDownloadWithIdleTimeout_SlowButMoving(t *testing.T) {
	const idle, chunks = 500 * time.Millisecond, 15
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for range chunks {
			_, _ = w.Write([]byte("x"))
			w.(http.Flusher).Flush()
			time.Sleep(idle / 10)
		}
	}))
	defer srv.Close()

	dest := filepath.Join(t.TempDir(), "bin")
	start := time.Now()
	if err := downloadWithIdleTimeout(context.Background(), srv.URL, dest, idle); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took <= idle {
		t.Fatalf("the download took %v, not longer than the idle limit %v: the test proves nothing", took, idle)
	}
	if got, err := os.ReadFile(dest); err != nil || string(got) != strings.Repeat("x", chunks) {
		t.Fatalf("file = %q, %v", got, err)
	}
}

func TestDownloadWithIdleTimeout_Stalled(t *testing.T) {
	for name, sendsFirst := range map[string]bool{"before the response": false, "during the body": true} {
		t.Run(name, func(t *testing.T) {
			release := make(chan struct{})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if sendsFirst {
					_, _ = w.Write([]byte("x"))
					w.(http.Flusher).Flush()
				}
				<-release
			}))
			defer srv.Close()
			defer close(release)

			err := downloadWithIdleTimeout(context.Background(), srv.URL, filepath.Join(t.TempDir(), "bin"), 100*time.Millisecond)
			if err == nil || !strings.Contains(err.Error(), "no data received for 100ms") {
				t.Fatalf("err = %v, want that no data was received", err)
			}
		})
	}
}
