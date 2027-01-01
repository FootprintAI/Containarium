package client

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/limitio"
)

type errBodyReader struct{ err error }

func (e errBodyReader) Read([]byte) (int, error) { return 0, e.err }
func (e errBodyReader) Close() error             { return nil }

func TestParseResponse_PreservesStatusWhenErrorBodyReadFails(t *testing.T) {
	t.Run("io error on 503 body", func(t *testing.T) {
		readErr := io.ErrUnexpectedEOF
		resp := &http.Response{
			StatusCode: http.StatusServiceUnavailable,
			Body:       errBodyReader{err: readErr},
		}
		_, err := parseResponse[containerResponse](resp)
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		var se *StatusError
		if !errors.As(err, &se) {
			t.Fatalf("expected *StatusError, got %T (%v)", err, err)
		}
		if se.Status != http.StatusServiceUnavailable {
			t.Errorf("Status = %d, want %d", se.Status, http.StatusServiceUnavailable)
		}
		if !errors.Is(err, readErr) {
			t.Errorf("expected error to wrap %v, got %v", readErr, err)
		}
	})

	t.Run("oversized 503 body", func(t *testing.T) {
		big := strings.Repeat("x", int(limitio.MaxHTTPResponseBytes)+1)
		resp := &http.Response{
			StatusCode: http.StatusServiceUnavailable,
			Body:       io.NopCloser(strings.NewReader(big)),
		}
		_, err := parseResponse[containerResponse](resp)
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		var se *StatusError
		if !errors.As(err, &se) {
			t.Fatalf("expected *StatusError, got %T (%v)", err, err)
		}
		if se.Status != http.StatusServiceUnavailable {
			t.Errorf("Status = %d, want %d", se.Status, http.StatusServiceUnavailable)
		}
		if !errors.Is(err, limitio.ErrTooLarge) {
			t.Errorf("expected error to wrap limitio.ErrTooLarge, got %v", err)
		}
	})
}
