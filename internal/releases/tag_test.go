package releases

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

var malformedTags = []string{
	"", "v1", "v1.2", "0.48.0", "main", "latest", "vv1.0.0",
	"v0.48.0/x", "v0.48.0/..", "../v1.0.0", "v1.0.0?x=1", "v1.0.0#f",
	"v1.0.0%2f..", "v1.0.0 ", " v1.0.0", "v1.0.0\n", "v1.0.0+build",
	"v01.0.0", "v1.0.0-01", "v1.0.0-a..b",
	"v1.0.0-" + strings.Repeat("a", 64),
}

// A malformed tag is refused before a request is made for it.
func TestFetchSHA256_MalformedTagMakesNoRequest(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("abc  containariumd-linux-amd64\n"))
	}))
	defer srv.Close()
	orig := GitHubReleaseBaseURL
	GitHubReleaseBaseURL = srv.URL
	t.Cleanup(func() { GitHubReleaseBaseURL = orig })

	for _, tag := range malformedTags {
		if _, err := FetchSHA256(context.Background(), tag, "containariumd-linux-amd64"); err == nil {
			t.Errorf("FetchSHA256(%q) succeeded, want a refusal", tag)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("%d request(s) made for malformed tags, want 0", n)
	}
}

func TestValidateTag(t *testing.T) {
	for _, tag := range []string{"v0.48.0", "v1.2.3", "v10.20.30-rc.1", "v0.1.0-beta", "v0.118.0-rc1"} {
		if err := ValidateTag(tag); err != nil {
			t.Errorf("ValidateTag(%q) = %v, want nil", tag, err)
		}
	}
	for _, tag := range malformedTags {
		if err := ValidateTag(tag); !errors.Is(err, ErrInvalidTag) {
			t.Errorf("ValidateTag(%q) = %v, want ErrInvalidTag", tag, err)
		}
	}
}
