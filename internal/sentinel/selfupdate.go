package sentinel

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/footprintai/containarium/internal/releases"
	"github.com/footprintai/containarium/pkg/version"
)

// githubReleaseBaseURL is the root of the project's release downloads. A var,
// not a const, so a test can point it at a local server and count requests.
var githubReleaseBaseURL = "https://github.com/FootprintAI/Containarium/releases/download"

// latestReleaseTag resolves "latest" to a concrete tag through the GitHub
// API. A var so a test can stand in for the network call.
var latestReleaseTag = func(ctx context.Context) (string, error) {
	rel, _, err := releases.NewClient().Latest(ctx)
	if err != nil {
		return "", err
	}
	return rel.TagName, nil
}

const (
	// releaseBinaryName names the daemon artifact fetched from a GitHub
	// release. #1779 (design doc, Rollout Phase 1): containarium-* becomes
	// the client build in Phase 2, so from release N on, the self-update
	// chain must ask for containariumd-* instead. containarium-* keeps
	// shipping the same server build in parallel (#1782) so a host still
	// asking for the old name during the rollout window gets a working
	// daemon too — but the sentinel's own fetch always asks for the new one.
	releaseBinaryName = "containariumd-linux-amd64"
)

type fetchReleaseRequest struct {
	Tag string `json:"tag"`
	// AllowDowngrade permits a tag older than the running sentinel.
	AllowDowngrade bool `json:"allow_downgrade,omitempty"`
}

type fetchReleaseError struct {
	Error string `json:"error"`
}

// writeFetchReleaseError writes msg as a JSON error body. The message can
// quote a caller-supplied tag, so it is encoded, never spliced into a string.
func writeFetchReleaseError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(fetchReleaseError{Error: msg})
}

// fetchReleaseHandler returns an HTTP handler for POST /sentinel/fetch-release.
// It downloads the named release from GitHub, verifies SHA256SUMS.txt,
// smoke-tests the binary, atomically swaps it, and restarts the sentinel service.
// A tag older than the running version is refused with 409 unless the request
// sets allow_downgrade; that includes the tag "latest" resolved to.
func fetchReleaseHandler(binaryPath string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		var req fetchReleaseRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, `{"error":"invalid JSON body"}`, http.StatusBadRequest)
			return
		}
		tag := strings.TrimSpace(req.Tag)
		if tag == "" {
			http.Error(w, `{"error":"tag is required (e.g. \"v0.48.0\" or \"latest\")"}`, http.StatusBadRequest)
			return
		}

		ctx := r.Context()

		// Resolve "latest" → concrete tag via GitHub API.
		resolved := tag == "latest"
		if resolved {
			latest, err := latestReleaseTag(ctx)
			if err != nil {
				writeFetchReleaseError(w, http.StatusBadGateway, fmt.Sprintf("resolve latest tag: %v", err))
				return
			}
			tag = latest
		}

		// Normalise: ensure the "v" prefix that GitHub release URLs require.
		if !strings.HasPrefix(tag, "v") {
			tag = "v" + tag
		}

		if err := validateReleaseTag(tag); err != nil {
			// A tag the caller sent is the caller's error. A tag that
			// "latest" resolved to is not: the request was valid.
			status := http.StatusBadRequest
			if resolved {
				status = http.StatusBadGateway
			}
			log.Printf("[sentinel-selfupdate] refused upgrade request: %v", err)
			writeFetchReleaseError(w, status, err.Error())
			return
		}

		if err := releases.CheckDowngrade(version.GetVersion(), tag, req.AllowDowngrade); err != nil {
			log.Printf("[sentinel-selfupdate] refused upgrade request: %v", err)
			writeFetchReleaseError(w, http.StatusConflict, err.Error())
			return
		}

		log.Printf("[sentinel-selfupdate] operator requested upgrade to %s (from %s, allow_downgrade=%v)", tag, version.GetVersion(), req.AllowDowngrade)

		if err := fetchAndInstallRelease(ctx, tag, binaryPath); err != nil {
			log.Printf("[sentinel-selfupdate] upgrade to %s failed: %v", tag, err)
			writeFetchReleaseError(w, http.StatusInternalServerError, err.Error())
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"message": "binary swapped — containarium-sentinel restarting momentarily",
			"tag":     tag,
		})

		// Give the response a moment to flush before the restart kills us.
		go func() {
			time.Sleep(500 * time.Millisecond)
			log.Printf("[sentinel-selfupdate] restarting containarium-sentinel…")
			if err := exec.Command("systemctl", "restart", "containarium-sentinel").Run(); err != nil { // #nosec G204
				// Fallback: if systemctl fails (e.g. not running under systemd),
				// hard-exit so the service manager (if any) restarts the process.
				log.Printf("[sentinel-selfupdate] systemctl restart failed (%v); exiting for service-manager restart", err)
				os.Exit(0)
			}
		}()
	})
}

// errInvalidReleaseTag is what validateReleaseTag returns, wrapped with the
// quoted tag.
var errInvalidReleaseTag = releases.ErrInvalidTag

// validateReleaseTag rejects anything that is not a plain release tag; the
// daemon's own GitHub upgrade path applies the same check.
func validateReleaseTag(tag string) error { return releases.ValidateTag(tag) }

// fetchAndInstallRelease downloads the containarium-linux-amd64 binary for
// the given tag from GitHub Releases, verifies it against SHA256SUMS.txt,
// smoke-tests it with `version`, and atomically swaps the sentinel binary.
// Callers restart the sentinel service after this returns nil.
func fetchAndInstallRelease(ctx context.Context, tag, binaryPath string) error {
	// The tag becomes a path segment of the download URL, so it must not be
	// able to climb out of the project's release path.
	if err := validateReleaseTag(tag); err != nil {
		return err
	}
	base := githubReleaseBaseURL + "/" + tag
	binURL := base + "/" + releaseBinaryName
	sumsURL := base + "/SHA256SUMS.txt"

	// 1. Fetch expected hash from SHA256SUMS.txt.
	expectedHash, err := fetchExpectedHash(ctx, sumsURL, releaseBinaryName)
	if err != nil {
		return fmt.Errorf("fetch SHA256SUMS.txt for %s: %w", tag, err)
	}

	// 2. Download the binary to a temp path.
	tmpPath := binaryPath + ".new"
	if err := downloadReleaseBinary(ctx, binURL, tmpPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("download %s binary: %w", tag, err)
	}

	// 3. Verify checksum. checksumFile is defined in autoupdate.go (server pkg)
	// — here we inline the same logic to keep the sentinel package self-contained.
	actualHash, err := checksumFileSentinel(tmpPath)
	if err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("checksum new binary: %w", err)
	}
	if actualHash != expectedHash {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("checksum mismatch (got %.12s, want %.12s)", actualHash, expectedHash)
	}

	// 4. Make executable and smoke-test.
	if err := os.Chmod(tmpPath, 0755); err != nil { // #nosec G302 -- executable binary requires 0755
		_ = os.Remove(tmpPath)
		return fmt.Errorf("chmod new binary: %w", err)
	}
	smokeCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	out, smokeErr := exec.CommandContext(smokeCtx, tmpPath, "version").CombinedOutput() // #nosec G204 -- tmpPath derived from trusted binaryPath config
	cancel()
	if smokeErr != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("smoke test failed: %w; output: %s", smokeErr, strings.TrimSpace(string(out)))
	}

	// 5. Atomic swap: current → .old, new → current.
	oldPath := binaryPath + ".old"
	_ = os.Remove(oldPath)
	if err := os.Rename(binaryPath, oldPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("save old binary: %w", err)
	}
	if err := os.Rename(tmpPath, binaryPath); err != nil {
		_ = os.Rename(oldPath, binaryPath) // restore on failure
		return fmt.Errorf("install new binary: %w", err)
	}

	log.Printf("[sentinel-selfupdate] binary swapped to %s (sha256: %.12s…)", tag, actualHash)
	return nil
}

// fetchExpectedHash downloads SHA256SUMS.txt from url and returns the hash
// for the given filename.
func fetchExpectedHash(ctx context.Context, sumsURL, filename string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, sumsURL, nil)
	if err != nil {
		return "", err
	}
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("status %d from %s", resp.StatusCode, sumsURL)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	// SHA256SUMS.txt format: "<hash>  <filename>" (two spaces, GNU sha256sum style)
	for _, line := range strings.Split(string(body), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		name := strings.TrimPrefix(fields[1], "./")
		if name == filename {
			return fields[0], nil
		}
	}
	return "", fmt.Errorf("%q not found in SHA256SUMS.txt", filename)
}

// downloadReleaseBinary downloads the binary at url to dest.
func downloadReleaseBinary(ctx context.Context, url, dest string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 5 * time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d from %s", resp.StatusCode, url)
	}
	f, err := os.Create(dest) // #nosec G304 -- dest is binaryPath+".new", derived from trusted config
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if _, err := io.Copy(f, resp.Body); err != nil {
		return err
	}
	return f.Close()
}

// checksumFileSentinel computes the SHA-256 hex digest of path.
// Mirrors server.checksumFile; kept here so the sentinel package doesn't
// import the server package.
func checksumFileSentinel(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- path is binaryPath+".new"
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}
