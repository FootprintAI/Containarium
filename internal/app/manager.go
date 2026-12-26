package app

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/footprintai/containarium/internal/app/buildpack"
	"github.com/footprintai/containarium/pkg/core/container"
	"github.com/footprintai/containarium/pkg/core/incus"
	v1 "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// finalSaveTimeout bounds each store access that records how a deploy ended,
// which no longer has its caller's deadline. DeployApp holds the app's lock
// until it returns.
const finalSaveTimeout = 10 * time.Second

// Manager orchestrates app deployment workflow
type Manager struct {
	store       AppStore
	builder     *Builder
	proxy       *ProxyManager
	incusClient incus.Backend
	baseDomain  string
	// locks serialises DeployApp, the app lifecycle calls and DeleteApp of
	// one app (#4542 B4, #4698).
	locks appLocks
	// finalSaveTimeout is the package default; tests shorten it.
	finalSaveTimeout time.Duration
}

// ManagerConfig holds configuration for the manager
type ManagerConfig struct {
	// BaseDomain is the domain for app subdomains (e.g., "containarium.dev")
	BaseDomain string

	// CaddyAdminURL is the URL for Caddy's admin API
	CaddyAdminURL string

	// Proxy, when set, programs the app routes in place of a manager built
	// from CaddyAdminURL, so that they get the same ingress WAF handling as
	// every other route (#662).
	Proxy *ProxyManager
}

// NewManager creates a new app manager
func NewManager(store AppStore, incusClient incus.Backend, config ManagerConfig) *Manager {
	detector := buildpack.NewDetector()
	builder := NewBuilder(incusClient, detector)
	proxy := config.Proxy
	if proxy == nil {
		proxy = NewProxyManager(config.CaddyAdminURL, config.BaseDomain).WithDNSChallenge(DNSChallengeFromEnv())
	}
	warnIfACMEEmailUnset()

	return &Manager{
		store:       store,
		builder:     builder,
		proxy:       proxy,
		incusClient: incusClient,
		baseDomain:  config.BaseDomain,

		finalSaveTimeout: finalSaveTimeout,
	}
}

// warnIfACMEEmailUnset logs at startup when no ACME contact address is
// configured.
//
// The effect of leaving it unset is otherwise silent: the emitted policy just
// has one issuer instead of two, and no CA has an address to send expiry
// warnings to. Both only become visible at the moment they matter — when the
// primary issuer is rate-limited, or when a renewal has been stalled long
// enough to expire (#1616).
func warnIfACMEEmailUnset() {
	if ACMEEmailFromEnv() != "" {
		return
	}
	log.Printf("WARNING: CONTAINARIUM_ACME_EMAIL is unset — TLS policies will carry a single " +
		"Let's Encrypt issuer with no fallback (ZeroSSL refuses ACME registration without a " +
		"contact address), and neither CA can send certificate-expiry warnings. Set it to an " +
		"address the operators read.")
}

// DeployApp deploys a new application or updates an existing one
func (m *Manager) DeployApp(ctx context.Context, req *v1.DeployAppRequest) (*v1.App, *v1.DetectedLanguage, error) {
	// Validate app name
	if err := container.ValidateUserContainerName(req.AppName); err != nil {
		return nil, nil, fmt.Errorf("invalid app name: %w", err)
	}

	// Get user's container info
	containerName := req.Username + "-container" // User container follows {username}-container naming
	containerInfo, err := m.incusClient.GetContainer(containerName)
	if err != nil {
		return nil, nil, fmt.Errorf("user container not found: %w", err)
	}

	if containerInfo.State != "Running" {
		return nil, nil, fmt.Errorf("user container is not running")
	}

	// Hold the app's lock until the final save, so a delete of this app
	// cannot remove its row while the build runs and leave the route added
	// below held by no record. The wait ends with ctx; a deploy that gave
	// up waiting does nothing.
	release, err := m.locks.lock(ctx, req.Username, req.AppName)
	if err != nil {
		return nil, nil, err
	}
	defer release()

	// Default port
	port := req.Port
	if port == 0 {
		port = 3000
	}

	// Check if app already exists
	existingApp, err := m.store.GetByName(ctx, req.Username, req.AppName)
	var app *v1.App
	var subdomain string

	if err == nil && existingApp != nil {
		// A redeploy keeps the app's stored subdomain: the route is programmed
		// from it, and a request for a different one is refused, so the
		// routed label is always the one the record holds. The stored label
		// is not re-validated, so apps created before validation keep
		// deploying.
		subdomain = existingApp.Subdomain
		if req.Subdomain != "" && !sameAppHost(req.Subdomain, subdomain, m.baseDomain) {
			return nil, nil, fmt.Errorf("%w: app %q already uses subdomain %q; delete the app and deploy it again to use another one",
				ErrSubdomainChange, req.AppName, subdomain)
		}
		// Update existing app
		app = existingApp
		app.Port = port
		app.EnvVars = req.EnvVars
		app.State = v1.AppState_APP_STATE_UPLOADING
		app.UpdatedAt = timestamppb.Now()
		app.ErrorMessage = ""
	} else {
		// Generate subdomain if not provided
		subdomain = req.Subdomain
		if subdomain == "" {
			subdomain = fmt.Sprintf("%s-%s", req.Username, req.AppName)
		}
		if err := ValidateAppSubdomain(subdomain); err != nil {
			return nil, nil, err
		}
		if err := checkSubdomainFree(ctx, m.store, m.baseDomain, subdomain, req.Username, req.AppName); err != nil {
			return nil, nil, err
		}

		// Create new app
		app = &v1.App{
			Id:            uuid.New().String(),
			Name:          req.AppName,
			Username:      req.Username,
			ContainerName: containerName,
			Subdomain:     subdomain,
			FullDomain:    fmt.Sprintf("%s.%s", subdomain, m.baseDomain),
			Port:          port,
			State:         v1.AppState_APP_STATE_UPLOADING,
			EnvVars:       req.EnvVars,
			CreatedAt:     timestamppb.Now(),
			UpdatedAt:     timestamppb.Now(),
		}
	}

	// Save initial state
	if err := m.store.Save(ctx, app); err != nil {
		return nil, nil, fmt.Errorf("failed to save app: %w", err)
	}

	// Extract and analyze source tarball
	files, err := m.extractSourceFiles(req.SourceTarball)
	if err != nil {
		m.recordFailed(ctx, app, fmt.Sprintf("failed to extract source: %v", err))
		return nil, nil, fmt.Errorf("failed to extract source: %w", err)
	}

	// Detect language or use provided Dockerfile
	var detectedLang *v1.DetectedLanguage
	hasDockerfile := m.hasDockerfile(files, req.DockerfilePath)

	if hasDockerfile {
		detectedLang = &v1.DetectedLanguage{
			Name:               "Custom",
			DockerfileProvided: true,
		}
	} else {
		// Detect language using buildpack system
		lang, version, err := m.builder.detector.Detect(files)
		if err != nil {
			m.recordFailed(ctx, app, fmt.Sprintf("failed to detect language: %v", err))
			return nil, nil, fmt.Errorf("failed to detect language: %w", err)
		}
		detectedLang = &v1.DetectedLanguage{
			Name:               lang,
			Version:            version,
			DockerfileProvided: false,
		}
	}

	// Update app state to building
	app.State = v1.AppState_APP_STATE_BUILDING
	app.UpdatedAt = timestamppb.Now()
	if err := m.store.Save(ctx, app); err != nil {
		m.recordFailed(ctx, app, fmt.Sprintf("failed to save app state: %v", err))
		return nil, nil, fmt.Errorf("failed to save app state: %w", err)
	}

	// Upload source to container
	appDir := fmt.Sprintf("/home/%s/apps/%s", req.Username, req.AppName)
	if err := m.uploadSource(ctx, containerName, appDir, req.SourceTarball); err != nil {
		m.recordFailed(ctx, app, fmt.Sprintf("failed to upload source: %v", err))
		return nil, nil, fmt.Errorf("failed to upload source: %w", err)
	}

	// Build the container image using Podman
	buildReq := &BuildRequest{
		ContainerName:   containerName,
		AppName:         req.AppName,
		Username:        req.Username,
		SourceDir:       appDir,
		DockerfilePath:  req.DockerfilePath,
		Port:            int(port),
		Files:           files,
		BuildpackOpts:   req.Buildpack,
		GenerateIfNoDoc: !hasDockerfile,
	}

	buildResult, err := m.builder.Build(ctx, buildReq)
	if err != nil {
		m.recordFailed(ctx, app, fmt.Sprintf("build failed: %v", err))
		return nil, nil, fmt.Errorf("build failed: %w", err)
	}

	app.ContainerImage = buildResult.ImageTag

	// Run the Podman container
	if err := m.runContainer(ctx, containerName, app, req.EnvVars); err != nil {
		m.recordFailed(ctx, app, fmt.Sprintf("failed to run container: %v", err))
		return nil, nil, fmt.Errorf("failed to run container: %w", err)
	}

	// Configure reverse proxy
	routeAdded := false
	if err := m.proxy.AddRoute(subdomain, containerInfo.IPAddress, int(port)); err != nil {
		// Log but don't fail - app is running, just not publicly accessible
		app.ErrorMessage = fmt.Sprintf("warning: proxy configuration failed: %v", err)
	} else {
		routeAdded = true
	}

	// Update final state
	app.State = v1.AppState_APP_STATE_RUNNING
	app.DeployedAt = timestamppb.Now()
	app.UpdatedAt = timestamppb.Now()
	if err := m.saveOutcome(ctx, app); err != nil {
		if routeAdded {
			m.rollbackRoute(ctx, app)
		}
		return nil, nil, fmt.Errorf("failed to save final state: %w", err)
	}

	return app, detectedLang, nil
}

// saveOutcome stores how a deploy ended. The deploy outlives a caller that gave
// up (#4596, #4606), so ctx may have ended by now; the outcome is stored all the
// same, within the save's own deadline.
func (m *Manager) saveOutcome(ctx context.Context, app *v1.App) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), m.finalSaveTimeout)
	defer cancel()
	return m.store.Save(ctx, app)
}

// recordFailed stores a failed deploy, best effort.
func (m *Manager) recordFailed(ctx context.Context, app *v1.App, message string) {
	app.State = v1.AppState_APP_STATE_FAILED
	app.ErrorMessage = message
	if err := m.saveOutcome(ctx, app); err != nil {
		log.Printf("[Manager] failed to persist FAILED state for app %q: %v", app.Name, err)
	}
}

// rollbackRoute handles a route DeployApp just added when its final save
// failed. The route is removed only when no stored app holds the label, so no
// route is left for a label no record holds; when this app's own row still
// holds it (a redeploy of a live app, or a new app's first save) the route is
// kept and stays consistent with the record. When another app holds the label
// the route is kept too: in one daemon process that cannot happen (this app's
// row holds the label and the app lock keeps it there), and with a second
// daemon on the same apps database and proxy the route this deploy appended
// is kept next to the holder's (which of the two comes first in the route list
// depends on the order they were added) — this rollback does not protect that
// topology.
// When the holders cannot be read the route is kept and logged.
func (m *Manager) rollbackRoute(ctx context.Context, app *v1.App) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), m.finalSaveTimeout)
	defer cancel()
	holders, err := m.store.SubdomainHolders(ctx, appHostForms(app.Subdomain, m.baseDomain))
	if err != nil {
		log.Printf("[Manager] DeployApp: final save failed and the holder of %q cannot be read, route kept: %v", app.Subdomain, err)
		return
	}
	if len(holders) > 0 {
		log.Printf("[Manager] DeployApp: final save failed; %q is still held by a stored app, route kept", app.Subdomain)
		return
	}
	if err := m.proxy.RemoveRoute(app.Subdomain); err != nil {
		log.Printf("[Manager] DeployApp: final save failed and removing the route for %q failed: %v", app.Subdomain, err)
	}
}

// StopApp stops a running application
func (m *Manager) StopApp(ctx context.Context, username, appName string) (*v1.App, error) {
	// Hold the app's lock, so this read-check-stop-save cannot race a
	// deploy's final save: the lock is taken before the app is read and
	// held until the state is saved (#4698).
	release, err := m.locks.lock(ctx, username, appName)
	if err != nil {
		return nil, err
	}
	defer release()

	app, err := m.store.GetByName(ctx, username, appName)
	if err != nil {
		return nil, fmt.Errorf("app not found: %w", err)
	}

	if app.State != v1.AppState_APP_STATE_RUNNING {
		return nil, fmt.Errorf("app is not running (current state: %s)", app.State.String())
	}

	// Stop the Podman container inside the user's LXC container
	podmanContainerName := m.podmanContainerName(app)
	// --ignore: a container that is already gone is stopped, which is what was
	// asked for, so it is not an error. Any other non-zero exit still is (#4194).
	stopCmd := []string{"podman", "stop", "--ignore", podmanContainerName}
	if err := m.incusClient.Exec(app.ContainerName, stopCmd); err != nil {
		return nil, fmt.Errorf("failed to stop podman container: %w", err)
	}

	// Update state
	app.State = v1.AppState_APP_STATE_STOPPED
	app.UpdatedAt = timestamppb.Now()
	if err := m.store.Save(ctx, app); err != nil {
		return nil, fmt.Errorf("failed to save state: %w", err)
	}

	return app, nil
}

// StartApp starts a stopped application
func (m *Manager) StartApp(ctx context.Context, username, appName string) (*v1.App, error) {
	// Hold the app's lock, so this read-check-start-save cannot race a
	// deploy's final save: the lock is taken before the app is read and
	// held until the state is saved (#4698).
	release, err := m.locks.lock(ctx, username, appName)
	if err != nil {
		return nil, err
	}
	defer release()

	app, err := m.store.GetByName(ctx, username, appName)
	if err != nil {
		return nil, fmt.Errorf("app not found: %w", err)
	}

	if app.State != v1.AppState_APP_STATE_STOPPED {
		return nil, fmt.Errorf("app is not stopped (current state: %s)", app.State.String())
	}

	// Start the Podman container
	podmanContainerName := m.podmanContainerName(app)
	startCmd := []string{"podman", "start", podmanContainerName}
	if err := m.incusClient.Exec(app.ContainerName, startCmd); err != nil {
		return nil, fmt.Errorf("failed to start podman container: %w", err)
	}

	// Update state
	app.State = v1.AppState_APP_STATE_RUNNING
	app.UpdatedAt = timestamppb.Now()
	if err := m.store.Save(ctx, app); err != nil {
		return nil, fmt.Errorf("failed to save state: %w", err)
	}

	return app, nil
}

// RestartApp restarts an application
func (m *Manager) RestartApp(ctx context.Context, username, appName string) (*v1.App, error) {
	// Hold the app's lock, so this read-check-restart-save sequence cannot
	// race a deploy's final save: the lock is taken before the app is
	// read and held until the last state is saved (#4698).
	release, err := m.locks.lock(ctx, username, appName)
	if err != nil {
		return nil, err
	}
	defer release()

	app, err := m.store.GetByName(ctx, username, appName)
	if err != nil {
		return nil, fmt.Errorf("app not found: %w", err)
	}

	// Update state to restarting
	app.State = v1.AppState_APP_STATE_RESTARTING
	app.UpdatedAt = timestamppb.Now()
	if err := m.store.Save(ctx, app); err != nil {
		return nil, fmt.Errorf("failed to save state: %w", err)
	}

	// Restart the Podman container
	podmanContainerName := m.podmanContainerName(app)
	restartCmd := []string{"podman", "restart", podmanContainerName}
	if err := m.incusClient.Exec(app.ContainerName, restartCmd); err != nil {
		app.State = v1.AppState_APP_STATE_FAILED
		app.ErrorMessage = fmt.Sprintf("restart failed: %v", err)
		if saveErr := m.store.Save(ctx, app); saveErr != nil {
			log.Printf("[Manager] failed to persist FAILED state for app %q: %v", app.Name, saveErr)
		}
		return nil, fmt.Errorf("failed to restart podman container: %w", err)
	}

	// Update state
	app.State = v1.AppState_APP_STATE_RUNNING
	app.RestartCount++
	app.UpdatedAt = timestamppb.Now()
	if err := m.store.Save(ctx, app); err != nil {
		return nil, fmt.Errorf("failed to save state: %w", err)
	}

	return app, nil
}

// DeleteApp deletes an application
func (m *Manager) DeleteApp(ctx context.Context, username, appName string, removeData bool) error {
	// A deploy of this app holds its lock until its final save (#4542 B4),
	// and another delete holds it while it runs. Refuse at once instead of
	// waiting behind a build of unknown length.
	if err := ctx.Err(); err != nil {
		return err
	}
	release, ok := m.locks.tryLock(username, appName)
	if !ok {
		return fmt.Errorf("%w: app %q", ErrAppBusy, appName)
	}
	defer release()

	app, err := m.store.GetByName(ctx, username, appName)
	if err != nil {
		return fmt.Errorf("app not found: %w", err)
	}

	// Stop and remove Podman container
	podmanContainerName := m.podmanContainerName(app)
	rmCmd := []string{"podman", "rm", "-f", podmanContainerName}
	if err := m.incusClient.Exec(app.ContainerName, rmCmd); err != nil {
		log.Printf("[Manager] DeleteApp: best-effort podman rm for %q: %v", podmanContainerName, err)
	}

	// Remove Podman image
	if app.ContainerImage != "" {
		rmiCmd := []string{"podman", "rmi", "-f", app.ContainerImage}
		if err := m.incusClient.Exec(app.ContainerName, rmiCmd); err != nil {
			log.Printf("[Manager] DeleteApp: best-effort podman rmi for %q: %v", app.ContainerImage, err)
		}
	}

	// Remove source directory if requested
	if removeData {
		appDir := fmt.Sprintf("/home/%s/apps/%s", username, appName)
		rmDirCmd := []string{"rm", "-rf", appDir}
		if err := m.incusClient.Exec(app.ContainerName, rmDirCmd); err != nil {
			log.Printf("[Manager] DeleteApp: best-effort rm -rf %q: %v", appDir, err)
		}
	}

	// Remove proxy route
	if err := m.proxy.RemoveRoute(app.Subdomain); err != nil {
		log.Printf("[Manager] DeleteApp: best-effort RemoveRoute %q: %v", app.Subdomain, err)
	}

	// Delete from store
	if err := m.store.Delete(ctx, app.Id); err != nil {
		return fmt.Errorf("failed to delete app from store: %w", err)
	}

	return nil
}

// GetLogs retrieves application logs
func (m *Manager) GetLogs(ctx context.Context, username, appName string, tailLines int32, follow bool) ([]string, error) {
	app, err := m.store.GetByName(ctx, username, appName)
	if err != nil {
		return nil, fmt.Errorf("app not found: %w", err)
	}

	if tailLines == 0 {
		tailLines = 100
	}

	podmanContainerName := m.podmanContainerName(app)
	logsCmd := []string{"podman", "logs", "--tail", fmt.Sprintf("%d", tailLines), podmanContainerName}

	stdout, stderr, err := m.incusClient.ExecWithOutput(app.ContainerName, logsCmd)
	if err != nil {
		return nil, fmt.Errorf("failed to get logs: %w", err)
	}

	// Combine stdout and stderr
	var lines []string
	if stdout != "" {
		lines = append(lines, strings.Split(stdout, "\n")...)
	}
	if stderr != "" {
		lines = append(lines, strings.Split(stderr, "\n")...)
	}

	return lines, nil
}

// Helper functions

func (m *Manager) podmanContainerName(app *v1.App) string {
	return fmt.Sprintf("app-%s-%s", app.Username, app.Name)
}

// sourceLimits bounds a source tarball the daemon reads: how many tar entries
// of any type (files, directories, links), how long one entry name may be,
// and how many bytes the gzip stream may expand to (the whole tar stream:
// headers, file data and padding).
type sourceLimits struct {
	entries       int
	nameBytes     int
	expandedBytes int64
}

// Errors a source tarball over one of its limits is refused with.
var (
	errSourceTooManyEntries = errors.New("source tarball has too many entries")
	errSourceNameTooLong    = errors.New("source tarball entry name is too long")
	errSourceTooLarge       = errors.New("source tarball expands to too many bytes")
)

var defaultSourceLimits = sourceLimits{
	entries:       50000,
	nameBytes:     4096,
	expandedBytes: 2 << 30,
}

func (m *Manager) extractSourceFiles(tarball []byte) ([]string, error) {
	return extractSourceFilesWithin(tarball, defaultSourceLimits)
}

func extractSourceFilesWithin(tarball []byte, lim sourceLimits) ([]string, error) {
	var files []string

	gzr, err := gzip.NewReader(bytes.NewReader(tarball))
	if err != nil {
		return nil, fmt.Errorf("failed to create gzip reader: %w", err)
	}
	defer func() { _ = gzr.Close() }()

	// Bound what the daemon decompresses and lists: a small gzip can expand
	// to a very large stream, and a tarball can hold millions of entries.
	//
	// The reader allows one byte past the limit, so a stream of exactly the
	// limit is read whole and a longer one uses the reader up. Running out is
	// checked explicitly on every exit: archive/tar reports a stream that
	// ends on a header boundary, or inside the padding after an entry, as a
	// clean io.EOF, and treating that as the end of the archive would return
	// a partial file list with no error.
	lr := &io.LimitedReader{R: gzr, N: lim.expandedBytes + 1}
	tooLarge := func() error {
		return fmt.Errorf("%w: more than %d bytes", errSourceTooLarge, lim.expandedBytes)
	}
	tr := tar.NewReader(lr)
	var entries int
	var declared int64
	for {
		header, err := tr.Next()
		if lr.N == 0 {
			return nil, tooLarge()
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("error reading tarball: %w", err)
		}
		// Every entry counts, whatever its type: directories and links cost
		// the reader as much as files do.
		entries++
		if entries > lim.entries {
			return nil, fmt.Errorf("%w: more than %d", errSourceTooManyEntries, lim.entries)
		}
		if len(header.Name) > lim.nameBytes {
			return nil, fmt.Errorf("%w: longer than %d bytes", errSourceNameTooLong, lim.nameBytes)
		}
		// Refuse early on what the headers declare, before reading the data.
		declared += header.Size
		if declared > lim.expandedBytes {
			return nil, tooLarge()
		}

		// Clean and normalize path
		name := filepath.Clean(header.Name)
		if header.Typeflag == tar.TypeReg {
			files = append(files, name)
		}
	}

	return files, nil
}

func (m *Manager) hasDockerfile(files []string, dockerfilePath string) bool {
	if dockerfilePath == "" {
		dockerfilePath = "Dockerfile"
	}

	for _, f := range files {
		if f == dockerfilePath || filepath.Base(f) == dockerfilePath {
			return true
		}
	}
	return false
}

func (m *Manager) uploadSource(ctx context.Context, containerName, appDir string, tarball []byte) error {
	// Create app directory
	mkdirCmd := []string{"mkdir", "-p", appDir}
	if err := m.incusClient.Exec(containerName, mkdirCmd); err != nil {
		return fmt.Errorf("failed to create app directory: %w", err)
	}

	// Write tarball to container
	tarPath := appDir + "/source.tar.gz"
	if err := m.incusClient.WriteFile(containerName, tarPath, tarball, "0644"); err != nil {
		return fmt.Errorf("failed to write tarball: %w", err)
	}

	// Extract tarball
	extractCmd := []string{"tar", "-xzf", tarPath, "-C", appDir}
	if err := m.incusClient.Exec(containerName, extractCmd); err != nil {
		return fmt.Errorf("failed to extract tarball: %w", err)
	}

	// Clean up tarball
	rmCmd := []string{"rm", tarPath}
	if err := m.incusClient.Exec(containerName, rmCmd); err != nil {
		log.Printf("[Manager] best-effort tarball cleanup %q: %v", tarPath, err)
	}

	return nil
}

func (m *Manager) runContainer(ctx context.Context, containerName string, app *v1.App, envVars map[string]string) error {
	podmanContainerName := m.podmanContainerName(app)

	// Build podman run command.
	//
	// Networking note: --network=host, not -p <port>:<port>. The LXC
	// container we run inside uses unprivileged user namespaces, which
	// means rootless podman's port publishing (-p) only exposes the port
	// inside the user's slirp4netns network namespace — it's invisible
	// from the LXC's main netns. Caddy reverse-proxies via the LXC's eth0
	// IP, so a -p-published port is unreachable and returns 502.
	//
	// --network=host makes the podman container share the LXC's main
	// network namespace directly, so any bind to 0.0.0.0:<port> is
	// reachable on the LXC's eth0 with no port-mapping layer in between.
	// Trade-off: only one process can bind any given port inside the
	// LXC. That's fine for Containarium's model (one app per LXC) — if
	// we ever want multi-app-per-LXC we'd need a userspace port
	// forwarder instead, which is a much bigger change.
	args := []string{
		"podman", "run", "-d",
		"--name", podmanContainerName,
		"--restart", "unless-stopped",
		"--network=host",
	}

	// Add environment variables
	for key, value := range envVars {
		args = append(args, "-e", fmt.Sprintf("%s=%s", key, value))
	}

	// Add the image
	args = append(args, app.ContainerImage)

	// Remove existing container if any
	rmCmd := []string{"podman", "rm", "-f", podmanContainerName}
	if err := m.incusClient.Exec(containerName, rmCmd); err != nil {
		log.Printf("[Manager] best-effort remove existing container %q: %v", podmanContainerName, err)
	}

	// Run the new container
	if err := m.incusClient.Exec(containerName, args); err != nil {
		return fmt.Errorf("failed to run podman container: %w", err)
	}

	return nil
}
