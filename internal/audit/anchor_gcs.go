package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// #2560 slice A (#2880): an anchor sink outside the host.
//
// FileSink (anchor.go) defends against a Postgres-privileged attacker but
// not a host-root one, who can edit both the database and the file.
// GCSAnchorSink writes each anchored (checkpoint, root) to a GCS bucket
// whose retention policy is LOCKED (Bucket Lock): once written, an object
// cannot be deleted or overwritten by anyone — host root and the bucket's
// own admins included — until its retention period ends. That copy is what
// slice B's `audit verify-anchor` checks the database and the local file
// against.
//
// Like pkg/core/backup/gcs.go, it shells out to the host's `gcloud storage`
// rather than pulling in a cloud SDK; credentials are whatever the host's
// gcloud is configured with. One object per checkpoint, uploaded with
// --if-generation-match=0, so even an UNLOCKED bucket never has an anchor
// silently overwritten by this daemon.

// gcloudRunFunc runs `gcloud <args...>` with stdin and returns stdout. A
// non-nil error carries gcloud's stderr text. A field on the sink so tests
// substitute an in-memory bucket.
type gcloudRunFunc func(ctx context.Context, stdin []byte, args ...string) (string, error)

// gcloudCallTimeout bounds one gcloud invocation, so a hung network call
// cannot stall the anchor loop past its next tick.
const gcloudCallTimeout = 60 * time.Second

// gcloudWaitDelay is how long runGcloud waits, after the deadline kills the
// process group, for the output pipes to close before giving up on them.
const gcloudWaitDelay = 2 * time.Second

// GCSAnchorSink is a RootSink backed by objects in a GCS bucket.
type GCSAnchorSink struct {
	bucket string // bucket name, without gs://
	prefix string // "gs://<bucket>/<prefix>/", always ending in "/"
	run    gcloudRunFunc

	// The objects of epoch n>1 live under <prefix>epoch-<n>/ (#3772); epoch 1
	// keeps the original names. epochs, when set, is the anchor file whose
	// current epoch the sink follows (the daemon's, so a break made while it
	// runs moves publishing at once); otherwise epoch is fixed, 0 meaning 1.
	epochs *FileSink
	epoch  int
}

// followEpochsOf makes the sink publish to the epoch the anchor file is in.
func (g *GCSAnchorSink) followEpochsOf(f *FileSink) { g.epochs = f }

// FollowEpochsOf is followEpochsOf for the verify-anchor command, which builds
// its own sink: the live checks then read the current epoch's prefix.
func (g *GCSAnchorSink) FollowEpochsOf(f *FileSink) { g.epochs = f }

// AtEpoch is a copy of the sink fixed on one epoch, for reading a sealed one.
func (g *GCSAnchorSink) AtEpoch(epoch int) *GCSAnchorSink {
	c := *g
	c.epochs, c.epoch = nil, epoch
	return &c
}

// livePrefix is the prefix of the epoch the sink is in now. A failure to read
// the anchor file falls back to epoch 1; the local file is written first, so
// that failure stops the publish before it gets here.
func (g *GCSAnchorSink) livePrefix() string {
	epoch := g.epoch
	if g.epochs != nil {
		if e, err := g.epochs.CurrentEpoch(); err == nil {
			epoch = e
		}
	}
	return g.prefixOfEpoch(epoch)
}

func (g *GCSAnchorSink) prefixOfEpoch(epoch int) string {
	if epoch <= 1 {
		return g.prefix
	}
	return g.prefix + epochDirName(epoch) + "/"
}

// NewGCSAnchorSink builds a sink for uri ("gs://<bucket>" or
// "gs://<bucket>/<prefix>"), locating `gcloud` on PATH. It makes no network
// call; CheckRetentionLock is the startup check.
func NewGCSAnchorSink(uri string) (*GCSAnchorSink, error) {
	bin, err := exec.LookPath("gcloud")
	if err != nil {
		return nil, fmt.Errorf("audit: gcloud not found on PATH (required for the GCS anchor sink): %w", err)
	}
	run := func(ctx context.Context, stdin []byte, args ...string) (string, error) {
		return runGcloud(ctx, bin, gcloudCallTimeout, stdin, args...)
	}
	return newGCSAnchorSink(uri, run)
}

// runGcloud runs one `gcloud` invocation under a deadline.
func runGcloud(ctx context.Context, bin string, timeout time.Duration, stdin []byte, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// #nosec G204 -- bin is resolved via exec.LookPath("gcloud"); args are
	// fixed verbs plus gs:// URIs built from a validated bucket URI. No
	// shell is involved.
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	bindToProcessGroup(cmd)
	cmd.WaitDelay = gcloudWaitDelay
	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

func newGCSAnchorSink(uri string, run gcloudRunFunc) (*GCSAnchorSink, error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(uri), "gs://")
	if !ok {
		return nil, fmt.Errorf("audit: anchor bucket must be a gs:// URI, got %q", uri)
	}
	bucket, prefix, _ := strings.Cut(rest, "/")
	if bucket == "" {
		return nil, fmt.Errorf("audit: anchor bucket URI %q has no bucket name", uri)
	}
	prefix = strings.Trim(prefix, "/")
	if !gcsBucketName.MatchString(bucket) {
		return nil, fmt.Errorf("audit: anchor bucket name %q is not a valid GCS bucket name", bucket)
	}
	// gcloud expands * ? [ in a gs:// URL; a wildcard prefix would make
	// LastPublished list something else and report "never anchored".
	if prefix != "" && (!gcsObjectPrefix.MatchString(prefix) || strings.Contains(prefix, "//") || slices.Contains(strings.Split(prefix, "/"), "..")) {
		return nil, fmt.Errorf("audit: anchor bucket prefix %q has characters gcloud would expand or is not a plain path", prefix)
	}
	p := "gs://" + bucket + "/"
	if prefix != "" {
		p += prefix + "/"
	}
	return &GCSAnchorSink{bucket: bucket, prefix: p, run: run}, nil
}

// URI is the sink's location, for log lines.
func (g *GCSAnchorSink) URI() string { return g.livePrefix() }

// objectURI zero-pads the checkpoint (int64 fits in 19 digits) so object
// names sort in checkpoint order.
func (g *GCSAnchorSink) objectURI(checkpoint int64) string {
	return objectURIAt(g.livePrefix(), checkpoint)
}

func objectURIAt(prefix string, checkpoint int64) string {
	return fmt.Sprintf("%s%020d.json", prefix, checkpoint)
}

func (g *GCSAnchorSink) PublishRoot(ctx context.Context, checkpoint int64, root string) error {
	rec := anchorRecord{Checkpoint: checkpoint, Root: root, AnchoredAt: time.Now().UTC().Format(time.RFC3339Nano)}
	body, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("audit: marshal anchor record: %w", err)
	}
	uri := g.objectURI(checkpoint)
	_, err = g.run(ctx, append(body, '\n'), "storage", "cp", "--if-generation-match=0", "-", uri)
	if err == nil {
		return nil
	}
	if !isGcloudPreconditionFailed(err) {
		return fmt.Errorf("audit: upload anchor %s: %w", uri, err)
	}
	// The object already exists: same root is an idempotent republish,
	// a different one is a conflict (RootSink contract).
	existing, err := g.readRecord(ctx, uri)
	if err != nil {
		return err
	}
	if existing.Root == root {
		return nil
	}
	return fmt.Errorf("%w: checkpoint=%d (%s)", ErrAnchorConflict, checkpoint, uri)
}

// LastPublished lists the anchor objects and reads the highest checkpoint.
// An empty prefix is ok=false; any other gcloud failure is an error, never
// "never anchored".
func (g *GCSAnchorSink) LastPublished(ctx context.Context) (int64, string, bool, error) {
	prefix := g.livePrefix()
	out, err := g.run(ctx, nil, "storage", "ls", prefix)
	if err != nil {
		if isGcloudNoMatch(err) {
			return 0, "", false, nil
		}
		return 0, "", false, fmt.Errorf("audit: list anchors under %s: %w", prefix, err)
	}
	var best int64 = -1
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !directChild(line, prefix) {
			continue
		}
		name, ok := strings.CutSuffix(path.Base(line), ".json")
		if !ok || len(name) != 20 {
			continue
		}
		cp, err := strconv.ParseInt(name, 10, 64)
		if err != nil || cp <= best {
			continue
		}
		best = cp
	}
	if best < 0 {
		return 0, "", false, nil
	}
	rec, err := g.readRecord(ctx, objectURIAt(prefix, best))
	if err != nil {
		return 0, "", false, err
	}
	return rec.Checkpoint, rec.Root, true, nil
}

// directChild reports whether an `ls` line is an object directly under prefix,
// not one in a sub-prefix such as a later epoch's.
func directChild(line, prefix string) bool {
	return strings.HasPrefix(line, prefix) && !strings.Contains(strings.TrimPrefix(line, prefix), "/")
}

func (g *GCSAnchorSink) readRecord(ctx context.Context, uri string) (anchorRecord, error) {
	rec, problem, err := g.fetchRecord(ctx, uri)
	if err != nil {
		return anchorRecord{}, err
	}
	if problem != "" {
		return anchorRecord{}, errors.New(problem)
	}
	return rec, nil
}

// fetchRecord reads one anchor object. A failure to read it is err; content
// that is not a record for its own name is problem, which verify-anchor
// reports as tampering rather than aborting on.
func (g *GCSAnchorSink) fetchRecord(ctx context.Context, uri string) (rec anchorRecord, problem string, err error) {
	out, err := g.run(ctx, nil, "storage", "cat", uri)
	if err != nil {
		return anchorRecord{}, "", fmt.Errorf("audit: read anchor %s: %w", uri, err)
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &rec); err != nil {
		return anchorRecord{}, fmt.Sprintf("audit: anchor %s is not a valid record: %v", uri, err), nil
	}
	if want := g.objectURI(rec.Checkpoint); want != uri {
		return anchorRecord{}, fmt.Sprintf("audit: anchor %s records checkpoint %d, which belongs at %s", uri, rec.Checkpoint, want), nil
	}
	return rec, "", nil
}

// RetentionLockStatus is what the bucket's retention policy says.
type RetentionLockStatus struct {
	HasPolicy       bool
	Locked          bool
	RetentionPeriod string // seconds, as gcloud prints it
}

type gcsRetentionPolicy struct {
	IsLocked        bool   `json:"isLocked"`
	RetentionPeriod string `json:"retentionPeriod"`
}

// gcsBucketDescribe is the slice of `gcloud storage buckets describe
// --format=json` we read. gcloud prints the top-level key snake_case; the
// camelCase spelling is accepted too in case a gcloud release changes it.
type gcsBucketDescribe struct {
	RetentionPolicy      *gcsRetentionPolicy `json:"retention_policy"`
	RetentionPolicyCamel *gcsRetentionPolicy `json:"retentionPolicy"`
}

// CheckRetentionLock reports whether the bucket's retention policy is
// locked — the property that makes the anchors immutable.
func (g *GCSAnchorSink) CheckRetentionLock(ctx context.Context) (RetentionLockStatus, error) {
	out, err := g.run(ctx, nil, "storage", "buckets", "describe", "gs://"+g.bucket, "--format=json")
	if err != nil {
		return RetentionLockStatus{}, fmt.Errorf("audit: describe bucket gs://%s: %w", g.bucket, err)
	}
	var d gcsBucketDescribe
	if err := json.Unmarshal([]byte(out), &d); err != nil {
		return RetentionLockStatus{}, fmt.Errorf("audit: parse bucket gs://%s description: %w", g.bucket, err)
	}
	p := d.RetentionPolicy
	if p == nil {
		p = d.RetentionPolicyCamel
	}
	if p == nil {
		return RetentionLockStatus{}, nil
	}
	return RetentionLockStatus{HasPolicy: true, Locked: p.IsLocked, RetentionPeriod: p.RetentionPeriod}, nil
}

// MinAnchorRetentionSeconds is the shortest locked retention period (365
// days) that does not trigger a startup warning. A locked policy shorter
// than this still makes anchors immutable, but only for a window shorter
// than the audit-retention horizon. Decision Q31 on #2957; see
// docs/security/DATA-FLOW-AND-RETENTION.md.
const MinAnchorRetentionSeconds int64 = 365 * 24 * 3600

// RetentionLockWarning turns a CheckRetentionLock result into the loud
// warning the daemon logs, or "" when the bucket is locked for at least MinAnchorRetentionSeconds. Decision Q18.3
// on #2727: an unlocked bucket is still used, with this warning.
func RetentionLockWarning(uri string, st RetentionLockStatus, err error) string {
	switch {
	case err != nil:
		return fmt.Sprintf("WARNING: could not check the retention lock on %s: %v — the external anchor copy may NOT be immutable", uri, err)
	case !st.HasPolicy:
		return fmt.Sprintf("WARNING: %s has no retention policy — anchors are still published, but the external copy is NOT immutable: anyone with delete rights on the bucket can remove them", uri)
	case !st.Locked:
		return fmt.Sprintf("WARNING: %s has a retention policy (%ss) that is not locked — anchors are still published, but the external copy is NOT immutable until the policy is locked", uri, st.RetentionPeriod)
	}
	secs, perr := strconv.ParseInt(strings.TrimSpace(st.RetentionPeriod), 10, 64)
	switch {
	case perr != nil:
		return fmt.Sprintf("WARNING: %s has a locked retention policy but its period %q is unparsable — cannot confirm it meets the %d-second (365-day) minimum", uri, st.RetentionPeriod, MinAnchorRetentionSeconds)
	case secs < MinAnchorRetentionSeconds:
		return fmt.Sprintf("WARNING: %s has a locked retention policy of %d seconds, shorter than the %d-second (365-day) minimum — anchors are immutable only for that window", uri, secs, MinAnchorRetentionSeconds)
	}
	return ""
}

var (
	gcsBucketName   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$`)
	gcsObjectPrefix = regexp.MustCompile(`^[A-Za-z0-9._/-]+$`)
	gcsURI          = regexp.MustCompile(`gs://\S*`)
	httpStatus412   = regexp.MustCompile(`\b412\b`)
)

func isGcloudPreconditionFailed(err error) bool {
	// Drop object URIs first: a checkpoint or prefix containing "412" is not
	// an HTTP status.
	s := strings.ToLower(gcsURI.ReplaceAllString(err.Error(), ""))
	return httpStatus412.MatchString(s) || strings.Contains(s, "precondition") || strings.Contains(s, "pre-condition")
}

func isGcloudNoMatch(err error) bool {
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "matched no objects") || strings.Contains(s, "no urls matched")
}

// AnchorSinkFor picks the daemon's anchor sink from its config. An empty
// bucketURI returns the file sink alone (behaviour before #2880). Otherwise
// it returns TeeSink(file, bucket) and the bucket sink, for the startup lock
// check. If the bucket sink cannot be built (bad URI, no gcloud on PATH),
// it returns the file sink alone plus the error, so the daemon keeps
// anchoring locally and logs why external anchoring is off.
func AnchorSinkFor(file *FileSink, bucketURI string, newBucket func(string) (*GCSAnchorSink, error)) (RootSink, *GCSAnchorSink, error) {
	if strings.TrimSpace(bucketURI) == "" {
		return file, nil, nil
	}
	bucket, err := newBucket(bucketURI)
	if err != nil {
		return file, nil, err
	}
	bucket.followEpochsOf(file)
	return NewTeeSink(file, bucket), bucket, nil
}

// TeeSink publishes to the local file first, then to each external sink
// (the GCS bucket from #2880, the TSA from #2728) in order.
//
// Ordering: the external sinks are written only after the file write
// succeeded, so no external copy ever holds a checkpoint the local file lacks
// (verify-anchor flags such a checkpoint as tampering). If the file write
// fails, every external write is skipped and the error returned.
//
// The external sinks are independent: one failing does not skip the others.
// If any fails, the file record stays and the joined error is returned, so
// AnchorManager does not advance: the next tick publishes again — the file
// write and every external sink that already holds the checkpoint are
// idempotent no-ops, and the failed one is retried. If the chain has grown by
// then, the next tick anchors the newer checkpoint instead, and the failed one
// exists only in the local file (each external copy holds a subset of the
// file's checkpoints, never a superset).
type TeeSink struct {
	file      RootSink
	externals []RootSink
}

// NewTeeSink builds a TeeSink. No sink may be nil, and there must be at least
// one external sink.
func NewTeeSink(file RootSink, externals ...RootSink) *TeeSink {
	if file == nil || len(externals) == 0 {
		panic("audit: NewTeeSink needs the file sink and at least one external sink")
	}
	for _, e := range externals {
		if e == nil {
			panic("audit: nil sink passed to NewTeeSink")
		}
	}
	return &TeeSink{file: file, externals: append([]RootSink(nil), externals...)}
}

func (t *TeeSink) PublishRoot(ctx context.Context, checkpoint int64, root string) error {
	if err := t.file.PublishRoot(ctx, checkpoint, root); err != nil {
		return fmt.Errorf("local anchor file (external anchor skipped): %w", err)
	}
	var errs []error
	for _, e := range t.externals {
		if err := e.PublishRoot(ctx, checkpoint, root); err != nil {
			errs = append(errs, fmt.Errorf("external anchor (local file has checkpoint %d; retried next tick): %w", checkpoint, err))
		}
	}
	return errors.Join(errs...)
}

// LastPublished reports the local file's last anchor — what `audit
// verify-anchor` reads without an external sink configured.
func (t *TeeSink) LastPublished(ctx context.Context) (int64, string, bool, error) {
	return t.file.LastPublished(ctx)
}
