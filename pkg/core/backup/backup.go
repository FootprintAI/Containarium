// Package backup implements logical (pg_dump) database backups for the
// databases running inside Containarium containers, stored off the
// database host.
//
// Design (see docs/DB-BACKUP-OPERATIONS.md for the operator runbook and
// the ISO 27001 A.8.13 control mapping):
//
//   - The dump is produced by running pg_dump *inside* the tenant's
//     container (reaching the container's own Postgres over loopback),
//     writing a compressed custom-format archive to the container's /tmp.
//   - The archive is pulled to the daemon host (ReadFileStream), checksummed,
//     and either kept in the host backup directory (LOCAL) or shipped to
//     an object store and removed from local staging (GCS).
//   - Metadata is persisted as a small JSON sidecar per backup in the
//     host backup directory, so ListBackups works even when the database
//     being backed up is down — the index never shares a failure domain
//     with the data it describes.
//
// The package deliberately does not import the protobuf types; the
// server layer translates between these core types and pb.
package backup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/footprintai/containarium/pkg/core/secrets"
)

// EnginePostgres is the only database engine supported in v1.
const EnginePostgres = "postgres"

// Destination is where a dump is stored off-host. Kept as a string in the
// core so the package stays free of the pb dependency; the server maps it
// to/from pb.BackupDestination.
type Destination string

const (
	DestLocal Destination = "local"
	DestGCS   Destination = "gcs"
)

// KeyMode names who holds the key that opens an encrypted backup (#2402).
// Kept as a typed string in the core so the package stays free of the pb
// dependency; the server maps it to/from pb.BackupKeyMode.
//
//   - KeyModeAgeRecipient: encrypted to a tenant-held age recipient only;
//     the platform holds no key at all (#1831). Never written to the
//     sidecar — it is derived from Encrypted + AgeRecipient, so records
//     written before this type existed read the same (see
//     Record.EffectiveKeyMode).
//   - KeyModeManaged: encrypted to a per-backup ephemeral identity whose
//     secret is wrapped by the daemon's KMS wrapper and stored on the
//     record. Only a holder of the KMS decrypt role can open it.
//   - KeyModeBoth: both of the above in one age file; either path decrypts.
type KeyMode string

const (
	KeyModeAgeRecipient KeyMode = "age_recipient"
	KeyModeManaged      KeyMode = "managed"
	KeyModeBoth         KeyMode = "both"
)

// ContainerOps is the slice of *container.Manager the backup manager
// needs. Declared as an interface so tests can supply a fake without an
// Incus backend.
type ContainerOps interface {
	// Exec runs a command inside the container, discarding output.
	Exec(containerName string, command []string) error
	// ExecWithOutput runs a command inside the container and returns
	// stdout/stderr (pg_dump/pg_restore report errors on stderr).
	ExecWithOutput(containerName string, command []string) (string, string, error)
	// ReadFileStream returns a stream owned and closed by the caller.
	ReadFileStream(containerName, path string) (io.ReadCloser, error)
	// WriteFileStream consumes content through EOF, reporting read errors.
	WriteFileStream(containerName, path string, content io.Reader, mode string) error
}

// removeStaged deletes a dump staged inside a box. Best effort: the backup,
// restore or verify around it has its own result, but a failure leaves the
// dump behind in the box, so it is logged (#4162).
func (m *Manager) removeStaged(container, path string) {
	if err := m.ops.Exec(container, []string{"rm", "-f", path}); err != nil {
		log.Printf("[backup] could not remove staged dump %s from %q: %v", path, container, err)
	}
}

// Uploader ships a staged local file to and from an off-host object
// store. The GCS implementation shells out to the host's `gcloud`; tests
// supply a fake.
type Uploader interface {
	Upload(localPath, destURI string) error
	DownloadStream(destURI string, dst io.Writer) error
	Delete(destURI string) error
}

// Record is the metadata index entry for one stored dump. Persisted as
// JSON in the host backup directory.
type Record struct {
	ID          string      `json:"id"`
	Username    string      `json:"username"`
	Database    string      `json:"database"`
	CreatedAt   time.Time   `json:"created_at"`
	SizeBytes   int64       `json:"size_bytes"`
	SHA256      string      `json:"sha256"`
	Destination Destination `json:"destination"`
	Location    string      `json:"location"`
	Engine      string      `json:"engine"`

	// LastVerification is the outcome of the most recent restore test,
	// nil until the backup has been verified. SHA256 proves the bytes
	// are intact; only this proves the dump is restorable (#1159).
	LastVerification *Verification `json:"last_verification,omitempty"`

	// RelationCount is the number of user relations in the source
	// database at dump time — the manifest a restore test compares the
	// restored schema against. Nil when no manifest was captured (a
	// backup taken before verification existed, or a source that could
	// not be queried).
	RelationCount *int64 `json:"relation_count,omitempty"`

	// Encrypted is true when the stored bytes are an age ciphertext (#1831).
	// SizeBytes and SHA256 describe the ciphertext — what is actually stored
	// — so the integrity gate in fetchDump is unchanged. AgeRecipient is the
	// public recipient the dump was encrypted to; it is a public key, safe to
	// record, and tells an operator which identity can restore it.
	Encrypted    bool   `json:"encrypted,omitempty"`
	AgeRecipient string `json:"age_recipient,omitempty"`
	// Hook is the in-tenant command that produced a hook backup (#1831);
	// empty for pg_dump backups.
	Hook string `json:"hook,omitempty"`

	// Managed key mode (#2402). WrappedKey is the per-backup age identity's
	// secret string, wrapped by the daemon's KMS wrapper; KEKID is the key
	// version the wrapper used (for GCP, the full CryptoKeyVersion resource
	// name, so destruction can be guarded per version). KeyMode is written
	// only for KeyModeManaged / KeyModeBoth — a recipient-only record keeps
	// today's sidecar byte for byte, and an old sidecar lacking all three
	// fields loads unchanged. The daemon never unwraps WrappedKey.
	WrappedKey []byte  `json:"wrapped_key,omitempty"`
	KEKID      string  `json:"kek_id,omitempty"`
	KeyMode    KeyMode `json:"key_mode,omitempty"`
	// HookFormat is what the hook declared it emits (#2405); empty for
	// pg_dump records. A hook record written before the field existed
	// loads as HookFormatOpaque.
	HookFormat HookFormat `json:"hook_format,omitempty"`
}

// EffectiveKeyMode is the key mode a reader should act on: the recorded
// one for managed records, KeyModeAgeRecipient for any other encrypted
// record (including every sidecar written before KeyMode existed), and
// "" for plaintext.
func (r *Record) EffectiveKeyMode() KeyMode {
	if r.KeyMode != "" {
		return r.KeyMode
	}
	if r.Encrypted && r.AgeRecipient != "" {
		return KeyModeAgeRecipient
	}
	return ""
}

// PgConn carries the connection parameters pg_dump / pg_restore use
// *inside the container*. Password is passed to the child via the
// PGPASSWORD environment variable, never on argv.
type PgConn struct {
	Database string
	User     string
	Password string
	Host     string
	Port     int
}

func (c PgConn) withDefaults() PgConn {
	if c.User == "" {
		c.User = "postgres"
	}
	if c.Host == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port == 0 {
		c.Port = 5432
	}
	return c
}

// Manager orchestrates backups. One per daemon.
type Manager struct {
	ops          ContainerOps
	uploader     Uploader // may be nil → GCS destinations are rejected
	dir          string   // host backup directory (dumps for LOCAL + sidecar index for all)
	maxDumpBytes int64
	clock        func() time.Time

	// Whole-box backups (#2801). box is nil on a manager built without
	// WithBoxOps, and then CreateBox refuses. boxStagingDirs are the
	// directories Incus stages an export in before streaming it (counted
	// by the free-space pre-flight); maxBoxBytes is the BOX cap, separate
	// from maxDumpBytes; freeSpace is statDiskSpace outside tests.
	box            BoxOps
	boxRestore     BoxRestoreOps
	boxStagingDirs []string
	maxBoxBytes    int64
	freeSpace      func(path string) (diskSpace, error)
	// boxClaims serializes backups per box and reserves their space (#3116).
	boxClaims boxClaims
	// boxVerifyLimit caps the restored-box comparison of VerifyBox (#2802);
	// zero means DefaultBoxVerifyTimeLimit.
	boxVerifyLimit time.Duration
	// wrapper, when set, wraps a per-backup age identity with a KMS
	// (#2402): backups default to KeyModeManaged (or KeyModeBoth when a
	// legacy recipient is also given). Nil keeps today's behaviour byte
	// for byte and refuses an explicit request for a managed mode.
	wrapper secrets.KMSClient
}

// Option configures a Manager at construction.
type Option func(*Manager)

// WithWrapper installs the KMS wrapper for managed key mode (#2402). The
// wrapper only ever needs the encrypt half of its key: the daemon wraps
// and never unwraps. A nil wrapper is the same as not calling this.
func WithWrapper(w secrets.KMSClient) Option {
	return func(m *Manager) { m.wrapper = w }
}

// NewManager constructs a backup manager. dir is the host directory where
// dumps (for LOCAL) and the JSON index (for all destinations) are kept.
// uploader may be nil when no object store is configured; GCS backups
// then return a clear error.
func NewManager(ops ContainerOps, uploader Uploader, dir string, opts ...Option) *Manager {
	m := &Manager{ops: ops, uploader: uploader, dir: dir, clock: time.Now, maxDumpBytes: DefaultMaxDumpBytes, maxBoxBytes: DefaultMaxBoxBytes, freeSpace: statDiskSpace}
	for _, o := range opts {
		o(m)
	}
	return m
}

// HasWrapper reports whether managed key mode is available on this daemon.
func (m *Manager) HasWrapper() bool { return m.wrapper != nil }

// CreateOptions parameterizes a backup.
type CreateOptions struct {
	Username      string
	ContainerName string
	Conn          PgConn
	Destination   Destination
	GCSBucket     string // e.g. "gs://my-backups/pg" — required for DestGCS

	// Hook, when set, is an absolute path to an executable INSIDE the
	// container whose stdout is the dump (#1831). The pg_dump path and Conn
	// are bypassed entirely: the hook reaches its database over localhost
	// under the container's own auth, so no credential crosses to the
	// platform. Label fills the record's "database" slot (defaults to the
	// hook's basename).
	Hook  string
	Label string
	// HookFormat declares what the hook emits (#2405). Empty means
	// HookFormatOpaque. Only valid together with Hook.
	HookFormat HookFormat
	// AgeRecipient, when set, encrypts the dump to this age recipient
	// ("age1…") in-process before it is staged or uploaded (#1831). The
	// platform and the storage backend then hold ciphertext only.
	AgeRecipient string
	// KeyMode selects who holds the key (#2402). Empty resolves to the
	// daemon default: KeyModeManaged when a wrapper is configured
	// (KeyModeBoth if AgeRecipient is also set), otherwise the #1831
	// behaviour (AgeRecipient or plaintext). An explicit mode the daemon
	// cannot satisfy — a managed mode with no wrapper, a recipient mode
	// with no recipient — is an error, never a silent downgrade.
	KeyMode KeyMode
}

// RestoreOptions parameterizes a restore.
type RestoreOptions struct {
	ID            string
	ContainerName string
	Conn          PgConn // Database empty → restore into the record's database
	Clean         bool   // pass --clean --if-exists to pg_restore
	// AgeIdentity ("AGE-SECRET-KEY-1…") decrypts an Encrypted record for
	// this one call. The platform holds no decryption key; the caller
	// supplies it and it is never stored or logged (#1831).
	AgeIdentity string
	// TargetContainer, when set, is the container restored into instead
	// of ContainerName (the backup's own container). A HookFormatPGCustom
	// hook record can only be restored this way, into a target other than
	// its source (#2405).
	TargetContainer string
}

func (m *Manager) now() time.Time {
	if m.clock != nil {
		return m.clock()
	}
	return time.Now()
}

// resolveKeyMode turns a request's key mode into the one Create will
// act on (#2402). "" is plaintext — only reachable with no wrapper and no
// recipient. Every refusal here happens before pg_dump runs, so a
// mis-specified request leaves nothing behind.
func (m *Manager) resolveKeyMode(requested KeyMode, recipient string) (KeyMode, error) {
	hasRecipient := strings.TrimSpace(recipient) != ""
	switch requested {
	case "":
		switch {
		case m.wrapper != nil && hasRecipient:
			return KeyModeBoth, nil
		case m.wrapper != nil:
			return KeyModeManaged, nil
		case hasRecipient:
			return KeyModeAgeRecipient, nil
		default:
			return "", nil
		}
	case KeyModeAgeRecipient:
		if !hasRecipient {
			return "", fmt.Errorf("key mode %s requires an age recipient", requested)
		}
		return requested, nil
	case KeyModeManaged:
		if m.wrapper == nil {
			return "", fmt.Errorf("key mode %s requested but this daemon has no key wrapper configured (CONTAINARIUM_BACKUP_KMS_KEY_NAME)", requested)
		}
		return requested, nil
	case KeyModeBoth:
		if m.wrapper == nil {
			return "", fmt.Errorf("key mode %s requested but this daemon has no key wrapper configured (CONTAINARIUM_BACKUP_KMS_KEY_NAME)", requested)
		}
		if !hasRecipient {
			return "", fmt.Errorf("key mode %s requires an age recipient alongside the managed key", requested)
		}
		return requested, nil
	default:
		return "", fmt.Errorf("unknown key mode %q", requested)
	}
}

// Create dumps the container's database and stores it at the chosen
// destination, returning the committed record.
func (m *Manager) Create(opts CreateOptions) (*Record, error) {
	if opts.ContainerName == "" {
		return nil, fmt.Errorf("container name is required")
	}
	// Hook mode (#1831): the tenant's own program produces the dump, so no
	// database name or credential is required — or used.
	hookMode := strings.TrimSpace(opts.Hook) != ""
	conn := opts.Conn.withDefaults()
	var dbLabel string
	if hookMode {
		if err := validateHook(opts.Hook); err != nil {
			return nil, err
		}
		dbLabel = strings.TrimSpace(opts.Label)
		if dbLabel == "" {
			dbLabel = hookLabel(opts.Hook)
		}
	} else {
		if conn.Database == "" {
			return nil, fmt.Errorf("database is required")
		}
		dbLabel = conn.Database
	}
	if err := validateHookFormat(opts.HookFormat, hookMode); err != nil {
		return nil, err
	}
	hookFormat := opts.HookFormat
	if hookMode && hookFormat == "" {
		hookFormat = HookFormatOpaque
	}
	if opts.AgeRecipient != "" {
		if _, err := parseRecipient(opts.AgeRecipient); err != nil {
			return nil, err
		}
	}
	mode, err := m.resolveKeyMode(opts.KeyMode, opts.AgeRecipient)
	if err != nil {
		return nil, err
	}
	if err := m.checkDestination(opts.Destination, opts.GCSBucket); err != nil {
		return nil, err
	}

	id := fmt.Sprintf("%s-%s-%s", opts.Username, dbLabel, m.now().UTC().Format("20060102T150405Z"))
	// The id becomes a path component (sidecar, temp files). A
	// username or database carrying a separator would let it
	// escape m.dir — reject rather than silently mangle.
	if err := validateBackupID(id); err != nil {
		return nil, fmt.Errorf("cannot derive a safe backup id: %w", err)
	}
	inContainerPath, err := stagingDumpPath("backup", id)
	if err != nil {
		return nil, err
	}

	// 1. Produce the dump inside the container, writing to the same staging
	//    path either way so step 2 (pull + clean up) is shared.
	if hookMode {
		// The hook's stdout is the dump. `set -euo pipefail` (from wrapPg)
		// means a failing hook fails the backup instead of staging an empty
		// or truncated file. The path is single-quoted; it is a program to
		// run, never a shell fragment.
		hookScript := shellQuote(strings.TrimSpace(opts.Hook)) + " > " + shellQuote(inContainerPath)
		if _, stderr, err := m.ops.ExecWithOutput(opts.ContainerName, wrapPg("", hookScript)); err != nil {
			return nil, fmt.Errorf("backup hook %s failed: %w: %s", opts.Hook, err, strings.TrimSpace(stderr))
		}
	} else {
		// pg_dump (custom format = compressed + selective restore). Password
		// travels via PGPASSWORD, not argv.
		dumpScript := fmt.Sprintf(
			"pg_dump -h %s -p %d -U %s -d %s -Fc -f %s",
			shellQuote(conn.Host), conn.Port, shellQuote(conn.User),
			shellQuote(conn.Database), shellQuote(inContainerPath),
		)
		if _, stderr, err := m.ops.ExecWithOutput(opts.ContainerName, wrapPg(conn.Password, dumpScript)); err != nil {
			return nil, fmt.Errorf("pg_dump failed: %w: %s", err, strings.TrimSpace(stderr))
		}
	}

	// 2. Pull the archive to the host, then clean up the in-container copy
	//    (after the manifest step below, which for a pg_custom hook reads it).
	defer m.removeStaged(opts.ContainerName, inContainerPath)
	data, err := m.ops.ReadFileStream(opts.ContainerName, inContainerPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read dump from container: %w", err)
	}
	defer func() { _ = data.Close() }()

	// Record the source's user-relation count as a manifest for later
	// restore tests to compare against. Best-effort: a source that
	// cannot be queried still produced a valid dump, so a failure here
	// leaves the manifest unset rather than failing the backup.
	var relationCount *int64
	engine := EnginePostgres
	if hookMode {
		engine = EngineHook
		// An opaque hook stream has no Postgres catalog to read a manifest
		// from. A declared pg_custom archive carries its own table of
		// contents (#2405): read it from the staged copy, still in the
		// container. pg_restore may be absent there — then, as for a
		// source that cannot be queried, the manifest is simply unset.
		if hookFormat == HookFormatPGCustom {
			if n, err := m.countArchiveTables(opts.ContainerName, inContainerPath); err != nil {
				log.Printf("[backup] could not record relation manifest for %q hook %s: %v (verification will have nothing to compare against)",
					opts.Username, opts.Hook, err)
			} else {
				relationCount = &n
			}
		}
	} else if n, err := m.countUserRelations(opts.ContainerName, conn, conn.Database); err != nil {
		log.Printf("[backup] could not record relation manifest for %q/%s: %v (verification will have nothing to compare against)",
			opts.Username, conn.Database, err)
	} else {
		relationCount = &n
	}

	// Wrap the managed identity before staging any bytes. Encryption and
	// hashing below stream directly to the staging file.
	plan, err := m.planEncryption(mode, opts.AgeRecipient)
	if err != nil {
		return nil, err
	}
	ext := ".dump"
	if plan.encrypted() {
		ext = ".dump.age"
	}
	localDump, size, checksum, err := m.stageDump(data, id, ext, plan.recipients, m.maxDumpBytes)
	if err != nil {
		return nil, err
	}
	record := &Record{
		ID:            id,
		Username:      opts.Username,
		Database:      dbLabel,
		CreatedAt:     m.now().UTC(),
		SizeBytes:     size,
		SHA256:        checksum,
		Destination:   opts.Destination,
		Engine:        engine,
		RelationCount: relationCount,
	}
	plan.apply(record)
	if hookMode {
		record.Hook = strings.TrimSpace(opts.Hook)
		record.HookFormat = hookFormat
	}
	if err := m.commit(record, localDump, opts.GCSBucket, ext); err != nil {
		return nil, err
	}
	return record, nil
}

// checkDestination refuses a destination this daemon cannot write to,
// before anything is produced.
func (m *Manager) checkDestination(dest Destination, gcsBucket string) error {
	switch dest {
	case DestLocal:
		return nil
	case DestGCS:
		if m.uploader == nil {
			return fmt.Errorf("gcs destination requested but no object-store uploader is configured on this daemon")
		}
		if !strings.HasPrefix(gcsBucket, "gs://") {
			return fmt.Errorf("gcs_bucket must be a gs:// URI, got %q", gcsBucket)
		}
		return nil
	default:
		return fmt.Errorf("unknown or unspecified destination %q", dest)
	}
}

// encryptionPlan is what a resolved key mode turns into: the age recipients
// the stored file is encrypted to, and the key fields the record carries.
type encryptionPlan struct {
	mode              KeyMode
	recipients        []string
	recordedRecipient string
	wrappedKey        []byte
	kekID             string
}

func (p encryptionPlan) encrypted() bool { return len(p.recipients) > 0 }

// planEncryption wraps a fresh managed identity when the mode needs one
// (#2402). It runs before any bytes are staged.
func (m *Manager) planEncryption(mode KeyMode, ageRecipient string) (encryptionPlan, error) {
	plan := encryptionPlan{mode: mode, recordedRecipient: strings.TrimSpace(ageRecipient)}
	if mode == KeyModeManaged || mode == KeyModeBoth {
		managedRecipient, wrapped, kek, err := wrapNewIdentity(context.Background(), m.wrapper)
		if err != nil {
			return encryptionPlan{}, err
		}
		plan.wrappedKey, plan.kekID = wrapped, kek
		plan.recipients = append(plan.recipients, managedRecipient)
		if mode == KeyModeManaged {
			// No legacy recipient on the file; the record names the
			// ephemeral one so an operator can check an unwrapped
			// identity against it.
			plan.recordedRecipient = managedRecipient
		}
	}
	if mode == KeyModeBoth || mode == KeyModeAgeRecipient {
		plan.recipients = append(plan.recipients, ageRecipient)
	}
	return plan, nil
}

// apply sets the record's encryption fields from the plan.
func (p encryptionPlan) apply(r *Record) {
	r.Encrypted = p.encrypted()
	if r.Encrypted {
		r.AgeRecipient = p.recordedRecipient
	}
	if p.mode == KeyModeManaged || p.mode == KeyModeBoth {
		r.WrappedKey = p.wrappedKey
		r.KEKID = p.kekID
		r.KeyMode = p.mode
	}
}

// commit moves a staged file to its destination and writes the record.
//
// For off-host destinations it ships the staged file and drops the local
// copy. The sidecar index stays local for every destination; for GCS a copy
// also goes next to the dump (#2402), so the bucket alone (dump plus
// wrapped key) is enough to restore after a host loss. Dump first, then
// sidecar: a sidecar in the bucket always describes an object that is
// already there.
func (m *Manager) commit(record *Record, localDump, gcsBucket, ext string) error {
	id := record.ID
	switch record.Destination {
	case DestLocal:
		record.Location = localDump
	case DestGCS:
		destURI := strings.TrimRight(gcsBucket, "/") + "/" + id + ext
		if err := m.uploader.Upload(localDump, destURI); err != nil {
			_ = os.Remove(localDump)
			return fmt.Errorf("failed to upload dump to %s: %w", destURI, err)
		}
		_ = os.Remove(localDump)
		record.Location = destURI
	}

	if err := m.writeSidecar(record); err != nil {
		return err
	}
	if record.Destination == DestGCS {
		sidecarURI := sidecarObjectURI(record.Location, id)
		if err := m.uploader.Upload(m.sidecarPath(id), sidecarURI); err != nil {
			// A dump object without its sidecar is not something the
			// bucket can restore from, so leave nothing half-done: the
			// caller retries and gets a complete backup or a clean error.
			_ = m.uploader.Delete(record.Location)
			_ = os.Remove(m.sidecarPath(id))
			return fmt.Errorf("failed to upload backup metadata to %s: %w", sidecarURI, err)
		}
	}
	return nil
}

// sidecarObjectURI is where a GCS record's sidecar lives in the bucket:
// next to the dump, as "<id>.meta.json". Derived from the dump's own URI
// rather than from a bucket setting so Delete can find it for any record,
// including one created under a different bucket prefix than the daemon
// is configured with today. (path.Dir would collapse the "gs://" scheme.)
func sidecarObjectURI(dumpLocation, id string) string {
	prefix := dumpLocation
	if i := strings.LastIndex(dumpLocation, "/"); i >= 0 {
		prefix = dumpLocation[:i]
	}
	return prefix + "/" + id + ".meta.json"
}

// ErrNoDatabaseFound is CreateAll's error when the container's Postgres
// answered but has no non-template database to back up (#3600): nothing is
// wrong with the platform, there is just nothing to dump.
var ErrNoDatabaseFound = errors.New("no databases found to back up")

// ErrDatabaseUnavailable is ListDatabases' (and so CreateAll's) error when no
// Postgres answered at the connection given (#3600): psql is not installed in
// the container, or it could not connect (nothing listening, wrong host or
// port, credentials refused). It wraps the exec error and carries psql's
// stderr. A listing that could not be run at all (the container exec itself
// failed) or that psql failed for another reason is not this error.
var ErrDatabaseUnavailable = errors.New("no Postgres answered in the container")

// listDatabasesExitMarker is printed on stderr, followed by psql's exit
// status, when the listing's psql fails. It tells psql's own failure apart
// from a failure to run the command in the container, which has no marker.
const listDatabasesExitMarker = "CBK_PSQL_EXIT="

// psqlExitUnavailable reports whether a psql exit status means no Postgres
// answered: 2 is psql's "the connection to the server went bad" (connection
// refused, no such host, authentication failed), and 127 is the shell's
// "command not found" (no psql in the container).
func psqlExitUnavailable(code int) bool { return code == 2 || code == 127 }

// splitListDatabasesExit removes the exit marker line from stderr and returns
// psql's exit status; ok is false when there is no marker (psql did not run
// and fail: the exec itself failed).
func splitListDatabasesExit(stderr string) (rest string, code int, ok bool) {
	var kept []string
	for _, line := range strings.Split(stderr, "\n") {
		if v, found := strings.CutPrefix(strings.TrimSpace(line), listDatabasesExitMarker); found {
			if n, err := strconv.Atoi(v); err == nil {
				code, ok = n, true
				continue
			}
		}
		kept = append(kept, line)
	}
	return strings.TrimSpace(strings.Join(kept, "\n")), code, ok
}

// ListDatabases enumerates the non-template databases visible inside the
// container's Postgres — the same connection info used for pg_dump/
// pg_restore, just pointed at the always-present "postgres" maintenance
// database to run a catalog query instead of a dump. Used by CreateAll so
// a backup never requires the caller to already know a database name (#954).
// When no Postgres answers, the error matches ErrDatabaseUnavailable (#3600).
func (m *Manager) ListDatabases(containerName string, conn PgConn) ([]string, error) {
	conn = conn.withDefaults()
	if containerName == "" {
		return nil, fmt.Errorf("container name is required")
	}
	const query = "SELECT datname FROM pg_database WHERE NOT datistemplate ORDER BY datname;"
	script := fmt.Sprintf(
		"psql -h %s -p %d -U %s -d postgres -Atc %s || { rc=$?; echo %s\"$rc\" >&2; exit \"$rc\"; }",
		shellQuote(conn.Host), conn.Port, shellQuote(conn.User), shellQuote(query), listDatabasesExitMarker,
	)
	stdout, stderr, err := m.ops.ExecWithOutput(containerName, wrapPg(conn.Password, script))
	if err != nil {
		psqlStderr, code, ran := splitListDatabasesExit(stderr)
		if ran && psqlExitUnavailable(code) {
			return nil, fmt.Errorf("list databases: %w (psql exit %d): %w: %s", ErrDatabaseUnavailable, code, err, psqlStderr)
		}
		return nil, fmt.Errorf("list databases: %w: %s", err, psqlStderr)
	}
	var dbs []string
	for _, line := range strings.Split(strings.TrimSpace(stdout), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			dbs = append(dbs, line)
		}
	}
	return dbs, nil
}

// CreateAll backs up every non-template database in the container — the
// default, no-guessing path (#954): the caller doesn't need to already
// know a database name, and a scheduled backup can't fail because of a
// typo'd one, since no name is ever supplied. opts.Conn.Database is
// ignored (overwritten per database); every other CreateOptions field
// (container, destination, credentials) applies to each dump the same way
// a single Create call would.
//
// Reuses Create as-is per database rather than duplicating its dump/stage/
// upload logic, so the two paths can never drift. One failing database
// doesn't abort the others — errs collects a per-database failure
// alongside the record for every database that DID succeed, so a caller
// can surface "7 of 8 databases backed up, orders_db failed: <reason>"
// instead of an all-or-nothing result.
//
// When nothing can be backed up because of the container rather than the
// platform, the one error matches ErrDatabaseUnavailable (no Postgres
// answered) or ErrNoDatabaseFound (it answered with no database), so a caller
// can tell the person what to do instead of reporting a fault (#3600).
func (m *Manager) CreateAll(opts CreateOptions) ([]*Record, []error) {
	dbs, err := m.ListDatabases(opts.ContainerName, opts.Conn)
	if err != nil {
		return nil, []error{fmt.Errorf("list databases: %w", err)}
	}
	if len(dbs) == 0 {
		return nil, []error{ErrNoDatabaseFound}
	}

	var records []*Record
	var errs []error
	for _, db := range dbs {
		o := opts
		o.Conn.Database = db
		r, err := m.Create(o)
		if err != nil {
			errs = append(errs, fmt.Errorf("database %q: %w", db, err))
			continue
		}
		records = append(records, r)
	}
	return records, errs
}

// List returns stored records, newest first, optionally filtered by
// tenant.
func (m *Manager) List(username string) ([]*Record, error) {
	entries, err := os.ReadDir(m.dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to read backup directory: %w", err)
	}
	var out []*Record
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".meta.json") {
			continue
		}
		r, err := m.readSidecar(filepath.Join(m.dir, e.Name()))
		if err != nil {
			continue // a corrupt sidecar shouldn't hide the rest
		}
		if username != "" && r.Username != username {
			continue
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

// Get returns a single record by ID.
func (m *Manager) Get(id string) (*Record, error) {
	if err := validateBackupID(id); err != nil {
		return nil, err
	}
	return m.readSidecar(m.sidecarPath(id))
}

// validateBackupID rejects ids that could escape the backup
// directory once joined into a path. Ids are generated as
// "<username>-<database>-<timestamp>" (see Create), but on the
// Get / Delete / Restore paths the id arrives from the API
// caller, so we re-check it before it ever reaches
// filepath.Join. The filepath.Base equality check catches any
// separator or "." / ".." component on every platform.
func validateBackupID(id string) error {
	if id == "" {
		return fmt.Errorf("id is required")
	}
	if strings.ContainsAny(id, `/\`) || strings.Contains(id, "..") || id != filepath.Base(id) {
		return fmt.Errorf("invalid backup id %q", id)
	}
	return nil
}

// Delete removes a stored dump and its index entry. For a GCS record the
// bucket holds two objects (#2402): the dump is deleted first, then its
// sidecar, so a sidecar never outlives its dump by design — only by a
// failure, which is returned (and so reported by Prune), never swallowed.
// A sidecar object that is simply not there (a record written before
// sidecars were uploaded) is not a failure: there was nothing to delete.
func (m *Manager) Delete(id string) error {
	r, err := m.Get(id)
	if err != nil {
		return err
	}
	var sidecarErr error
	switch r.Destination {
	case DestGCS:
		if m.uploader == nil {
			return fmt.Errorf("cannot delete GCS object: no object-store uploader configured")
		}
		if err := m.uploader.Delete(r.Location); err != nil {
			return fmt.Errorf("failed to delete %s: %w", r.Location, err)
		}
		sidecarURI := sidecarObjectURI(r.Location, r.ID)
		if err := m.uploader.Delete(sidecarURI); err != nil && !errors.Is(err, ErrObjectNotFound) {
			// The dump is gone, so the index entry goes too (below) —
			// a record that lists a deleted dump is worse than an orphan
			// sidecar object — but the caller hears about it.
			sidecarErr = fmt.Errorf("dump deleted but failed to delete its sidecar %s: %w", sidecarURI, err)
		}
	default:
		if err := os.Remove(r.Location); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("failed to delete dump %s: %w", r.Location, err)
		}
	}
	if err := os.Remove(m.sidecarPath(id)); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to delete index entry: %w", err)
	}
	return sidecarErr
}

// Restore streams a stored dump back into a container's database:
// opts.TargetContainer when set, otherwise opts.ContainerName (in place).
func (m *Manager) Restore(opts RestoreOptions) error {
	if opts.ContainerName == "" {
		return fmt.Errorf("container name is required")
	}
	r, err := m.Get(opts.ID)
	if err != nil {
		return err
	}

	target := opts.ContainerName
	if t := strings.TrimSpace(opts.TargetContainer); t != "" {
		target = t
	}

	if r.Engine == EngineBox {
		return errBoxRecordNotDatabase(r.ID, "restored")
	}
	if r.Engine == EngineHook {
		// An opaque hook backup is a stream the platform never understood;
		// it cannot be pg_restore'd. Refuse before touching the target (#1831).
		if r.HookFormat != HookFormatPGCustom {
			return fmt.Errorf("backup %s was produced by tenant hook %s and is an opaque stream: fetch it and apply it with the tenant's own tooling (automatic restore is only supported for %s dumps)",
				r.ID, r.Hook, EnginePostgres)
		}
		// A declared pg_custom hook dump loads like any pg_dump archive, but
		// only into a target the caller named explicitly (#2405). In place
		// stays refused: the hook exists because the daemon cannot reach the
		// source's Postgres, and a restore hook is a separate feature.
		if target == opts.ContainerName {
			return fmt.Errorf("backup %s was produced by tenant hook %s as a pg_custom dump: in-place restore into the source container is not supported; restore it into an explicitly named target container other than %s",
				r.ID, r.Hook, opts.ContainerName)
		}
	}

	// Fetch the dump bytes to the host and integrity-check them before
	// we overwrite a live database. For an encrypted record the checksum
	// covers the ciphertext, so integrity is verified BEFORE decryption.
	data, err := m.fetchDump(r)
	if err != nil {
		return err
	}
	defer func() { _ = data.Close() }()
	if r.Encrypted && strings.TrimSpace(opts.AgeIdentity) == "" {
		return fmt.Errorf("backup %s is encrypted to %s: supply the matching age identity to restore (the platform holds no decryption key)", r.ID, r.AgeRecipient)
	}

	conn := opts.Conn.withDefaults()
	if conn.Database == "" {
		conn.Database = r.Database
	}

	inContainerPath, err := stagingDumpPath("restore", r.ID)
	if err != nil {
		return err
	}
	if _, err := m.writeDump(target, inContainerPath, data, r.Encrypted, opts.AgeIdentity); err != nil {
		return fmt.Errorf("failed to push dump into container: %w", err)
	}

	defer m.removeStaged(target, inContainerPath)

	cleanFlag := ""
	if opts.Clean {
		cleanFlag = "--clean --if-exists "
	}
	restoreScript := fmt.Sprintf(
		"pg_restore -h %s -p %d -U %s -d %s %s%s",
		shellQuote(conn.Host), conn.Port, shellQuote(conn.User),
		shellQuote(conn.Database), cleanFlag, shellQuote(inContainerPath),
	)
	if _, stderr, err := m.ops.ExecWithOutput(target, wrapPg(conn.Password, restoreScript)); err != nil {
		return fmt.Errorf("pg_restore failed: %w: %s", err, strings.TrimSpace(stderr))
	}
	return nil
}

func (m *Manager) sidecarPath(id string) string { return filepath.Join(m.dir, id+".meta.json") }

func (m *Manager) writeSidecar(r *Record) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to encode backup metadata: %w", err)
	}
	if err := os.WriteFile(m.sidecarPath(r.ID), b, 0o600); err != nil {
		return fmt.Errorf("failed to write backup metadata: %w", err)
	}
	return nil
}

func (m *Manager) readSidecar(path string) (*Record, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- path is m.sidecarPath(id); id validated in Get/Create via validateBackupID
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("backup not found")
		}
		return nil, fmt.Errorf("failed to read backup metadata: %w", err)
	}
	var r Record
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("corrupt backup metadata at %s: %w", path, err)
	}
	// A hook record written before #2405 declared nothing about its
	// output: it is opaque, exactly as it was treated when it was taken.
	if r.Engine == EngineHook && r.HookFormat == "" {
		r.HookFormat = HookFormatOpaque
	}
	return &r, nil
}

// wrapPg builds the bash invocation that exports PGPASSWORD (when set)
// and runs the given pg command under strict mode. Returns the argv for
// ExecWithOutput.
func wrapPg(password, pgCmd string) []string {
	var b strings.Builder
	b.WriteString("set -euo pipefail; ")
	if password != "" {
		fmt.Fprintf(&b, "export PGPASSWORD=%s; ", shellQuote(password))
	}
	b.WriteString(pgCmd)
	return []string{"bash", "-c", b.String()}
}

// shellQuote single-quotes s for safe interpolation into a bash command,
// escaping embedded single quotes the POSIX way ('\” closes, escapes,
// reopens).
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
