package server

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/footprintai/containarium/pkg/core/zfskey"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #3985 (#3787 slice 2): the encryption and storage errors interpolate box,
// tenant, pool and dataset names. A bare %s lets "\n" start a forged log line
// and "\x1b" drive a terminal that tails the log; %q escapes both.
//
// Each case below drives one error path. evilValue and requireCleanLine come
// from error_quoting_container_actuator_test.go.

// evilTenant is hostile and still passes validateTenantName and zfscrypt's
// dataset validation, both of which refuse " \t\n\r" (and quote while doing
// so). A vertical tab and an ESC get through them.
const evilTenant = "evil\vFORGED\x1b[31m"

// requireCleanOwnText is requireCleanLine for a path whose wrapped cause comes
// from pkg/core/zfscrypt, which prints dataset names itself. It removes the
// cause's text so that only what the site under test built is checked.
func requireCleanOwnText(t *testing.T, err, cause error, wantSubstr string) {
	t.Helper()
	if err == nil || cause == nil {
		t.Fatalf("err = %v, cause = %v, want both", err, cause)
	}
	requireCleanLine(t, errors.New(strings.Replace(err.Error(), cause.Error(), "<cause>", 1)), wantSubstr)
}

// failingPoolRead has a key ref and cannot read the pool.
type failingPoolRead struct{ *fakeRefStore }

func (failingPoolRead) GetPool(string) (string, error) { return "", errors.New("store unavailable") }

// failingPoolWrite records the key ref and cannot record the pool.
type failingPoolWrite struct{ *fakeRefStore }

func (failingPoolWrite) SetPool(string, string) error { return errors.New("store unavailable") }

// evilRefs is a store in which the box named evilValue is encrypted and
// placed on the given pool ("" records no pool).
func evilRefs(pool string) *fakeRefStore {
	return &fakeRefStore{
		refs:  map[string]zfskey.KeyRef{evilValue: {Scheme: zfskey.SchemeFile, URI: "/keys/a.key"}},
		pools: map[string]string{evilValue: pool},
	}
}

func TestEncryptionRootFor_ErrorsQuoteBoxAndPool(t *testing.T) {
	cases := []struct {
		name  string
		want  string
		setup func(h *encryptionHooks, pools *fakePools)
	}{
		{"pool read fails", "read the storage pool of", func(h *encryptionHooks, _ *fakePools) {
			h.refs = failingPoolRead{evilRefs("")}
		}},
		{"no pool recorded", "but no storage pool", func(h *encryptionHooks, _ *fakePools) {
			h.refs = evilRefs("")
		}},
		{"pool source read fails", "read storage pool", func(h *encryptionHooks, p *fakePools) {
			h.refs, p.sourceErr = evilRefs(evilValue), errors.New("incus unavailable")
		}},
		{"pool does not exist", "which does not exist", func(h *encryptionHooks, _ *fakePools) {
			h.refs = evilRefs(evilValue)
		}},
		{"pool has no source", "has no source dataset", func(h *encryptionHooks, p *fakePools) {
			h.refs, p.sources[evilValue] = evilRefs(evilValue), ""
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := testHooks(t, newZFSFake(), &fakeKeyProvider{}, nil)
			c.setup(h, h.pools.(*fakePools))

			_, _, _, err := h.encryptionRootFor(evilValue)

			requireCleanLine(t, err, c.want)
		})
	}
}

func TestEnsureTenantStorage_KeyErrorQuotesTheTenant(t *testing.T) {
	h := testHooks(t, newZFSFake(), &fakeKeyProvider{wrapErr: errors.New("custody down")}, nil)

	_, _, err := h.EnsureTenantStorage(context.Background(), evilTenant)

	requireCleanLine(t, err, "cannot obtain an encryption key for tenant")
}

func TestEnsureTenantDataset_ErrorsQuoteTheDataset(t *testing.T) {
	ctx := context.Background()
	boom := errors.New("exit status 2")
	run := func(z *zfsFake, dataset string) error {
		h := testHooks(t, z, &fakeKeyProvider{}, nil)
		_, err := h.ensureTenantDataset(ctx, dataset, aKey(t))
		return err
	}

	t.Run("existence check fails", func(t *testing.T) {
		requireCleanLine(t, run(newZFSFake(), "tank/tenants/"+evilValue), "check the tenant encryptionroot")
	})
	t.Run("parent cannot be prepared", func(t *testing.T) {
		z := newZFSFake()
		z.errs["create"] = boom
		requireCleanLine(t, run(z, "tank/tenants/"+evilTenant), "cannot prepare the tenant dataset root")
	})
	t.Run("create fails", func(t *testing.T) {
		z := newZFSFake()
		z.errs["create"] = boom
		// Directly under the pool root, so there is no parent to create.
		err := run(z, "tank/"+evilTenant)
		requireCleanOwnText(t, err, errors.Unwrap(err), "cannot create the tenant encryptionroot")
	})
	t.Run("encryption state unreadable", func(t *testing.T) {
		z := newZFSFake()
		z.datasetPresent("")
		z.errs["get"] = boom
		err := run(z, "tank/tenants/"+evilTenant)
		requireCleanOwnText(t, err, errors.Unwrap(err), "could not be read")
	})
	t.Run("not its own encryptionroot", func(t *testing.T) {
		z := newZFSFake()
		z.datasetPresent("-other")
		requireCleanLine(t, run(z, "tank/tenants/"+evilTenant), "not itself")
	})
}

func TestEnsureTenantPool_ErrorsQuotePoolAndDataset(t *testing.T) {
	ctx := context.Background()
	boom := errors.New("incus unavailable")
	cases := []struct {
		name  string
		want  string
		setup func(p *fakePools)
	}{
		{"pool read fails", "cannot read storage pool", func(p *fakePools) { p.sourceErr = boom }},
		{"pool sourced elsewhere", "already exists and is sourced at", func(p *fakePools) { p.sources[evilValue] = "tank/other" }},
		{"pool create fails", "cannot create storage pool", func(p *fakePools) { p.createErr = boom }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := testHooks(t, newZFSFake(), &fakeKeyProvider{}, nil)
			c.setup(h.pools.(*fakePools))

			err := h.ensureTenantPool(ctx, evilValue, evilValue, false)

			requireCleanLine(t, err, c.want)
		})
	}

	t.Run("rollback also fails", func(t *testing.T) {
		z := newZFSFake()
		z.errs["destroy"] = errors.New("exit status 1")
		h := testHooks(t, z, &fakeKeyProvider{}, nil)
		h.pools.(*fakePools).sourceErr = boom
		dataset := "tank/tenants/" + evilTenant

		err := h.ensureTenantPool(ctx, "pool-a", dataset, true)

		// The rollback failure is formatted with %v, so take its text from
		// the same call rather than from the error chain.
		requireCleanOwnText(t, err, h.zfs.Destroy(ctx, dataset), "also failed")
	})
}

func TestPreStart_ErrorsQuoteTheBoxName(t *testing.T) {
	cases := []struct {
		name     string
		want     string
		provider *fakeKeyProvider
		zfsErr   error
		pool     string
	}{
		{"state unresolvable", "resolve encryption state for", &fakeKeyProvider{}, nil, ""},
		{"key load fails", "cannot load the encryption key for", &fakeKeyProvider{loadErr: errors.New("custody down")}, nil, "pool-a"},
		{"unlock fails", "cannot unlock the dataset for", &fakeKeyProvider{}, errors.New("exit status 1"), "pool-a"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			z := newZFSFake()
			if c.zfsErr != nil {
				z.errs["load-key"] = c.zfsErr
			}
			c.provider.key = aKey(t)
			h := testHooks(t, z, c.provider, nil)
			h.refs = evilRefs(c.pool)
			h.pools.(*fakePools).sources["pool-a"] = "tank/tenants/alice"

			err := h.PreStart(context.Background(), evilValue)

			requireCleanLine(t, err, c.want)
		})
	}
}

func TestRecordPlacement_ErrorsQuoteBoxAndPool(t *testing.T) {
	cases := []struct {
		name string
		want string
		refs encryptionStateStore
		pool string
	}{
		{"no pool", "refusing to record", evilRefs(""), ""},
		{"key ref write fails", "record the encryption key ref for", &fakeRefStore{setErr: errors.New("store unavailable")}, evilValue},
		{"pool write fails", "but not its storage pool", failingPoolWrite{evilRefs("")}, evilValue},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := testHooks(t, newZFSFake(), &fakeKeyProvider{}, nil)
			h.refs = c.refs

			err := h.RecordPlacement(evilValue, zfskey.KeyRef{}, c.pool)

			requireCleanLine(t, err, c.want)
		})
	}
}

func TestIncusEncryptionState_CorruptRefErrorQuotesTheBoxName(t *testing.T) {
	s := incusEncryptionState{getConfig: func(string, string) (string, error) { return "{", nil }}

	_, _, err := s.GetKeyRef(evilValue)

	requireCleanLine(t, err, "corrupt key ref on")
}

func TestDestroyTenantStorage_ErrorsQuoteTenantPoolAndDataset(t *testing.T) {
	ctx := context.Background()
	boom := errors.New("exit status 1")
	run := func(z *zfsFake, deleteErr error) error {
		h := testHooks(t, z, &fakeKeyProvider{}, nil)
		h.pools.(*fakePools).deleteErr = deleteErr
		return h.DestroyTenantStorage(ctx, evilTenant)
	}

	t.Run("children unknown", func(t *testing.T) {
		z := newZFSFake() // `zfs list` fails
		err := run(z, nil)
		requireCleanOwnText(t, err, errors.Unwrap(err), "cannot determine whether tenant")
	})
	t.Run("still occupied", func(t *testing.T) {
		z := newZFSFake()
		z.datasetPresent("")
		z.stdout["list"] = "tank/tenants/" + evilTenant + "/box"
		requireCleanLine(t, run(z, nil), "still has container datasets under")
	})
	t.Run("pool delete fails", func(t *testing.T) {
		z := newZFSFake()
		z.datasetPresent("")
		requireCleanLine(t, run(z, errors.New("pool busy")), "could not delete storage pool")
	})
	t.Run("dataset destroy fails", func(t *testing.T) {
		z := newZFSFake()
		z.datasetPresent("")
		z.errs["destroy"] = boom
		err := run(z, nil)
		requireCleanOwnText(t, err, errors.Unwrap(err), "needs manual removal")
	})
}

func TestMigrationRef_ErrorsQuoteTheBoxName(t *testing.T) {
	cases := []struct {
		name string
		want string
		refs encryptionStateStore
	}{
		{"key ref read fails", "read the encryption key ref of", &fakeRefStore{err: errors.New("store unavailable")}},
		{"pool read fails", "read the storage pool of", failingPoolRead{evilRefs("")}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := testHooks(t, newZFSFake(), &fakeKeyProvider{}, nil)
			h.refs = c.refs

			_, _, _, err := h.migrationRef(evilValue)

			requireCleanLine(t, err, c.want)
		})
	}
}

func TestRecordAdoptedPlacement_ErrorQuotesTheBoxName(t *testing.T) {
	h := testHooks(t, newZFSFake(), &fakeKeyProvider{}, nil)
	h.refs = &fakeRefStore{setErr: errors.New("store unavailable")}
	s := &ContainerServer{encryption: h}

	err := s.recordAdoptedPlacement(&pb.AdoptMigratedContainerRequest{
		Username: evilValue, ZfsKeyRef: "{}", ZfsPool: "pool-a",
	})

	requireCleanLine(t, err, "record the encryption placement of adopted container")
}

func TestRecordRotation_ErrorQuotesTheBoxName(t *testing.T) {
	h := testHooks(t, newZFSFake(), &fakeKeyProvider{}, nil)
	refs := evilRefs("pool-a")
	refs.setErr = errors.New("store unavailable")
	h.refs = refs
	h.pools.(*fakePools).sources["pool-a"] = "tank/tenants/alice"

	_, err := h.recordRotation("tank/tenants/alice", zfskey.KeyRef{})

	requireCleanLine(t, err, "record the new key ref for")
}

func TestSnapshotPoolOf_ErrorQuotesTheBoxName(t *testing.T) {
	ops := &snapshotOps{poolFor: func(string) (string, error) { return "", errors.New("store unavailable") }}

	_, err := ops.poolOf(evilValue)

	requireCleanLine(t, err, "cannot determine which storage pool")
}
