package zfscrypt

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/footprintai/containarium/pkg/core/zfskey"
)

type failingRunner struct{}

func (failingRunner) Run(context.Context, []byte, ...string) (string, string, error) {
	return "", "", errors.New("exit status 1")
}

// A dataset name can carry ESC (validateDataset rejects only whitespace, a
// leading dash and a bare pool), so every error that names one must quote it
// (#4044). zfs's own stderr is a separate diagnostic and is empty here.
func TestErrorsQuoteDatasetNames(t *testing.T) {
	const ds = "tank/evil\x1b[31m"
	m, ctx := NewManager(failingRunner{}), context.Background()
	var noKey zfskey.Key
	errs := map[string]error{
		"create with empty key": m.CreateEncrypted(ctx, ds, noKey),
		"rewrap with empty key": m.ChangeKey(ctx, ds, noKey),
		"load empty key":        m.LoadKey(ctx, ds, noKey),
		"unload key":            m.UnloadKey(ctx, ds),
		"destroy":               m.Destroy(ctx, ds),
	}
	_, errs["keystatus"] = m.KeyStatus(ctx, ds)
	_, errs["encryptionroot"] = m.EncryptionRoot(ctx, ds)
	_, errs["exists"] = m.Exists(ctx, ds)
	_, errs["snapshot create"] = m.Snapshot(ctx, ds, "s1")
	_, errs["snapshot list"] = m.ListSnapshots(ctx, ds)
	errs["snapshot destroy"] = m.DestroySnapshot(ctx, ds+"@s1")
	errs["rollback"] = m.RollbackToSnapshot(ctx, ds+"@s1", false)
	_, errs["children"] = m.HasChildren(ctx, ds)
	errs["ensure parent"] = m.EnsureParent(ctx, ds+"/child")
	errs["inspectable"] = m.EnsureInspectable(ctx, ds+"@s1")
	_, _, errs["usage"] = m.SnapshotUsage(ctx, ds+"@s1")
	for name, err := range errs {
		if err == nil {
			t.Errorf("%s: no error, so nothing was checked", name)
			continue
		}
		if strings.ContainsAny(err.Error(), "\x1b\n") {
			t.Errorf("%s: raw control byte in %q", name, err.Error())
		}
	}
}
