package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/footprintai/containarium/internal/secrets"
	"github.com/footprintai/containarium/pkg/core/incus"
	coresecrets "github.com/footprintai/containarium/pkg/core/secrets"
)

// reconcilerFakeBoxes reports the state of the boxes it was told about.
type reconcilerFakeBoxes map[string]string

func (f reconcilerFakeBoxes) GetContainer(name string) (*incus.ContainerInfo, error) {
	state, ok := f[name]
	if !ok {
		return nil, errors.New("not found")
	}
	return &incus.ContainerInfo{State: state}, nil
}

// #4562: a box started outside the StartContainer RPC gets its secrets from
// the reconciler. That covers a tenant whose only tmpfs-backed secrets are
// compose-mode, not just one with file-mode secrets.
func TestSecretsReconciler_DeliversComposeOnlyTenants_Postgres(t *testing.T) {
	dsn := os.Getenv("CONTAINARIUM_TEST_DSN")
	if dsn == "" {
		t.Skip("set CONTAINARIUM_TEST_DSN to run this against Postgres (the store-integration lane does)")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)
	cipher, err := coresecrets.NewCipher(make([]byte, coresecrets.MasterKeySize))
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	store, err := secrets.NewStore(ctx, pool, cipher)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	prefix := fmt.Sprintf("r%d-%d-", os.Getpid(), time.Now().UnixNano())
	composeOnly, envOnly, stopped := prefix+"compose", prefix+"env", prefix+"stopped"
	t.Cleanup(func() { _, _ = pool.Exec(ctx, `DELETE FROM secrets WHERE username LIKE $1`, prefix+"%") })
	for user, delivery := range map[string]string{
		composeOnly: secrets.DeliveryCompose,
		envOnly:     secrets.DeliveryEnv,
		stopped:     secrets.DeliveryCompose,
	} {
		if _, err := store.Set(ctx, user, "DB_URL", "v", delivery); err != nil {
			t.Fatalf("Set %s: %v", user, err)
		}
	}

	delivered := map[string]*fakeSecretsBox{}
	stamp := func(ctx context.Context, username string) (stampResult, error) {
		rows, err := store.LoadAllForUserWithDelivery(ctx, username)
		if err != nil {
			return stampResult{}, err
		}
		box := &fakeSecretsBox{state: "Running"}
		delivered[username] = box
		return deliverSecretsToLXC(box, username+"-container", username, rows)
	}
	r := newSecretsReconciler(func() *secrets.Store { return store }, nil, stamp, 0)
	r.incus = reconcilerFakeBoxes{
		composeOnly + "-container": "Running",
		envOnly + "-container":     "Running",
		stopped + "-container":     "Stopped",
	}
	r.tick(ctx)

	if box := delivered[composeOnly]; box == nil || box.envFiles != 1 {
		t.Errorf("compose-only tenant: box = %+v, want its env file written once", box)
	}
	if _, ok := delivered[envOnly]; ok {
		t.Error("env-only tenant was re-stamped; incus config already survives a restart")
	}
	if _, ok := delivered[stopped]; ok {
		t.Error("stopped box was re-stamped")
	}
}
