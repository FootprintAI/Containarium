//go:build integration

package server

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/proto"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// The Postgres WafPolicyStore against a real database:
//
//	CONTAINARIUM_TEST_DSN=postgres://... go test -tags=integration ./internal/server/
func TestWafPolicyStore_PostgresRoundTripSurvivesRestart(t *testing.T) {
	dsn := os.Getenv("CONTAINARIUM_TEST_DSN")
	if dsn == "" {
		t.Fatal("CONTAINARIUM_TEST_DSN is unset")
	}
	ctx := context.Background()
	open := func() (*pgxpool.Pool, WafPolicyStore) {
		t.Helper()
		pool, err := pgxpool.New(ctx, dsn)
		if err != nil {
			t.Fatal(err)
		}
		st, err := NewPostgresWafPolicyStore(ctx, pool)
		if err != nil {
			t.Fatal(err)
		}
		return pool, st
	}
	pool, st := open()
	if _, err := pool.Exec(ctx, `DELETE FROM tenant_waf_policies`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Get(ctx, "alice"); !errors.Is(err, ErrWafPolicyNotFound) {
		t.Fatalf("get missing: %v", err)
	}
	for _, p := range []*pb.TenantWafPolicy{
		{Tenant: "bob", Mode: pb.WafMode_WAF_MODE_OFF},
		{Tenant: "alice", Mode: pb.WafMode_WAF_MODE_DETECT},
	} {
		if err := st.Set(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	want := &pb.TenantWafPolicy{
		Tenant: "alice", Mode: pb.WafMode_WAF_MODE_BLOCK, FailureMode: pb.WafFailureMode_WAF_FAILURE_MODE_CLOSED,
		Ingress: true, IntraTenantPorts: []uint32{80, 8080}, ParanoiaLevel: 3, ExcludedRuleIds: []uint32{920350},
	}
	if err := st.Set(ctx, want); err != nil {
		t.Fatal(err)
	}
	pool.Close()

	pool, st = open()
	defer pool.Close()
	got, err := st.Get(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(got, want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
	list, err := st.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].GetTenant() != "alice" || list[1].GetTenant() != "bob" {
		t.Errorf("list: %v", list)
	}
	if err := st.Delete(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	if err := st.Delete(ctx, "alice"); err != nil {
		t.Errorf("second delete: %v", err)
	}
	if _, err := st.Get(ctx, "alice"); !errors.Is(err, ErrWafPolicyNotFound) {
		t.Errorf("get after delete: %v", err)
	}
}
