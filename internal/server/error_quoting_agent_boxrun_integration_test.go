//go:build integration

package server

import (
	"context"
	"testing"
)

// #3984: a stored run that no longer decodes is reported with its id quoted.
func TestPostgresCrewRunStore_DecodeErrorQuotesTheRunID(t *testing.T) {
	pool := testPool(t)
	freshSchema(t, pool)
	ctx := context.Background()
	s, err := NewPostgresCrewRunStore(ctx, pool)
	if err != nil {
		t.Fatalf("NewPostgresCrewRunStore: %v", err)
	}
	// crewId is a string field, so a number does not decode.
	if _, err := pool.Exec(ctx, `INSERT INTO crew_runs (id, run) VALUES ($1, '{"crewId": 5}')`, evilValue); err != nil {
		t.Fatalf("insert: %v", err)
	}

	_, _, err = s.Get(ctx, evilValue)

	requireCleanLine(t, err, "unmarshal crew run")
}
