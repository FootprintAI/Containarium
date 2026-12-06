package audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const epochBucketURI = "gs://example-bucket/audit-anchors"

func epochBucketSetup(t *testing.T, g *fakeGcloud, file *FileSink) (RootSink, *GCSAnchorSink) {
	t.Helper()
	sink, bucket, err := AnchorSinkFor(file, epochBucketURI, func(uri string) (*GCSAnchorSink, error) { return newGCSAnchorSink(uri, g.run) })
	if err != nil {
		t.Fatal(err)
	}
	return sink, bucket
}

// #3772 3b: epochs are numbered. Epoch 1 is a file with no break.
func TestNewEpoch_NumbersTheEpochs(t *testing.T) {
	s, _ := newEpochSink(t, 10, 20)
	if e, err := s.CurrentEpoch(); err != nil || e != 1 {
		t.Fatalf("before any break: epoch %d, %v; want 1", e, err)
	}
	b, err := s.NewEpoch(epochOpts())
	if err != nil || b.Epoch != 2 {
		t.Fatalf("first break: %+v, %v; want epoch 2", b, err)
	}
	if e, _ := s.CurrentEpoch(); e != 2 {
		t.Fatalf("after the first break: epoch %d, want 2", e)
	}
	if err := s.PublishRoot(context.Background(), 3, "r3"); err != nil {
		t.Fatal(err)
	}
	later := epochOpts()
	later.Now = func() time.Time { return epochTestNow.Add(time.Hour) }
	b, err = s.NewEpoch(later)
	if err != nil || b.Epoch != 3 {
		t.Fatalf("second break: %+v, %v; want epoch 3", b, err)
	}
	if e, _ := s.CurrentEpoch(); e != 3 {
		t.Fatalf("after the second break: epoch %d, want 3", e)
	}
}

// A break written before epochs were numbered is the first break: epoch 2.
func TestCurrentEpoch_ABreakWithoutANumberIsEpoch2(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a")
	line := `{"kind":"epoch_break","at":"2026-12-02T10:30:00Z","actor":"a","reason":"r","archived_to":"x","archived_sha256":"y","last_checkpoint":1,"last_root":"r"}` + "\n"
	if err := os.WriteFile(path, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := NewFileSink(path)
	if err != nil {
		t.Fatal(err)
	}
	if e, err := s.CurrentEpoch(); err != nil || e != 2 {
		t.Fatalf("epoch %d, %v; want 2", e, err)
	}
}

// The reason for numbering: epoch 2 restarts at low checkpoints, and the
// bucket keys objects by checkpoint. It must publish under its own prefix, not
// collide with epoch 1's objects or inherit its "last published".
func TestBucket_PublishesANewEpochUnderItsOwnPrefix(t *testing.T) {
	ctx := context.Background()
	g := newFakeGcloud()
	file := tempSink(t)
	tee, bucket := epochBucketSetup(t, g, file)
	for _, cp := range []int64{10, 20, 1036} {
		if err := tee.PublishRoot(ctx, cp, "old-"+itoa(cp)); err != nil {
			t.Fatal(err)
		}
	}
	epoch1 := g.objectURIs()
	if _, err := file.NewEpoch(epochOpts()); err != nil {
		t.Fatal(err)
	}

	if _, _, ok, err := bucket.LastPublished(ctx); err != nil || ok {
		t.Fatalf("bucket LastPublished right after a break: ok %v, %v; want nothing anchored in the new epoch", ok, err)
	}
	// Checkpoint 10 again, with another root: a conflict in epoch 1's namespace.
	if err := tee.PublishRoot(ctx, 10, "new-10"); err != nil {
		t.Fatalf("publish in the new epoch: %v", err)
	}
	var added []string
	have := map[string]bool{}
	for _, u := range epoch1 {
		have[u] = true
	}
	for _, u := range g.objectURIs() {
		if !have[u] {
			added = append(added, u)
		}
	}
	want := "gs://example-bucket/audit-anchors/epoch-2/00000000000000000010.json"
	if len(added) != 1 || added[0] != want {
		t.Fatalf("new objects = %v, want exactly %s", added, want)
	}
	for _, u := range epoch1 {
		if !strings.Contains(string(g.objects[u]), "old-") {
			t.Errorf("epoch 1 object %s changed: %s", u, g.objects[u])
		}
	}
	if cp, root, ok, err := bucket.LastPublished(ctx); err != nil || !ok || cp != 10 || root != "new-10" {
		t.Fatalf("LastPublished = %d %q %v %v", cp, root, ok, err)
	}
}

// Epoch 1's own listing must not read epoch 2's objects as its anchors, with
// either shape of `gcloud storage ls` (nested objects, or a directory line).
func TestBucket_AnEarlierEpochListsOnlyItsOwnObjects(t *testing.T) {
	ctx := context.Background()
	g := newFakeGcloud()
	file := tempSink(t)
	tee, bucket := epochBucketSetup(t, g, file)
	if err := tee.PublishRoot(ctx, 1036, "old"); err != nil {
		t.Fatal(err)
	}
	if _, err := file.NewEpoch(epochOpts()); err != nil {
		t.Fatal(err)
	}
	if err := tee.PublishRoot(ctx, 7, "new"); err != nil {
		t.Fatal(err)
	}
	run := func(c context.Context, in []byte, args ...string) (string, error) {
		out, err := g.run(c, in, args...)
		if err == nil && len(args) > 1 && args[1] == "ls" {
			out += "gs://example-bucket/audit-anchors/epoch-2/\n"
		}
		return out, err
	}
	old, err := newGCSAnchorSink(epochBucketURI, run)
	if err != nil {
		t.Fatal(err)
	}
	cps, unrecognised, err := old.AtEpoch(1).ListCheckpoints(ctx)
	if err != nil || len(cps) != 1 || cps[0].Checkpoint != 1036 || len(unrecognised) != 0 {
		t.Fatalf("epoch 1: %+v, unrecognised %v, %v; want only checkpoint 1036", cps, unrecognised, err)
	}
	cps, unrecognised, err = bucket.AtEpoch(2).ListCheckpoints(ctx)
	if err != nil || len(cps) != 1 || cps[0].Checkpoint != 7 || len(unrecognised) != 0 {
		t.Fatalf("epoch 2: %+v, unrecognised %v, %v; want only checkpoint 7", cps, unrecognised, err)
	}
}

func TestTSA_AnEpochStoresItsTokensInItsOwnDirectory(t *testing.T) {
	a := newValidTestTSA(t, "a")
	file, sink, _ := newTSAFixture(t, a, a)
	ctx := context.Background()
	tee := NewTeeSink(file, sink)
	if err := tee.PublishRoot(ctx, 10, "old-10"); err != nil {
		t.Fatal(err)
	}
	if _, err := file.NewEpoch(epochOpts()); err != nil {
		t.Fatal(err)
	}
	if _, _, ok, err := sink.LastPublished(ctx); err != nil || ok {
		t.Fatalf("LastPublished right after a break: ok %v, %v; want nothing stamped yet", ok, err)
	}
	if err := tee.PublishRoot(ctx, 10, "new-10"); err != nil {
		t.Fatalf("publish in the new epoch: %v", err)
	}
	base := TSATokenDir(file.path)
	for _, p := range []string{
		filepath.Join(base, "00000000000000000010.tsr"),
		filepath.Join(base, "epoch-2", "00000000000000000010.tsr"),
	} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("expected token %s: %v", p, err)
		}
	}
	if got, want := sink.TokenDir(), filepath.Join(base, "epoch-2"); got != want {
		t.Errorf("TokenDir = %q, want %q", got, want)
	}
	// Epoch 1's directory lists its own token only.
	cps, unrecognised, err := listTSATokens(base)
	if err != nil || len(cps) != 1 || len(unrecognised) != 0 {
		t.Fatalf("epoch 1 listing: %v, unrecognised %v, %v", cps, unrecognised, err)
	}
}
