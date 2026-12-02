package audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// bucketAtEpoch is how the verifier reaches an earlier epoch's prefix.
func bucketAtEpoch(b *GCSAnchorSink) func(int) AnchorBucket {
	return func(e int) AnchorBucket { return b.AtEpoch(e) }
}

// An anchored epoch 1 (10, 20), then a break and one anchor in epoch 2.
func sealedFixture(t *testing.T) (*fakeGcloud, *FileSink, *GCSAnchorSink, EpochBreak) {
	t.Helper()
	ctx := context.Background()
	g := newFakeGcloud()
	file := tempSink(t)
	tee, bucket := epochBucketSetup(t, g, file)
	for _, cp := range []int64{10, 20} {
		if err := tee.PublishRoot(ctx, cp, "old-"+itoa(cp)); err != nil {
			t.Fatal(err)
		}
	}
	b, err := file.NewEpoch(epochOpts())
	if err != nil {
		t.Fatal(err)
	}
	if err := tee.PublishRoot(ctx, 3, "new-3"); err != nil {
		t.Fatal(err)
	}
	return g, file, bucket, b
}

const epoch1Prefix = "gs://example-bucket/audit-anchors/"

func hasDetail(fs []SealedEpochFinding, sub string) bool {
	for _, f := range fs {
		if strings.Contains(f.Detail, sub) {
			return true
		}
	}
	return false
}

// #3772 3b: an earlier epoch is sealed history. The bucket's copy of it must be
// what the verified archive holds; the database, which was reset, is not asked.
func TestSealedBucket_MatchingHistoryIsClean(t *testing.T) {
	_, file, bucket, _ := sealedFixture(t)
	r, err := VerifySealedEpochsAgainstBucket(context.Background(), file, bucketAtEpoch(bucket))
	if err != nil || len(r.Failures) != 0 || len(r.Warnings) != 0 || r.Epochs != 1 {
		t.Fatalf("report %+v, err %v; want one clean sealed epoch", r, err)
	}
}

func TestSealedBucket_NoBreakIsNothingToCheck(t *testing.T) {
	file := tempSink(t)
	r, err := VerifySealedEpochsAgainstBucket(context.Background(), file, func(int) AnchorBucket { t.Fatal("no bucket read expected"); return nil })
	if err != nil || r.Epochs != 0 || len(r.Failures) != 0 {
		t.Fatalf("report %+v, err %v", r, err)
	}
}

// A checkpoint in epoch 1's bucket that the archive does not hold is the
// unexplained kind: planted, or an anchor the archive lost.
func TestSealedBucket_AnObjectTheArchiveLacksFails(t *testing.T) {
	g, file, bucket, _ := sealedFixture(t)
	g.objects[epoch1Prefix+"00000000000000000999.json"] = []byte(`{"checkpoint":999,"root":"planted"}` + "\n")
	r, err := VerifySealedEpochsAgainstBucket(context.Background(), file, bucketAtEpoch(bucket))
	if err != nil || !hasDetail(r.Failures, "archive does not hold") {
		t.Fatalf("report %+v, err %v; want a failure naming the planted checkpoint", r, err)
	}
}

func TestSealedBucket_ADifferentRootFails(t *testing.T) {
	g, file, bucket, _ := sealedFixture(t)
	g.objects[epoch1Prefix+"00000000000000000020.json"] = []byte(`{"checkpoint":20,"root":"rewritten"}` + "\n")
	r, _ := VerifySealedEpochsAgainstBucket(context.Background(), file, bucketAtEpoch(bucket))
	if !hasDetail(r.Failures, "different root") {
		t.Fatalf("report %+v; want a different-root failure", r)
	}
}

func TestSealedBucket_AnArchiveAnchorMissingFromTheBucketIsOnlyAWarning(t *testing.T) {
	g, file, bucket, _ := sealedFixture(t)
	delete(g.objects, epoch1Prefix+"00000000000000000010.json")
	r, _ := VerifySealedEpochsAgainstBucket(context.Background(), file, bucketAtEpoch(bucket))
	if len(r.Failures) != 0 || !hasDetail(r.Warnings, "not in the bucket") {
		t.Fatalf("report %+v; want a warning only", r)
	}
}

// If the archive no longer matches its sha256 nothing it says can be trusted,
// so the epoch fails instead of being compared with it.
func TestSealedBucket_AnUnverifiedArchiveFails(t *testing.T) {
	g, file, bucket, b := sealedFixture(t)
	// An empty epoch 1 in the bucket: only the archive guard can fail it.
	delete(g.objects, epoch1Prefix+"00000000000000000010.json")
	delete(g.objects, epoch1Prefix+"00000000000000000020.json")
	if err := os.Remove(b.ArchivedTo); err != nil {
		t.Fatal(err)
	}
	r, _ := VerifySealedEpochsAgainstBucket(context.Background(), file, bucketAtEpoch(bucket))
	if !hasDetail(r.Failures, "not verified") {
		t.Fatalf("report %+v; want a failure about the archive", r)
	}
}

func TestSealedBucket_FollowsEveryEarlierEpoch(t *testing.T) {
	ctx := context.Background()
	g, file, bucket, _ := sealedFixture(t)
	tee, _ := epochBucketSetup(t, g, file) // a second view on the same file and fake bucket
	later := epochOpts()
	later.Now = func() time.Time { return epochTestNow.Add(time.Hour) }
	if _, err := file.NewEpoch(later); err != nil {
		t.Fatal(err)
	}
	if err := tee.PublishRoot(ctx, 1, "newer-1"); err != nil {
		t.Fatal(err)
	}
	r, err := VerifySealedEpochsAgainstBucket(ctx, file, bucketAtEpoch(bucket))
	if err != nil || r.Epochs != 2 || len(r.Failures) != 0 {
		t.Fatalf("report %+v, err %v; want 2 clean sealed epochs", r, err)
	}
	g.objects[epoch1Prefix+"epoch-2/00000000000000000777.json"] = []byte(`{"checkpoint":777,"root":"planted"}` + "\n")
	r, _ = VerifySealedEpochsAgainstBucket(ctx, file, bucketAtEpoch(bucket))
	if len(r.Failures) != 1 || r.Failures[0].Epoch != 2 {
		t.Fatalf("report %+v; want one failure in epoch 2", r)
	}
}

func sealedTSAFixture(t *testing.T) (*FileSink, *TSAAnchorSink, *testTSA) {
	t.Helper()
	a := newValidTestTSA(t, "a")
	file, sink, _ := newTSAFixture(t, a, a)
	tee := NewTeeSink(file, sink)
	for _, cp := range []int64{10, 20} {
		if err := tee.PublishRoot(context.Background(), cp, "old-"+itoa(cp)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := file.NewEpoch(epochOpts()); err != nil {
		t.Fatal(err)
	}
	if err := tee.PublishRoot(context.Background(), 3, "new-3"); err != nil {
		t.Fatal(err)
	}
	return file, sink, a
}

func TestSealedTSA_MatchingHistoryIsClean(t *testing.T) {
	file, _, a := sealedTSAFixture(t)
	r, err := VerifySealedEpochsAgainstTSA(context.Background(), file, a.pool())
	if err != nil || len(r.Failures) != 0 || r.Epochs != 1 {
		t.Fatalf("report %+v, err %v; want one clean sealed epoch", r, err)
	}
}

func TestSealedTSA_ATokenForARecordTheArchiveLacksFails(t *testing.T) {
	file, sink, a := sealedTSAFixture(t)
	dir := TSATokenDirForEpoch(file.path, 1)
	tok := a.token(t, AnchorRecordDigest(30, "x"), time.Now())
	if err := writeTokenOnce(dir, filepath.Join(dir, tsaTokenName(30)), tok); err != nil {
		t.Fatal(err)
	}
	_ = sink
	r, err := VerifySealedEpochsAgainstTSA(context.Background(), file, a.pool())
	if err != nil || !hasDetail(r.Failures, "archive does not hold") {
		t.Fatalf("report %+v, err %v", r, err)
	}
}

func TestSealedTSA_ATokenForAnotherRecordFails(t *testing.T) {
	file, _, a := sealedTSAFixture(t)
	dir := TSATokenDirForEpoch(file.path, 1)
	p := filepath.Join(dir, tsaTokenName(10))
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := writeTokenOnce(dir, p, a.token(t, AnchorRecordDigest(10, "other"), time.Now())); err != nil {
		t.Fatal(err)
	}
	r, _ := VerifySealedEpochsAgainstTSA(context.Background(), file, a.pool())
	if !hasDetail(r.Failures, "differs") {
		t.Fatalf("report %+v; want an imprint-mismatch failure", r)
	}
}

func TestSealedTSA_AnUntrustedSignerFails(t *testing.T) {
	file, _, _ := sealedTSAFixture(t)
	other := newValidTestTSA(t, "other")
	r, _ := VerifySealedEpochsAgainstTSA(context.Background(), file, other.pool())
	if len(r.Failures) == 0 {
		t.Fatalf("report %+v; want failures for tokens signed by a TSA outside the trust bundle", r)
	}
}
