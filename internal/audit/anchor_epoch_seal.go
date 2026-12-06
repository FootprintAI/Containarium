package audit

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"path/filepath"
)

// #3772 3b: epochs before the current one are sealed history. Their database
// rows are gone (the database was recreated or restored), so they are not
// compared with it. What can be checked is that the external copies of an old
// epoch (its bucket prefix, its timestamp tokens) hold exactly what the epoch's
// archive holds, and the archive is itself pinned by the sha256 in the break
// record. A checkpoint in an old epoch's copy that the archive lacks is the
// unexplained kind and fails.

// SealedEpochFinding is one failure or warning about an earlier epoch.
type SealedEpochFinding struct {
	Epoch      int
	Checkpoint int64
	Detail     string
}

// SealedEpochReport is the result of checking the epochs before the current one.
type SealedEpochReport struct {
	Failures []SealedEpochFinding
	Warnings []SealedEpochFinding
	// Epochs is how many sealed epochs were looked at.
	Epochs int
}

// OK reports whether there are no failures.
func (r SealedEpochReport) OK() bool { return len(r.Failures) == 0 }

// sealedEpoch is one earlier epoch and what its archive says it held.
type sealedEpoch struct {
	epoch   int
	problem string // non-empty: the archive cannot vouch for the epoch
	roots   map[int64][]string
}

// sealedEpochs lists the epochs before the current one, newest first. The
// break at position i of VerifyBreaks started epoch current-i, and its archive
// is the file of epoch current-i-1.
func (f *FileSink) sealedEpochs() ([]sealedEpoch, error) {
	cur, err := f.CurrentEpoch()
	if err != nil {
		return nil, err
	}
	checks, err := f.VerifyBreaks()
	if err != nil {
		return nil, err
	}
	var out []sealedEpoch
	for k := cur - 1; k >= 1; k-- {
		i := cur - 1 - k
		se := sealedEpoch{epoch: k}
		switch {
		case i >= len(checks):
			se.problem = fmt.Sprintf("the archive of epoch %d cannot be reached because a later archive is missing or unverified", k)
		case checks[i].Problem != "":
			se.problem = fmt.Sprintf("the archive of epoch %d is not verified: %s", k, checks[i].Problem)
		default:
			se.roots = map[int64][]string{}
			for _, a := range checks[i].Anchors {
				se.roots[a.Checkpoint] = append(se.roots[a.Checkpoint], a.Root)
			}
		}
		out = append(out, se)
	}
	return out, nil
}

func holds(roots []string, root string) bool {
	for _, r := range roots {
		if r == root {
			return true
		}
	}
	return false
}

// VerifySealedEpochsAgainstBucket checks, for each earlier epoch, that the
// bucket prefix of that epoch holds only anchors the verified archive holds.
// An archive anchor missing from the bucket is a warning: the upload may never
// have happened. bucketAt returns the bucket view of one epoch.
func VerifySealedEpochsAgainstBucket(ctx context.Context, local *FileSink, bucketAt func(epoch int) AnchorBucket) (SealedEpochReport, error) {
	var r SealedEpochReport
	eps, err := local.sealedEpochs()
	if err != nil {
		return r, err
	}
	for _, se := range eps {
		r.Epochs++
		if se.problem != "" {
			r.Failures = append(r.Failures, SealedEpochFinding{Epoch: se.epoch, Detail: se.problem})
			continue
		}
		cps, _, err := bucketAt(se.epoch).ListCheckpoints(ctx)
		if err != nil {
			return r, err
		}
		inBucket := map[int64]bool{}
		for _, b := range cps {
			inBucket[b.Checkpoint] = true
			switch {
			case b.Problem != "":
				r.Failures = append(r.Failures, SealedEpochFinding{Epoch: se.epoch, Checkpoint: b.Checkpoint, Detail: b.Problem})
			case len(se.roots[b.Checkpoint]) == 0:
				r.Failures = append(r.Failures, SealedEpochFinding{Epoch: se.epoch, Checkpoint: b.Checkpoint,
					Detail: "the bucket holds this checkpoint but the epoch's archive does not hold it"})
			case !holds(se.roots[b.Checkpoint], b.Root):
				r.Failures = append(r.Failures, SealedEpochFinding{Epoch: se.epoch, Checkpoint: b.Checkpoint,
					Detail: "the bucket records a different root than the epoch's archive"})
			}
		}
		if n := missingFrom(se.roots, inBucket); n > 0 {
			r.Warnings = append(r.Warnings, SealedEpochFinding{Epoch: se.epoch,
				Detail: fmt.Sprintf("%d checkpoint(s) of this epoch are in the archive but not in the bucket (an upload that never succeeded, or a different bucket prefix)", n)})
		}
	}
	return r, nil
}

func missingFrom(roots map[int64][]string, have map[int64]bool) int {
	n := 0
	for cp := range roots {
		if !have[cp] {
			n++
		}
	}
	return n
}

// VerifySealedEpochsAgainstTSA checks, for each earlier epoch, that every
// timestamp token in its directory is signed by a trusted TSA over a record the
// verified archive holds. Archive anchors with no token are not reported: a
// token is optional per checkpoint.
func VerifySealedEpochsAgainstTSA(ctx context.Context, local *FileSink, trust *x509.CertPool) (SealedEpochReport, error) {
	var r SealedEpochReport
	eps, err := local.sealedEpochs()
	if err != nil {
		return r, err
	}
	for _, se := range eps {
		r.Epochs++
		if se.problem != "" {
			r.Failures = append(r.Failures, SealedEpochFinding{Epoch: se.epoch, Detail: se.problem})
			continue
		}
		dir := TSATokenDirForEpoch(local.path, se.epoch)
		cps, _, err := listTSATokens(dir)
		if err != nil {
			return r, err
		}
		for _, cp := range cps {
			roots := se.roots[cp]
			if len(roots) == 0 {
				r.Failures = append(r.Failures, SealedEpochFinding{Epoch: se.epoch, Checkpoint: cp,
					Detail: "a timestamp token exists for this checkpoint but the epoch's archive does not hold it"})
				continue
			}
			token, err := readTokenFile(filepath.Join(dir, tsaTokenName(cp)))
			if errors.Is(err, ErrTSATokenInvalid) {
				r.Failures = append(r.Failures, SealedEpochFinding{Epoch: se.epoch, Checkpoint: cp, Detail: err.Error()})
				continue
			}
			if err != nil {
				return r, fmt.Errorf("audit: read timestamp token for checkpoint %d of epoch %d: %w", cp, se.epoch, err)
			}
			info, err := verifyTSATokenSignature(token, trust)
			if err != nil {
				r.Failures = append(r.Failures, SealedEpochFinding{Epoch: se.epoch, Checkpoint: cp, Detail: err.Error()})
				continue
			}
			for _, root := range roots {
				if string(AnchorRecordDigest(cp, root)) != string(info.Imprint) {
					r.Failures = append(r.Failures, SealedEpochFinding{Epoch: se.epoch, Checkpoint: cp,
						Detail: "the archived record differs from the one the TSA stamped: the line was edited after anchoring"})
					break
				}
			}
		}
	}
	return r, nil
}
