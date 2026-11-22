package verify

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"iter"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// Records verifies 1 round of revocation records against the applied grants document, raised to the host's floor, and
// gives 1 verdict for each, in order. Apply reads [RecordVerdict.Kept], never the Outcome, to decide what it stores,
// because an Accepted copy that is the worse of its round is not kept. A record past the safety net is Refused with
// [ErrSafetyNet] and [bundle.ErrCap].
func (c *Checker) Records(ctx context.Context, round []Signed, now, reported time.Time) ([]RecordVerdict, error) {
	verdicts := make([]RecordVerdict, len(round))
	var pending []int
	for i, s := range round {
		if len(s.Raw) > commonv1.MaxRecordObject {
			verdicts[i].Verdict = oversize(len(s.Raw), commonv1.MaxRecordObject)
			continue
		}
		pending = append(pending, i)
	}
	if len(pending) == 0 {
		return verdicts, nil
	}
	applied, have, err := c.state.Applied(ctx)
	if err != nil {
		return nil, fmt.Errorf("verify: applied document: %w", err)
	}
	if !have {
		for _, i := range pending {
			verdicts[i].Verdict = Verdict{Deferred, ErrNoApplied}
		}
		return verdicts, nil
	}
	g, _ := applied.Grants()
	cands := candidates(g, bundle.RecordNamespaces()...)
	batch := make([]bundle.Parsed, 0, len(pending))
	at := make([]int, 0, len(pending))
	var kept []int
	for _, i := range pending {
		verified, err := c.verifyAny(ctx, round[i].Raw, round[i].Sigs, cands)
		if err != nil {
			if verdicts[i].Verdict, err = judgeRecord(err); err != nil {
				return nil, err
			}
			continue
		}
		rec, err := bundle.Parse(verified)
		if err != nil {
			// The signatures verified over bytes that do not parse, so the host keeps them as inert and out of its digest.
			verdicts[i] = RecordVerdict{Verdict: Verdict{Refused, err}, Kept: true, Namespace: verified.Namespace(), Signers: verified.Keys()}
			kept = append(kept, i)
			continue
		}
		batch, at = append(batch, rec), append(at, i)
	}
	if len(batch) == 0 && len(kept) == 0 {
		return verdicts, nil
	}
	floor, err := c.state.ThresholdFloor(ctx)
	if err != nil {
		return nil, fmt.Errorf("verify: threshold floor: %w", err)
	}
	floored, held := withFloor(g, floor), c.state.Records(ctx)
	admitted, declined, err := admit(g, floored, held, batch, at, verdicts, now, reported)
	if err != nil {
		return nil, err
	}
	if kept = append(kept, admitted...); len(kept) > 0 {
		if err := holdToNet(g, floored, held, round, verdicts, kept, declined, now); err != nil {
			return nil, err
		}
	}
	return verdicts, nil
}

// admit sets the verdict of each record of batch and returns the indices in round of the ones that the host keeps and of
// the ones that it declines to keep. A record that is spent by reported, or is for another server, is declined, and an
// inert copy of its ID takes its verdict.
func admit(g, floored bundle.Grants, held iter.Seq2[bundle.Stored, error], batch []bundle.Parsed, at []int, verdicts []RecordVerdict, now, reported time.Time) (kept, declined []int, err error) {
	if len(batch) == 0 {
		return nil, nil, nil
	}
	admissions, err := bundle.AdmitFrom(floored, held, batch, now)
	if err != nil {
		return nil, nil, fmt.Errorf("verify: records held: %w", err)
	}
	var bases *bundle.Bases
	for k, a := range admissions {
		v := &verdicts[at[k]]
		switch {
		case a.Held:
			v.Verdict = Verdict{Stale, a.Err}
		case a.Err != nil:
			v.Verdict = Verdict{Refused, a.Err}
		default:
			v.Verdict, v.Record = Verdict{Outcome: Accepted}, a.Record
		}
		// A copy that another of the round beat is the other's to keep, and a record for another server is not kept at all.
		rev, _ := batch[k].Revocation()
		if a.Held || a.Copy != k {
			continue
		}
		if !rev.AppliesTo(g) {
			declined = append(declined, at[k])
			continue
		}
		if bundle.Spent(rev, reported) {
			*v = RecordVerdict{Verdict: Verdict{Outcome: Accepted}}
			declined = append(declined, at[k])
			continue
		}
		v.Kept, v.Namespace, v.Signers = true, batch[k].Namespace(), batch[k].Keys()
		kept = append(kept, at[k])
		if Readmissible(a.Err) {
			fp, err := bundle.FootprintOf(rev)
			if err != nil {
				return nil, nil, fmt.Errorf("verify: a record that admission read: %w", err)
			}
			if bases == nil {
				bases = bundle.NewBases(g)
			}
			v.Basis = bases.Of(fp)
		}
	}
	return kept, declined, nil
}

// ReadmitBatch is the most refused records that 1 call of [Checker.Readmit] judges. Each call reads the store up to 7
// times ([bundle.ReadmitStored]), and each record is at most 64 KiB, so 64 bound the memory at 4 MiB.
const ReadmitBatch = 64

// Held is a record that the host keeps, for a readmission that judges it again: the copy as the walks read it, and the
// signatures that arrived with it.
type Held struct {
	bundle.Stored
	// Sigs are the armored signatures of the kept copy, as the host kept them. They are not verified.
	Sigs [][]byte
}

// Readmit admits again the records of batch, at most [ReadmitBatch], under the applied grants document raised to the
// host's floor, and gives each nil or why it refuses it. The caller calls it only once a document has applied forward,
// since a key that was an agent's before may be an admin key now. The caller makes each admitted record active before it
// judges the next batch.
func (c *Checker) Readmit(ctx context.Context, now time.Time, batch []Held) ([]error, error) {
	if len(batch) > ReadmitBatch {
		return nil, fmt.Errorf("verify: %d records to readmit at once, and a batch holds at most %d", len(batch), ReadmitBatch)
	}
	applied, have, err := c.state.Applied(ctx)
	if err != nil || !have {
		return nil, cmp.Or(err, ErrNoApplied)
	}
	g, _ := applied.Grants()
	floor, err := c.state.ThresholdFloor(ctx)
	if err != nil {
		return nil, fmt.Errorf("verify: threshold floor: %w", err)
	}
	stored, keys := make([]bundle.Stored, len(batch)), namespaceKeys{}
	for i, h := range batch {
		if stored[i], err = c.verifiedAgain(ctx, g, keys, h); err != nil {
			return nil, err
		}
	}
	admissions, err := bundle.ReadmitStored(withFloor(g, floor), stored, c.state.Records(ctx), now)
	if err != nil {
		return nil, fmt.Errorf("verify: records held: %w", err)
	}
	out := make([]error, len(admissions))
	for i, a := range admissions {
		out[i] = a.Err
	}
	return out, nil
}

// verifiedAgain is h's copy with, as signers, the stored ones and each key of h's namespace in g that signed one of h's
// signatures. Each signature goes to ssh-keygen on its own, so one that it refuses counts for nothing and sinks no
// other.
func (c *Checker) verifiedAgain(ctx context.Context, g bundle.Grants, keys namespaceKeys, h Held) (bundle.Stored, error) {
	if h.Namespace == bundle.NamespaceRevokeOwner || h.Load == nil {
		return h.Stored, nil
	}
	raw, err := h.Load()
	if err != nil || bundle.RecordID(raw) != h.ID {
		return h.Stored, nil //nolint:nilerr // a copy that does not load is ReadmitStored's to refuse as unloadable
	}
	fresh := freshSigners(keys.of(g, h.Namespace), h.Signers, h.Sigs)
	if len(fresh) == 0 {
		return h.Stored, nil
	}
	sigs, err := sshsig.Merge(h.Namespace, fresh, raw, nil, h.Sigs)
	if err != nil {
		return h.Stored, nil //nolint:nilerr // signatures that cannot be merged are none that count, and refuse nothing
	}
	signers := slices.Clone(h.Signers)
	for _, sig := range sigs {
		verified, err := c.verifier.VerifyAll(ctx, fresh, h.Namespace, raw, [][]byte{sig}, 1)
		switch {
		case errors.Is(err, sshsig.ErrCannotVerify), ctx.Err() != nil:
			return bundle.Stored{}, fmt.Errorf("verify: the signatures of a record held: %w", cmp.Or(err, ctx.Err()))
		case err == nil:
			signers = append(signers, verified.Keys()...)
		}
	}
	h.Signers = signers
	return h.Stored, nil
}

type namespaceKeys map[string]map[string]ssh.PublicKey

func (n namespaceKeys) of(g bundle.Grants, namespace string) map[string]ssh.PublicKey {
	byBlob, ok := n[namespace]
	if !ok {
		keys, _ := bundle.NamespaceKeys(g, namespace)
		byBlob = make(map[string]ssh.PublicKey, len(keys))
		for _, k := range keys {
			byBlob[string(k.Marshal())] = k
		}
		n[namespace] = byBlob
	}
	return byBlob
}

// freshSigners are the keys of byBlob that signed one of sigs and are not among held, each once. Keys are looked up by
// encoding, as a verifier trusts them, so a carried signature costs 1 lookup and not a comparison with each of up to
// 1,024 namespace keys.
func freshSigners(byBlob map[string]ssh.PublicKey, held []ssh.PublicKey, sigs [][]byte) []ssh.PublicKey {
	skip := make(map[string]bool, len(held)+len(sigs))
	for _, k := range held {
		skip[string(k.Marshal())] = true
	}
	var fresh []ssh.PublicKey
	for _, sig := range sigs {
		pk, err := sshsig.Signer(sig)
		if err != nil {
			continue
		}
		blob := string(pk.Marshal())
		if k, ok := byBlob[blob]; ok && !skip[blob] {
			skip[blob] = true
			fresh = append(fresh, k)
		}
	}
	return fresh
}

// RevocationState is what [Revocations] reads of the host's state.
type RevocationState interface {
	ThresholdFloor(ctx context.Context) (int, error)
	Records(ctx context.Context) iter.Seq2[bundle.Stored, error]
}

// Revocations is what a render of g revokes at now, with g's admin threshold raised to the host's floor. Every render
// reads it, so that after a revert a clear or a retire signed by fewer admin keys than the floor never lifts an entry
// that touches admin access.
func Revocations(ctx context.Context, st RevocationState, g bundle.Grants, now time.Time) (bundle.Revoked, error) {
	floor, err := st.ThresholdFloor(ctx)
	if err != nil {
		return bundle.Revoked{}, fmt.Errorf("verify: threshold floor: %w", err)
	}
	rev, err := bundle.RevokeFrom(withFloor(g, floor), st.Records(ctx), now)
	if err != nil {
		return bundle.Revoked{}, fmt.Errorf("verify: the revocations: %w", err)
	}
	return rev, nil
}

// withFloor is g with its admin threshold raised to the host's floor by [Floored], which every quorum check reads.
func withFloor(g bundle.Grants, floor int) bundle.Grants {
	admins, _ := bundle.NamespaceKeys(g, bundle.NamespaceGrants)
	g.AdminThreshold = uint64(Floored(int(g.AdminThreshold), floor, len(admins))) //nolint:gosec // G115: the threshold is at most 15, and a floor below it changes nothing
	return g
}
