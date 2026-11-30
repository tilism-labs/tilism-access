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

	"github.com/tilism-labs/tilism-access/internal/host/generation"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// Records verifies 1 round of revocation records against the applied grants document, raised to the host's floor, and
// gives 1 verdict for each, in order. Apply reads [RecordVerdict.Kept], never the Outcome, to decide what it stores,
// because an Accepted copy that is the worse of its round is not kept. A record past the safety net is Refused with
// [ErrSafetyNet], and while a held record does not load, one that its role's cap would refuse is Deferred with
// [ErrCapWaits].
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
	cur, have, err := c.state.AppliedCurrent(ctx)
	if err != nil {
		return nil, fmt.Errorf("verify: applied document: %w", err)
	}
	if !have {
		for _, i := range pending {
			verdicts[i].Verdict = Verdict{Deferred, ErrNoApplied}
		}
		return verdicts, nil
	}
	g, _ := cur.Doc.Grants()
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
	admitted, declined, err := admit(g, floored, held, &liveRead{live: c.live}, round, batch, at, verdicts, now, reported)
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

// ErrCapWaits is why a record that its role's cap would refuse is Deferred and not kept while the host holds a record that
// does not load, since the quarantined record may hold a retire that frees room.
var ErrCapWaits = errors.New("verify: the record waits, since its role's cap is full while a stored record that may free room does not load")

// admit sets the verdict of each record of batch and returns the indices in round of the ones that the host keeps and of
// the ones that it declines to keep. A record that is spent by reported, or is for another server, is declined, and an
// inert copy of its ID takes its verdict. So is a record that the cap refuses while a held record is quarantined, which is
// Deferred with [ErrCapWaits].
func admit(g, floored bundle.Grants, held iter.Seq2[bundle.Stored, error], live *liveRead, round []Signed, batch []bundle.Parsed, at []int, verdicts []RecordVerdict, now, reported time.Time) (kept, declined []int, err error) {
	if len(batch) == 0 {
		return nil, nil, nil
	}
	admissions, err := bundle.AdmitFrom(floored, held, batch, now, live.covering)
	if err != nil {
		return nil, nil, fmt.Errorf("verify: records held: %w", err)
	}
	var bases *bundle.Bases
	q := quarantine{held: held, live: live}
	for k, a := range admissions {
		v := &verdicts[at[k]]
		waits, err := q.capWaits(bundle.RecordID(round[at[k]].Raw), a.Err)
		if err != nil {
			return nil, nil, err
		}
		switch {
		case a.Held:
			v.Verdict = Verdict{Stale, a.Err}
		case waits:
			v.Verdict = Verdict{Deferred, capWaiting(a.Err)}
		case a.Err != nil:
			v.Verdict = Verdict{Refused, a.Err}
		default:
			v.Verdict, v.Record, v.exempt = Verdict{Outcome: Accepted}, a.Record, a.Exempt
		}
		// A copy that another of the round beat is the other's to keep, and a record for another server is not kept at all.
		rev, _ := batch[k].Revocation()
		if a.Held || a.Copy != k {
			continue
		}
		if waits || !rev.AppliesTo(g) {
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

// Readmit admits again the records of batch, at most [ReadmitBatch], under the applied grants document raised to the host's floor, and gives
// each nil or why it refuses it, where [ErrCapWaits] is deferred and no final verdict. The caller calls it only once a document has applied
// forward, since a key that was an agent's before may be an admin key now. The caller makes each admitted record active before it judges the
// next batch.
func (c *Checker) Readmit(ctx context.Context, now time.Time, batch []Held) ([]error, error) {
	if len(batch) > ReadmitBatch {
		return nil, fmt.Errorf("verify: %d records to readmit at once, and a batch holds at most %d", len(batch), ReadmitBatch)
	}
	cur, have, err := c.state.AppliedCurrent(ctx)
	if err != nil || !have {
		return nil, cmp.Or(err, ErrNoApplied)
	}
	g, _ := cur.Doc.Grants()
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
	held := c.state.Records(ctx)
	admissions, err := bundle.ReadmitStored(withFloor(g, floor), stored, held, now)
	if err != nil {
		return nil, fmt.Errorf("verify: records held: %w", err)
	}
	out := make([]error, len(admissions))
	q := quarantine{held: held, live: &liveRead{live: c.live}}
	for i, a := range admissions {
		waits, err := q.capWaits(stored[i].ID, a.Err)
		switch {
		case err != nil:
			return nil, err
		case waits:
			out[i] = capWaiting(a.Err)
		default:
			out[i] = a.Err
		}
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
	// AppliedCurrent is the applied document, which tells a host that has applied none, whose revoked set is empty,
	// from one whose live generation is gone.
	AppliedCurrent(ctx context.Context) (cur bundle.Current, ok bool, err error)
}

// LiveSet is what [Revocations] and admission read of the live generation: its revoked set, [generation.ErrNoneLive] when
// no generation is live, and an error for a set or a live link that does not read as written.
type LiveSet interface {
	LiveRevoked() bundle.RevokedSet
}

// DoubleFault is a render that a quarantined record meets while the live generation's revoked set cannot be read, so
// the host keeps the live generation and renders nothing new, a revert included. It wraps [bundle.ErrUnloadable] and
// Set.
type DoubleFault struct {
	Quarantined []string
	Set         error
}

func (e *DoubleFault) Error() string {
	return fmt.Sprintf("verify: %d records do not load and the live generation's revoked set cannot be read, so nothing renders: %v", len(e.Quarantined), e.Set)
}

func (e *DoubleFault) Unwrap() []error { return []error{bundle.ErrUnloadable, e.Set} }

// Revocations is what a render of g revokes at now, under g's admin threshold raised to the host's floor and, while a
// record does not load, around the revoked set that live gives. On an error the caller renders nothing and keeps the live
// generation. Only a [DoubleFault], which a live set past [bundle.MaxRevoked] is too, or [bundle.ErrRevokedFull] comes
// with what the render would revoke, which only ending a session may read.
func Revocations(ctx context.Context, st RevocationState, live LiveSet, g bundle.Grants, now time.Time) (bundle.Revoked, error) {
	floor, err := st.ThresholdFloor(ctx)
	if err != nil {
		return bundle.Revoked{}, fmt.Errorf("verify: threshold floor: %w", err)
	}
	rev, err := bundle.RevokeAround(withFloor(g, floor), st.Records(ctx), now, func(quarantined []string) bundle.RevokedSet {
		return func(yield func(bundle.Thing, error) bool) {
			for th, err := range live.LiveRevoked() {
				if errors.Is(err, generation.ErrNoneLive) {
					if err = noneLive(ctx, st, err); err == nil {
						return
					}
				}
				if err != nil {
					yield(bundle.Thing{}, &DoubleFault{Quarantined: quarantined, Set: err})
					return
				}
				if !yield(th, nil) {
					return
				}
			}
		}
	})
	switch {
	case NarrowsOnly(err):
		return rev, fmt.Errorf("verify: the revocations: %w", err)
	case err != nil:
		return bundle.Revoked{}, fmt.Errorf("verify: the revocations: %w", err)
	}
	return rev, nil
}

// RetiredTargets are the IDs, in order, of the records that st holds and that a retire ends under g at now, with g's
// admin threshold raised to the host's floor. A record that does not load is left out, as the digest leaves it out.
func RetiredTargets(ctx context.Context, st RevocationState, g bundle.Grants, now time.Time) ([]string, error) {
	floor, err := st.ThresholdFloor(ctx)
	if err != nil {
		return nil, fmt.Errorf("verify: threshold floor: %w", err)
	}
	set, err := bundle.DigestOf(withFloor(g, floor), st.Records(ctx), now)
	if err != nil {
		return nil, fmt.Errorf("verify: the retired records: %w", err)
	}
	return slices.Sorted(set.Retired()), nil
}

// NarrowsOnly reports whether err, of [Revocations], comes with what the render would revoke, which no render may use and
// which ending a session may: a [DoubleFault] or a full set ([bundle.ErrRevokedFull]).
func NarrowsOnly(err error) bool {
	var fault *DoubleFault
	return errors.As(err, &fault) || errors.Is(err, bundle.ErrRevokedFull)
}

// noneLive is the live set of a host with no live generation: the empty set, nil, while the host has applied no document,
// and otherwise a set that does not read.
func noneLive(ctx context.Context, st RevocationState, none error) error {
	switch _, applied, err := st.AppliedCurrent(ctx); {
	case err != nil:
		return fmt.Errorf("%w, and the applied document cannot be read: %w", none, err)
	case applied:
		return fmt.Errorf("%w, and a document is applied, so the generation that it made live is gone", none)
	}
	return nil
}

// quarantine walks held once, the first time a refusal for the cap asks, so a round that the cap refuses nothing costs no
// walk.
type quarantine struct {
	held  iter.Seq2[bundle.Stored, error]
	live  *liveRead
	known bool
	ids   map[string]bool
}

// capWaits reports whether a refusal for the cap on entries in force waits instead, which it does while a held record is
// quarantined. No quarantine defers a copy that replaces a quarantined record while the live generation's revoked set
// reads, since 2 replacing copies that each waited on the other's quarantine would wait for good.
func (q *quarantine) capWaits(id string, refused error) (bool, error) {
	if !errors.Is(refused, bundle.ErrCap) {
		return false, nil
	}
	if !q.known {
		q.ids = map[string]bool{}
		for st, err := range q.held {
			if err != nil {
				return false, fmt.Errorf("verify: records held: %w", err)
			}
			if st.Unloadable() {
				q.ids[st.ID] = true
			}
		}
		q.known = true
	}
	if q.ids[id] {
		return !q.live.reads(), nil
	}
	return len(q.ids) > 0, nil
}

func capWaiting(refused error) error { return fmt.Errorf("%w: %w", ErrCapWaits, refused) }

// withFloor is g with its admin threshold raised to the host's floor by [Floored], which every quorum check reads.
func withFloor(g bundle.Grants, floor int) bundle.Grants {
	admins, _ := bundle.NamespaceKeys(g, bundle.NamespaceGrants)
	g.AdminThreshold = uint64(Floored(int(g.AdminThreshold), floor, len(admins))) //nolint:gosec // G115: the threshold is at most 15, and a floor below it changes nothing
	return g
}
