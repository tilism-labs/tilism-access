package verify

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// SyncSkew is how far a proof's `ts` may be from the host's clock, either way.
const SyncSkew = 10 * time.Minute

var (
	// ErrNotSync is a proof that does not count as a sync: its size, signature, parse or one of the fields compared
	// with the host's state failed. The text names the field.
	ErrNotSync = errors.New("verify: not a sync proof for this host")
	// ErrWithheld is a proof that verified and names another head than the applied one, so it is not a sync.
	// [SyncProof] returns the proof with it, for the withheld log line.
	ErrWithheld = errors.New("verify: the sync proof names a head that is not the applied one (withheld)")
)

type Expect struct {
	// Aud is the audience that the host writes for its tenant and its coordinator, which the proof's must equal byte for
	// byte.
	Aud  string
	Host string
	// Nonces are the host's last 2 report nonces, 1 of which the proof answers.
	Nonces []string
	// Records is the digest of the host's own verified records ([bundle.Set.Digest]).
	Records string
	// Now is the host's clock, which the proof's ts must be within [SyncSkew] of, and never the time mark, which a host
	// with sync keys raises no further than the last proof's ts plus 10 minutes. The zero value refuses every proof.
	Now time.Time
}

// SyncProof checks a sync proof and its armored signature against the sync keys of the applied grants document, and
// parses the proof only from the verified bytes. An error wraps [ErrNotSync] or [ErrWithheld] when the proof does not
// count as a sync, and [sshsig.ErrCannotVerify] alone when the signature could not be checked at all.
func (c *Checker) SyncProof(ctx context.Context, proof, sig []byte, want Expect) (bundle.SyncProof, error) {
	if len(proof) > bundle.MaxSyncProof {
		return bundle.SyncProof{}, fmt.Errorf("%w: %d bytes, over the %d that a proof may have", ErrNotSync, len(proof), bundle.MaxSyncProof)
	}
	cur, have, err := c.state.AppliedCurrent(ctx)
	switch {
	case err != nil:
		return bundle.SyncProof{}, fmt.Errorf("verify: applied document: %w", err)
	case !have:
		return bundle.SyncProof{}, ErrNoApplied
	}
	g, _ := cur.Doc.Grants()
	verified, err := c.verifyAny(ctx, proof, [][]byte{sig}, candidates(g, bundle.NamespaceSync))
	switch {
	case errors.Is(err, sshsig.ErrCannotVerify):
		return bundle.SyncProof{}, fmt.Errorf("verify: sync proof signature: %w", err)
	case err != nil:
		return bundle.SyncProof{}, fmt.Errorf("%w: %w", ErrNotSync, err)
	}
	parsed, err := bundle.Parse(verified)
	if err != nil {
		return bundle.SyncProof{}, fmt.Errorf("%w: %w", ErrNotSync, err)
	}
	p, _ := parsed.SyncProof()
	ts := time.Unix(int64(p.TS), 0) //nolint:gosec // G115: the decoder holds ts to 2^53-1
	notSync := func(why string) (bundle.SyncProof, error) {
		return bundle.SyncProof{}, fmt.Errorf("%w: %s", ErrNotSync, why)
	}
	switch {
	case p.Aud != want.Aud:
		return notSync("aud is not this host's coordinator")
	case p.Host != want.Host:
		return notSync("host is not this server")
	case !slices.Contains(want.Nonces, p.Nonce):
		return notSync("nonce is not 1 of the last 2 reports")
	case want.Now.Sub(ts) > SyncSkew || ts.Sub(want.Now) > SyncSkew:
		return notSync(fmt.Sprintf("ts is more than %v from this host's clock", SyncSkew))
	case p.HeadHash != cur.Doc.Hash() || p.HeadVersion != g.Version:
		return p, ErrWithheld
	case p.Records != want.Records:
		return notSync("records is not the digest of this host's records")
	}
	return p, nil
}
