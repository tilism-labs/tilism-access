package publish

import (
	"context"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/signer"
)

// resends is what 1 run of the app's recovery has already sent again, so that it sends each recorded publish and each grants
// document at most once. Both maps are keyed by hash, because the drops and the recovery publish each carry 1 grants document
// for every server.
type resends struct{ publishHashes, answeredGrantHashes map[string]bool } //nolint:unused // answeredGrantHashes, which no step takes yet

// afterFollow is the 1 function that every run of the app's recovery takes after it follows the head. It sends nothing and
// writes nothing, so sent is not read and s is read for the account alone.
func (p Publisher) afterFollow(ctx context.Context, run appRecoverRun, c appChoice, s *keys.State, dev deviceSigner, _ *resends) (appChoice, recoveryView, error) {
	held, known, err := dev.follow(ctx)
	if err != nil {
		return appChoice{}, recoveryView{}, err
	}
	service, err := s.Service()
	if err != nil {
		return appChoice{}, recoveryView{}, err
	}
	chain := signer.LinksOf(signerChain(ctx, c.v, fetcher(service, s.Tenant, run.tokens.Read), c.head, nil))
	return c, recoveryView{head: c.head, chain: chain, held: held, heldKnown: known}, nil
}

// landedDrops sends the recorded grants documents of landed drops again with their recorded signatures and then posts the cuts.
// The coordination service takes a document or record that it holds already as a duplicate, so a rerun sends nothing new.
func (p Publisher) landedDrops(ctx context.Context, run appRecoverRun, c appChoice, s *keys.State) error {
	if s.Recovery == nil || s.Recovery.Drops == nil || !s.Recovery.Drops.Signed || c.head.Hash() != s.Recovery.Drops.Hash {
		return nil
	}
	d := *s.Recovery.Drops
	r, err := p.appRevocation(run, s, c)
	if err != nil {
		return err
	}
	pub, err := recordedPublication(run.paths.Owner, d, run.backup)
	if err != nil {
		return err
	}
	if _, err := r.p.sendGrants(ctx, r.service, run.paths, r.s, c.head.Doc(), pub, r.read.Call); err != nil {
		return cutsUnposted(err)
	}
	return r.postCuts(ctx, run.paths.Owner, d)
}

// postAll posts the recorded records ids in their order and stops at the first that the coordination service does not store or
// hold already. A rerun signs nothing, because the record holds their signatures.
func (r revocation) postAll(ctx context.Context, dir string, ids []string) error {
	for _, id := range ids {
		e, err := keys.RecoveryEntry(dir, id, keys.RecordEntry)
		if err != nil {
			return err
		}
		if err := r.post(ctx, record{entry: e}); err != nil {
			return fmt.Errorf("the record %s of the drops: %w", id, err)
		}
	}
	return nil
}
