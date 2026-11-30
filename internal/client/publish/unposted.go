package publish

import (
	"context"
	"fmt"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/held"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const (
	recordsPerCall = commonv1.MaxPostRecords
	// callsPerPublish bounds the calls that 1 publish makes for the records that it holds, so that a store that something else
	// filled costs a publish [recordsPerCall] times this many records and no more. The rest wait for the next publish.
	callsPerPublish = 16
)

type recordVerdict struct {
	id      string
	refused bool
	refusal ownerv1.Refusal
}

// postEntries sends entries, at most [recordsPerCall] records of 1 tenant, in 1 call and settles each record that got a
// verdict ([held.Settle]), whatever the verdict, because a refusal is one that posting again would repeat. A call that
// fails, or that answers another number of results than records, settles nothing, so every record is sent again next run.
func (p Publisher) postEntries(ctx context.Context, service *svc.Service, tenant string, call coordinator.Signer, owner string, entries []*commonv1.Entry) ([]recordVerdict, error) {
	resp, err := coordinator.PostRecords(ctx, service, tenant, call, entries)
	if err != nil {
		return nil, fmt.Errorf("the call to the coordination service failed: %w", err)
	}
	results := resp.GetResults()
	if len(results) != len(entries) {
		noun := "records"
		if len(entries) == 1 {
			noun = "record"
		}
		return nil, fmt.Errorf("the coordination service answered %d results to %d %s, so nothing is known about them", len(results), len(entries), noun)
	}
	verdicts := make([]recordVerdict, len(entries))
	for i, e := range entries {
		id := bundle.RecordID(e.GetObject())
		verdicts[i] = recordVerdict{id: id, refused: results[i].GetVerdict() == ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, refusal: results[i].GetRefusal()}
		if err := held.Settle(owner, id); err != nil {
			say(p.Admin.Err, "this device could not mark the record %s as posted, so tilism publish posts it again: %v\n", id, err)
		}
	}
	return verdicts, nil
}

// postUnposted posts, oldest first, the held records of this device that the coordination service has given no verdict on,
// before a later publish plans. Nothing waits for the policy, because a revocation that waited would leave a revoked key
// trusted for longer, and a call that fails never fails the publish.
func (p Publisher) postUnposted(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State) error {
	recs, skipped, err := held.Unposted(paths.Owner, s.Tenant)
	if err != nil {
		say(p.Admin.Err, "tilism publish could not read the revocations that this device holds, so it posts none of them: %v\n", err)
		return nil
	}
	for _, f := range skipped {
		say(p.Admin.Err, "tilism publish did not post the held file %s: %v\n", canon.Quote([]byte(f.File)), f.Why)
	}
	if len(recs) == 0 {
		return nil
	}
	key, err := p.Admin.OpenReadKey(ctx, paths.Owner, *s)
	if err != nil {
		return err
	}
	thisRun := recs[:min(len(recs), recordsPerCall*callsPerPublish)]
	for batch := range slices.Chunk(thisRun, recordsPerCall) {
		entries := p.unpostedEntries(batch)
		if len(entries) == 0 {
			continue
		}
		verdicts, err := p.postEntries(ctx, service, s.Tenant, key.Call, paths.Owner, entries)
		if err != nil {
			say(p.Admin.Err, "tilism publish could not post the revocations that this device holds (%v). They stay held, and the publish goes on.\n", err)
			return nil
		}
		for i, v := range verdicts {
			if v.refused {
				say(p.Admin.Err, "The coordination service refused the revocation that this device held, %s, for %s. Hosts that took it by push keep their own verdict.\n", v.id, v.refusal)
			}
			// The head that this device recorded can be behind the one that the coordinator judges a held record by, so the
			// threshold is left unknown.
			if limits := v.capWords(entries[i], 0); limits != "" {
				say(p.Admin.Err, "%s\n", limits)
			}
		}
	}
	switch waiting := len(recs) - len(thisRun); waiting {
	case 0:
	case 1:
		say(p.Admin.Out, "1 held revocation waits for the next publish.\n")
	default:
		say(p.Admin.Out, "%d held revocations wait for the next publish.\n", waiting)
	}
	return nil
}

// unpostedEntries is the records of batch as the entries that a call sends. A record whose line does not parse is said
// and left out, and the rest of the batch still goes.
func (p Publisher) unpostedEntries(batch []held.Record) []*commonv1.Entry {
	entries := make([]*commonv1.Entry, 0, len(batch))
	for _, r := range batch {
		env, err := wire.Parse(r.Line)
		if err != nil {
			say(p.Admin.Err, "tilism publish did not post the held revocation %s: %v\n", r.ID, err)
			continue
		}
		entries = append(entries, &commonv1.Entry{Object: env.Object, Sigs: env.Sigs})
	}
	return entries
}
