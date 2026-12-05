package publish

import (
	"context"
	"fmt"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/held"
	"github.com/tilism-labs/tilism-access/internal/client/kept"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/names"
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
// verdict ([held.Settle]), because a refusal would repeat. A call that fails or answers another number of results settles
// nothing. Each record that the service took is kept for status or queued ([Publisher.keptOrQueued]) and settled only after
// that, and a keep that fails never fails the post.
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
	var took []*commonv1.Entry
	var tookIDs []string
	for i, e := range entries {
		id := bundle.RecordID(e.GetObject())
		verdicts[i] = recordVerdict{id: id, refused: results[i].GetVerdict() == ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, refusal: results[i].GetRefusal()}
		if v := results[i].GetVerdict(); v == ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED || v == ownerv1.UploadVerdict_UPLOAD_VERDICT_DUPLICATE {
			took, tookIDs = append(took, e), append(tookIDs, id)
			continue
		}
		p.settle(owner, id)
	}
	// A record that the service took joins the records that status judges each host by, so that a service that takes it and
	// withholds it from a host shows on this device.
	if !p.keptOrQueued(owner, tenant, took) {
		return verdicts, nil
	}
	for _, id := range tookIDs {
		p.settle(owner, id)
	}
	return verdicts, nil
}

// settle moves the record with ID id out of the unposted ones ([held.Settle]), and says a move that fails, which leaves it
// unposted so that the next publish posts it again.
func (p Publisher) settle(owner, id string) {
	if err := held.Settle(owner, id); err != nil {
		say(p.Admin.Err, "this device could not mark the record %s as posted, so tilism publish posts it again: %v\n", id, err)
	}
}

// postsFull is the line said before this device signs posts while its own posts fill the room that the kept set keeps them
// in ([kept.PostedRoom]). It never stops the signature, because a cap never blocks a revocation.
func (p Publisher) postsFull(owner string, posts []kept.Post) {
	if len(posts) == 0 {
		return
	}
	switch pool, stubs := kept.PostedRoom(owner, posts); {
	case !pool:
	case stubs:
		say(p.Admin.Err, "The revocations that this device posted fill the room that it keeps them in and the room of their IDs, so tilism status can't check the servers that this one is for until a policy drops the keys that signed them, whose carry packs their entries into fewer records. It is signed and posted all the same.\n")
	default:
		say(p.Admin.Err, "The revocations that this device posted fill the room that it keeps them in, so tilism status can't check the servers that this one is for until a policy drops the keys that signed them, whose carry packs their entries into fewer records. It is signed and posted all the same.\n")
	}
}

// postsOf is records, the bytes of owner records that this device is about to sign, as the posts of [Publisher.postsFull]. A
// record that does not read as an owner record counts as one of the tenant.
func postsOf(records [][]byte) []kept.Post {
	posts := make([]kept.Post, len(records))
	for i, raw := range records {
		posts[i] = kept.Post{Scope: names.ScopeTenant, Size: len(raw)}
		if draft, err := bundle.ParseDraft(bundle.KindRevokeOwner, raw); err == nil {
			if rev, ok := draft.DraftRevocation(); ok {
				posts[i].Scope = rev.Scope
			}
		}
	}
	return posts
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
		e, err := r.Entry()
		if err != nil {
			say(p.Admin.Err, "tilism publish did not post the held revocation %s: %v\n", r.ID, err)
			continue
		}
		entries = append(entries, e)
	}
	return entries
}
