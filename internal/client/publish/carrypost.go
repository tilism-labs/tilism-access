package publish

import (
	"bufio"
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

type refusedRecord struct {
	verdict recordVerdict
	lines   []string
	limits  string
}

// postCarried posts the records that pub's change signs again before the policy, so that no server enrolled under the policy
// misses a record the owner approved as kept. It returns nil only when each is stored or duplicate, or the owner chose to
// publish without the refused ones. A failed call stops the publish at once; a refusal stops it after the whole list is
// posted.
func (p Publisher) postCarried(ctx context.Context, service *svc.Service, paths localstate.Paths, s *keys.State, file string, pub publication, pl plan) error {
	var refused []refusedRecord
	servers := p.storedServers(ctx, paths)
	for batch := range slices.Chunk(pub.records, recordsPerCall) {
		entries := make([]*commonv1.Entry, len(batch))
		for i, r := range batch {
			entries[i] = r.Entry
		}
		verdicts, err := p.postEntries(ctx, service, s.Tenant, pl.call, paths.Owner, servers, entries)
		switch {
		case coordinator.Unauthenticated(err):
			return coordinator.RefusedToken("the upload of the records that this change signs again", pl.tokenRefused, err)
		case err != nil:
			return fmt.Errorf("the records that this change signs again could not be posted, so the policy is not sent. They are kept in %s with the signed pair, and tilism publish sends them again: %w", file, err)
		}
		for i, v := range verdicts {
			if !v.refused {
				continue
			}
			limits := v.capWords(batch[i].Entry, pl.threshold)
			lines, err := refusedLines(batch[i])
			if err != nil {
				return fmt.Errorf("the coordination service refused the record %s (%s), and this device can't describe what it carries (%w), so nothing is sent. %s", v.id, v.refusal, err, strings.TrimSpace(limits+" "+keptAdvice(file, pub)))
			}
			refused = append(refused, refusedRecord{verdict: v, lines: lines, limits: limits})
		}
	}
	if len(refused) == 0 {
		return nil
	}
	return p.stopForRefused(refused, file, pub)
}

// stopForRefused shows what each refused record carried and ends the publish with an error. With [Publisher.DropRefused] it
// asks the owner whether to publish without these records and returns nil only on a yes; an empty answer is a no.
func (p Publisher) stopForRefused(refused []refusedRecord, file string, pub publication) error {
	for _, r := range refused {
		say(p.Admin.Err, "The coordination service refused the record %s (%s), which carries:\n", r.verdict.id, r.verdict.refusal)
		for _, line := range r.lines {
			say(p.Admin.Err, "  %s\n", line)
		}
		if r.limits != "" {
			say(p.Admin.Err, "%s\n", r.limits)
		}
	}
	if !p.DropRefused {
		return fmt.Errorf("the coordination service refused records that this change signs again, so the policy is not sent. To publish without them, run tilism publish --drop-refused-records. %s", keptAdvice(file, pub))
	}
	if err := p.needTerminal("publishing without the records that the coordination service refused", "tilism publish --drop-refused-records"); err != nil {
		return err
	}
	switch yes, err := p.Admin.Confirm(bufio.NewReader(p.Admin.In), "Publish without these records?"); {
	case err != nil:
		return err
	case !yes:
		return fmt.Errorf("not confirmed, so nothing was sent. %s", keptAdvice(file, pub))
	}
	return nil
}

func keptAdvice(file string, pub publication) string {
	return fmt.Sprintf("The signed pair and its records are kept in %s, and tilism publish posts them again. To drop them, run tilism change cancel %s", file, changes.ID(pub.pair.GetPolicy().GetObject()))
}

// refusedLines are the lines of what rec carries, read from its own bytes because a retry has no plan to describe it from.
// The scope is the record's own, so a line may warn of more than lapses and never of less.
func refusedLines(rec changes.Record) ([]string, error) {
	draft, err := bundle.ParseDraft(bundle.KindRevokeOwner, rec.Entry.GetObject())
	if err != nil {
		return nil, err
	}
	rev, _ := draft.DraftRevocation()
	where := scopeWords(rev.Scope)
	n, err := namerOf(nil, []retiredRecord{{rev: rev}})
	if err != nil {
		return nil, err
	}
	var lines []string
	for i, t := range rev.Add.All() {
		who, what, err := n.words(t, entryPlace{entry: i})
		if err != nil {
			return nil, err
		}
		lines = append(lines, regainsHeadline(who, what, where))
	}
	for _, id := range rev.Retire.All() {
		lines = append(lines, "The retire of the record "+id+" stops ending it on "+where+" when this takes effect")
	}
	return lines, nil
}
