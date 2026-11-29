package publish

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// keepFunc is the owner's choice of what the carry signs again, true only for an item that the plan carries.
type keepFunc = func(id string, retire bool, index int) bool

// carryHeadlines are the lines that lead the description of a change that drops a key that signs records. The words are the
// decoder's for the same input, so that every device shows the owner the same text.
func carryHeadlines(change bundle.CarryChange, plan bundle.Plan, signers map[string][]ssh.PublicKey, keep keepFunc) ([]string, error) {
	h := headliner{dropped: bundle.NewDroppedKeys(change.Dropped), signers: signers, keep: keep, who: map[string]bool{}, servers: map[string]bool{}}
	h.judged, h.unjudged = planServers(plan)
	for _, rec := range plan.Records {
		before := len(h.headlines)
		for i, e := range rec.Entries {
			if err := h.entry(rec, i, e); err != nil {
				return nil, err
			}
		}
		if len(h.headlines) > before {
			h.noteRecord(rec)
		}
	}
	return h.lines(), nil
}

// headlines are the [carryHeadlines] of the carry, and none for a nil carry. An item is headlined unless a signed record
// carries its target, and while the keep is off ([Publisher.keepsCarry]) every lapse is headlined.
func (c *carry) headlines() ([]string, error) {
	if c == nil {
		return nil, nil
	}
	keep, err := c.targetKeep()
	if err != nil {
		return nil, err
	}
	signers := make(map[string][]ssh.PublicKey, len(c.records))
	for _, rec := range c.records {
		signers[rec.ID] = rec.Signers
	}
	return carryHeadlines(c.change, c.plan, signers, keep)
}

type headliner struct {
	dropped          bundle.DroppedKeys
	signers          map[string][]ssh.PublicKey
	keep             keepFunc
	judged, unjudged []string

	headlines    []string
	who, servers map[string]bool
	later        bool
	keys         []string
	belowNeed    bool
}

func (h *headliner) entry(rec bundle.DroppedRecord, i int, e bundle.EntryVerdict) error {
	if !e.Counts {
		return nil
	}
	who, what, err := entryWords(e.Target)
	if err != nil {
		return fmt.Errorf("the entry %d of the record %s can't be named, so nothing was signed: %w", i, rec.ID, err)
	}
	kept := e.Carried && h.keep(rec.ID, false, i)
	if stops, later := lapses(rec, e.Verdict, kept); len(stops) > 0 || later {
		reach := serverReach{named: stops, later: later, judged: rec.Judged, unjudged: rec.Unjudged, complement: true}
		h.add(who+" regains "+what+" on "+serversText(reach)+" when this takes effect", who, stops, later)
	}
	if len(rec.Unjudged) > 0 {
		h.add(who+" may regain "+what+" on "+serversText(serverReach{named: rec.Unjudged}), who, rec.Unjudged, false)
	}
	return nil
}

func (h *headliner) add(headline, who string, servers []string, later bool) {
	h.headlines = append(h.headlines, headline)
	h.who[who] = true
	for _, s := range servers {
		h.servers[s] = true
	}
	h.later = h.later || later
}

func (h *headliner) noteRecord(rec bundle.DroppedRecord) {
	h.belowNeed = h.belowNeed || rec.Case == bundle.CaseBelowNeed
	for _, s := range h.signers[rec.ID] {
		if h.dropped.Signed(rec.Role, []ssh.PublicKey{s}) {
			if fp := ssh.FingerprintSHA256(s); !slices.Contains(h.keys, fp) {
				h.keys = append(h.keys, fp)
			}
		}
	}
}

func (h *headliner) lines() []string {
	if len(h.headlines) == 0 {
		return nil
	}
	joined := strings.Join(h.headlines, "; ") + "."
	if len(h.headlines) <= maxHeadlines {
		return []string{joined}
	}
	only := " revocations that only "
	if h.belowNeed {
		only = " revocations that "
	}
	reach := serverReach{named: slices.Sorted(maps.Keys(h.servers)), later: h.later, judged: h.judged, unjudged: h.unjudged}
	count := strconv.Itoa(len(h.headlines)) + only + strings.Join(h.keys, " or ") + " signed stop when this takes effect" + givingBack(len(h.who), reach) + "."
	return []string{count, joined}
}

// lapses are the servers where an entry stops being revoked when this change takes effect, and whether it also stops on every
// server enrolled later. It is the decoder's rule over the facts that the plan computes, so that Go adds no rule of its own.
func lapses(rec bundle.DroppedRecord, v bundle.Verdict, kept bool) (servers []string, later bool) {
	tenant := rec.Scope == names.ScopeTenant
	tenantKept := tenant && kept && rec.CoversScope(v.CarryOn)
	later = tenant && len(v.ActedOn) > 0 && !tenantKept && v.LapsesSomewhere
	if !kept {
		return v.LapsesOn, later
	}
	return slices.DeleteFunc(slices.Clone(v.LapsesOn), func(s string) bool { return slices.Contains(v.CarryOn, s) }), later
}

func planServers(plan bundle.Plan) (judged, unjudged []string) {
	seenJudged, seenUnjudged := map[string]bool{}, map[string]bool{}
	for _, rec := range plan.Records {
		for _, s := range rec.Judged {
			seenJudged[s] = true
		}
		for _, s := range rec.Unjudged {
			seenUnjudged[s] = true
		}
	}
	for s := range seenJudged {
		delete(seenUnjudged, s)
	}
	return slices.Sorted(maps.Keys(seenJudged)), slices.Sorted(maps.Keys(seenUnjudged))
}
