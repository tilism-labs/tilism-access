package publish

import (
	"fmt"
	"slices"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

const (
	// unjudgedLine is what the owner reads of a drop whose records could not be judged ([carry.unjudged]).
	unjudgedLine = "This drops a key that signs records and carries none of its records, so its revocations, if it signed any, can stop reaching servers enrolled after this change and stop acting on admin access and in their retires."
)

// ownerRoom is the entries of the coordinator's owner room of 1 server, which the carried entries of a rotation of the
// narrowing key can fill.
var ownerRoom, _, _ = bundle.StoredRoom("owner")

// caseText is what a case does to what lapses, which follows "The dropped key's record <ID>". A case that it lacks is an error
// of the listing, so that a new case is worded before it is shown.
var caseText = map[bundle.CarryCase]string{
	bundle.CaseNoSigner:  " has no signer left: no key of its role in the new policy signed it, so it reaches no server enrolled under the new policy, it stops counting at the routine CA, and every entry and retire of it lapses unless a record pair keeps it.",
	bundle.CaseBelowNeed: " is below its need: keys of its role in the new policy signed it, but fewer than an entry or a retire's target needs, so its entries that touch admin access and the retires whose price it no longer meets lapse, and its other entries still act.",
}

// listing writes nothing when it fails, and an error is an item that can't be worded, which ends the publish before the owner is
// asked.
func (c *carry) listing(naming carryNames, keep itemKeep) ([]string, error) {
	if c.unjudged != nil {
		return []string{unjudgedLine}, nil //nolint:nilerr // records that could not be judged are a line to show, and never fail a removal
	}
	var lines []string
	for _, rec := range c.plan.Records {
		does, ok := caseText[rec.Case]
		if !ok {
			return nil, fmt.Errorf("the record %s can't be described, so nothing was signed: the case %d has no words", rec.ID, rec.Case)
		}
		lines = append(lines, "The dropped key's record "+rec.ID+does)
		for i, e := range rec.Entries {
			if !e.Counts {
				continue
			}
			who, what, err := naming.words(rec.ID, i, e.Target)
			if err != nil {
				return nil, fmt.Errorf("the entry %d of the record %s can't be named, so nothing was signed: %w", i, rec.ID, err)
			}
			line, err := itemLine(rec, "An entry revokes "+who+" ("+what+")"+entryFields(e.Target)+".", e.Verdict, keep(rec.ID, false, i))
			if err != nil {
				return nil, err
			}
			lines = append(lines, line)
		}
		for i, r := range rec.Retires {
			retired, err := c.retireLines(naming, rec, r, keep(rec.ID, true, i))
			if err != nil {
				return nil, fmt.Errorf("the retire %d of the record %s can't be described, so nothing was signed: %w", i, rec.ID, err)
			}
			lines = append(lines, retired...)
		}
		lines = append(lines, skipLines(rec)...)
	}
	return lines, nil
}

func (c *carry) notes(pairs []bundle.Revocation) []string {
	if len(c.plan.Records) == 0 {
		return nil
	}
	return slices.Concat(c.droppedRoleLines(), c.ownerRoomLines(pairs))
}

func itemLine(rec bundle.DroppedRecord, sentence string, v bundle.Verdict, k keptItem) (string, error) {
	var status string
	switch {
	case k.atTenant(rec, v):
		status = " is kept at tenant scope"
	case k.kept:
		status = " is kept on " + serversText(serverReach{named: v.CarryOn, judged: rec.Judged, complement: true})
	case v.Reason == bundle.ReasonNone:
		status = " is carried and dropped from every record pair"
	default:
		reason, err := reasonText(v)
		if err != nil {
			return "", fmt.Errorf("the record %s: %w", rec.ID, err)
		}
		status = " is not carried, because " + reason
	}
	if len(v.ActedOn) > 0 {
		status += ", and it acted under the stored policy on " + serversText(serverReach{named: v.ActedOn, judged: rec.Judged, complement: true})
	} else {
		status += ", and it never acted under the stored policy on a judged server"
	}
	return sentence + " It" + status + ".", nil
}

// reasonText is why an item is not carried, in the decoder's words. A reason that the plan does not give a listed item is an
// error, so that a new reason is worded before it is shown.
func reasonText(v bundle.Verdict) (string, error) {
	switch v.Reason {
	case bundle.ReasonThreshold:
		return "an admin_threshold is above 1", nil
	case bundle.ReasonTargetNotServed:
		return "the coordinator does not serve its target", nil
	case bundle.ReasonNoJudgedServer:
		return "no server of its scope is judged", nil
	case bundle.ReasonDidNotAct:
		return "it did not act under the stored policy on " + v.ReasonServer, nil
	case bundle.ReasonRenderSkips:
		return "the new grants of its server would skip it on " + v.ReasonServer, nil
	case bundle.ReasonOwnerRow:
		return "the owner may not revoke it by the new grants of " + v.ReasonServer, nil
	case bundle.ReasonNone, bundle.ReasonExpired:
	}
	return "", fmt.Errorf("the reason %d has no words", v.Reason)
}

// retireLines gives nothing back for a retire whose target the coordinator does not serve, because whether it acted can't be
// judged without its target.
func (c *carry) retireLines(naming carryNames, rec bundle.DroppedRecord, r bundle.RetireVerdict, k keptItem) ([]string, error) {
	target, served, err := c.retireTarget(r)
	if err != nil {
		return nil, err
	}
	if !served {
		line, err := itemLine(rec, "A retire ends the record "+r.Target+", which the coordinator does not serve.", r.Verdict, k)
		return []string{line}, err
	}
	var holds []string
	for i, t := range target.Add.All() {
		who, what, err := naming.words(r.Target, i, t)
		if err != nil {
			return nil, err
		}
		holds = append(holds, who+" ("+what+")"+entryFields(t))
	}
	holding := "no entry, only " + retireCount(target.Retire.Len())
	if len(holds) > 0 {
		holding = strings.Join(holds, "; ")
	}
	line, err := itemLine(rec, "A retire ends the record "+r.Target+" of the role "+target.Role+", which applies on "+scopeWords(target.Scope)+" and holds "+holding+".", r.Verdict, k)
	if err != nil {
		return nil, err
	}
	lost, err := c.lostAgain(naming, rec, r, target, k)
	lines := []string{line}
	for _, l := range lost {
		lines = append(lines, l+".")
	}
	return lines, err
}

// retireTarget is the record that r ends, as the coordinator served it, and served is false when it serves none. An error is
// a served target that does not read.
func (c *carry) retireTarget(r bundle.RetireVerdict) (target bundle.Revocation, served bool, err error) {
	e := c.entries[r.Target]
	if e == nil {
		return bundle.Revocation{}, false, nil
	}
	target, err = readNamed(e.GetObject())
	return target, true, err
}

// lostAgain are the lines "<who> loses <what> again on <servers>", with no full stop, of a retire r that acted and stops
// acting, 1 for each entry of target that still counts by the plan's clock, 7 days of grace included.
func (c *carry) lostAgain(naming carryNames, rec bundle.DroppedRecord, r bundle.RetireVerdict, target bundle.Revocation, k keptItem) ([]string, error) {
	stops, later := lapses(rec, r.Verdict, k)
	if len(stops) == 0 && !later {
		return nil, nil
	}
	reach := serversText(serverReach{named: stops, later: later, judged: rec.Judged, unjudged: rec.Unjudged, complement: true})
	var lines []string
	for i, t := range target.Add.All() {
		// [bundle.Spent] judges only not_after against the clock, so a record of t alone is spent exactly when t stops counting.
		if bundle.Spent(bundle.Revocation{Add: bundle.NewList(t)}, c.now) {
			continue
		}
		who, what, err := naming.words(r.Target, i, t)
		if err != nil {
			return nil, err
		}
		lines = append(lines, who+" loses "+what+" again on "+reach)
	}
	return lines, nil
}

// retireHeadlines is the [carry.lostAgain] lines of the retires whose target is an agent or delegated record, joined by `; ` on
// 1 line of their own that the count headline does not count. It is none when no such retire stops acting.
func (c *carry) retireHeadlines(naming carryNames, keep itemKeep) ([]string, error) {
	var headlines []string
	for _, rec := range c.plan.Records {
		for i, r := range rec.Retires {
			target, served, err := c.retireTarget(r)
			if err != nil {
				return nil, fmt.Errorf("the retire %d of the record %s can't be described, so nothing was signed: %w", i, rec.ID, err)
			}
			if !served || !bundle.SharedRoom(target.Role) {
				continue
			}
			lost, err := c.lostAgain(naming, rec, r, target, keep(rec.ID, true, i))
			if err != nil {
				return nil, fmt.Errorf("the retire %d of the record %s can't be described, so nothing was signed: %w", i, rec.ID, err)
			}
			headlines = append(headlines, lost...)
		}
	}
	if len(headlines) == 0 {
		return nil, nil
	}
	return []string{strings.Join(headlines, "; ") + "."}, nil
}

// stoppingRetires counts the retires of the listed records that acted under head and stop acting, each once however many
// entries their targets hold.
func (c *carry) stoppingRetires(keep itemKeep) int {
	n := 0
	for _, rec := range c.plan.Records {
		for i, r := range rec.Retires {
			if stops, later := lapses(rec, r.Verdict, keep(rec.ID, true, i)); len(stops) > 0 || later {
				n++
			}
		}
	}
	return n
}

func retireCount(n int) string {
	if n == 1 {
		return "1 retire"
	}
	return fmt.Sprintf("%d retires", n)
}

func scopeWords(scope string) string {
	if server, ok := strings.CutPrefix(scope, names.ScopeServerPrefix); ok {
		return "the server " + server
	}
	return everyServer
}

func skipLines(rec bundle.DroppedRecord) []string {
	var order []string
	servers := map[string][]string{}
	for _, s := range rec.Skipped {
		if _, ok := servers[s.By]; !ok {
			order = append(order, s.By)
		}
		servers[s.By] = append(servers[s.By], s.Server)
	}
	lines := make([]string, len(order))
	for i, by := range order {
		ended := "a retire that acted under the stored policy ended it"
		if by != "" {
			ended = "the retire in the record " + by + " ends it"
		}
		lines[i] = "It is skipped on " + serversText(serverReach{named: servers[by], judged: rec.Judged, complement: true}) + ", where " + ended + "."
	}
	return lines
}

func (c *carry) droppedRoleLines() []string {
	has := func(role string) bool {
		return slices.ContainsFunc(c.change.Dropped, func(d bundle.DroppedKey) bool { return d.Role == role })
	}
	var lines []string
	if has("narrowing") {
		lines = append(lines, "The narrowing key is dropped, and a carried entry of it can act on a server that refused it for its cap.")
	}
	if has("narrowing") || has("agent") {
		lines = append(lines, "A carried entry of the narrowing key or a read key can act on a server that refused its record for another entry, where it never took effect.")
	}
	return lines
}

// ownerRoomLines names the servers whose owner room the carried entries fill: those where the owner records of pairs give
// [ownerRoom] entries or more, the tenant's scope included. It counts only the carried entries, because a helper can't see how
// full the room is already.
func (c *carry) ownerRoomLines(pairs []bundle.Revocation) []string {
	tenant, byServer := 0, map[string]int{}
	for _, p := range pairs {
		if server, ok := strings.CutPrefix(p.Scope, names.ScopeServerPrefix); ok {
			byServer[server] += p.Add.Len()
		} else {
			tenant += p.Add.Len()
		}
	}
	var full []string
	for _, s := range c.servers {
		if s.InNext && tenant+byServer[s.Name] >= ownerRoom {
			full = append(full, s.Name)
		}
	}
	if len(full) == 0 {
		return nil
	}
	slices.Sort(full)
	judged, unjudged := planServers(c.plan)
	return []string{"The carried entries for " + serversText(serverReach{named: full, judged: judged, unjudged: unjudged, complement: true}) + " reach " + signer.WithCommas(ownerRoom) + ", which fills the owner room there, so later owner records there are refused with Cap."}
}
