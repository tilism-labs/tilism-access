package publish

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/client/jsondoc"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// dropsFacts is the structured part of the drops object that the owner reads before the yes, which `key revoke --json`
// prints too. It is built from what the lines are built from, never from the lines' text, so a change to a line's words
// changes no key.
type dropsFacts struct {
	Devices        []droppedDeviceDoc `json:"devices"`
	Keys           []droppedKeyDoc    `json:"keys"`
	KeptBreakGlass []keptKeyDoc       `json:"kept_break_glass"`
	Agents         []string           `json:"agents"`
	// Revouched and NotRevouched are the servers that the change signs a host key document of again and those that it
	// can't. A recovery's drops run no re-vouch, so they print both as `[]`.
	Revouched    []revouchedDoc `json:"revouched"`
	NotRevouched []string       `json:"not_revouched"`
	Carried      []byWhoDoc     `json:"carried"`
	Regains      []byWhoDoc     `json:"regains"`
	LosesAgain   []byWhoDoc     `json:"loses_again"`
	// Short is that the lines are short or that the lists by who passed the object's share of the document, and either empties
	// what it counts.
	Short bool `json:"short"`
}

type droppedDeviceDoc struct {
	Label string `json:"label"`
	Kind  string `json:"kind"`
}

type keptKeyDoc struct {
	Field       string `json:"field"`
	Fingerprint string `json:"fingerprint"`
}

// revouchedDoc is a server whose host key document the change signs again. Added is the `ts` of the kept document in RFC 3339
// and UTC, and ListedAfterBase the first version after the base that listed the server or null.
type revouchedDoc struct {
	Server          string  `json:"server"`
	Added           string  `json:"added"`
	ListedAfterBase *uint64 `json:"listed_after_base"`
	UploadedHere    bool    `json:"uploaded_here"`
}

type byWhoDoc struct {
	Who     string   `json:"who"`
	Servers []string `json:"servers"`
}

const (
	factsFieldReadKeys     = "read_keys"
	factsFieldRoutineCA    = "routine_ca"
	factsFieldCAHost       = "ca_host"
	factsFieldNarrowingKey = "narrowing_key"
	factsFieldSyncKeys     = "sync_keys"
	factsFieldDelegations  = "delegations"
)

// newDropsFacts builds the structured drops object of the change from head to next, the drops' policy. An error is a key line or a carried entry that can't be named, so the build stops before
// anything is recorded.
func newDropsFacts(head, next policydoc.Doc, lost []string, cr *carry, text carryText) (dropsFacts, error) {
	dropped, err := droppedKeys(head, next)
	if err != nil {
		return dropsFacts{}, err
	}
	kept, err := keptBreakGlass(head, next)
	if err != nil {
		return dropsFacts{}, err
	}
	access, err := accessOf(head, cr, text.short)
	if err != nil {
		return dropsFacts{}, err
	}
	return dropsFacts{
		Devices: droppedDevices(head, next, lost), Keys: dropped, KeptBreakGlass: kept, Agents: droppedAgentNames(head, next),
		Carried: access.carried.docs(), Regains: access.regains.docs(), LosesAgain: access.losesAgain.docs(), Short: text.short,
	}, nil
}

func (f dropsFacts) withEmptyLists() dropsFacts {
	f.Devices, f.Keys, f.KeptBreakGlass = listOrEmpty(f.Devices), listOrEmpty(f.Keys), listOrEmpty(f.KeptBreakGlass)
	f.Agents, f.Revouched, f.NotRevouched = listOrEmpty(f.Agents), listOrEmpty(f.Revouched), listOrEmpty(f.NotRevouched)
	f.Carried, f.Regains, f.LosesAgain = listOrEmpty(f.Carried), listOrEmpty(f.Regains), listOrEmpty(f.LosesAgain)
	return f
}

func (f dropsFacts) notRevouched(servers []string) dropsFacts {
	f.Revouched = slices.DeleteFunc(slices.Clone(f.Revouched), func(d revouchedDoc) bool { return slices.Contains(servers, d.Server) })
	f.NotRevouched = slices.Concat(f.NotRevouched, servers)
	slices.Sort(f.NotRevouched)
	return f
}

// Past its share of the document ([keys.MaxFactsBytes]) encode makes the object short: `carried`, `regains` and
// `loses_again` are `[]`, and the policy's lists always fit. So a lost key whose records flood those lists can't stop
// the build of the drops.
func (f dropsFacts) encode() ([]byte, error) {
	raw, err := f.withEmptyLists().bytes()
	if err != nil || len(raw) <= keys.MaxFactsBytes {
		return raw, err
	}
	f.Carried, f.Regains, f.LosesAgain, f.Short = nil, nil, nil, true
	return f.withEmptyLists().bytes()
}

func (f dropsFacts) bytes() ([]byte, error) {
	var raw bytes.Buffer
	if err := jsondoc.Write(&raw, f); err != nil {
		return nil, fmt.Errorf("the description of the drops could not be encoded, so nothing was recorded: %w", err)
	}
	return raw.Bytes(), nil
}

// decodeDropsFacts decodes the record's file, which is trusted by its hash, so a file that does not decode is a broken
// record and the error says so.
func decodeDropsFacts(raw []byte) (dropsFacts, error) {
	var f dropsFacts
	if err := json.Unmarshal(raw, &f); err != nil {
		return dropsFacts{}, fmt.Errorf("the recovery record's description of the drops does not read: %w", err)
	}
	return f.withEmptyLists(), nil
}

func droppedDevices(head, next policydoc.Doc, lost []string) []droppedDeviceDoc {
	return droppedDevicesBut(head, next, func(k policydoc.AdminKey) bool { return slices.Contains(lost, k.Label) })
}

// droppedDevicesBut is [droppedDevices] with lost telling the lost devices' keys apart, so that a device that rejoined under
// the lost device's label is listed.
func droppedDevicesBut(head, next policydoc.Doc, lost func(policydoc.AdminKey) bool) []droppedDeviceDoc {
	var out []droppedDeviceDoc
	for _, k := range head.AdminKeys.All() {
		if k.Kind != policydoc.KindRecovery && !lost(k) && !holdsLine(adminLines(next), k.Key) {
			out = append(out, droppedDeviceDoc{Label: k.Label, Kind: k.Kind})
		}
	}
	return out
}

func droppedKeys(head, next policydoc.Doc) ([]droppedKeyDoc, error) {
	var out []droppedKeyDoc
	add := func(field, label, line string) error {
		fp, err := entryFingerprint(line)
		if err != nil {
			return fmt.Errorf("a key of the %s that the drops drop does not read, so nothing was recorded: %w", field, err)
		}
		k := droppedKeyDoc{Field: field, Fingerprint: fp}
		if label != "" {
			k.Label = &label
		}
		out = append(out, k)
		return nil
	}
	for _, g := range droppedGroups(head, next) {
		for _, line := range g.lines {
			if err := add(g.field, g.label, line); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

type keyGroup struct {
	field, label string
	lines        []string
}

func droppedGroups(head, next policydoc.Doc) []keyGroup {
	var groups []keyGroup
	for _, k := range head.AdminKeys.All() {
		groups = append(groups, keyGroup{keys.CutFieldAdmin, k.Label, linesNotIn([]string{k.Key}, adminLines(next))})
	}
	for _, k := range head.ReadKeys.All() {
		groups = append(groups, keyGroup{factsFieldReadKeys, k.Device, linesNotIn([]string{k.Key}, readLines(next))})
	}
	groups = append(groups,
		keyGroup{keys.CutFieldBreakGlass, "", linesNotIn(breakGlassLines(head), breakGlassLines(next))},
		keyGroup{factsFieldRoutineCA, "", linesNotIn(nonEmpty(head.RoutineCA), nonEmpty(next.RoutineCA))},
		keyGroup{factsFieldCAHost, "", linesNotIn(nonEmpty(head.CAHost.RelayKey), nonEmpty(next.CAHost.RelayKey))},
		keyGroup{factsFieldNarrowingKey, "", linesNotIn(nonEmpty(head.NarrowingKey), nonEmpty(next.NarrowingKey))},
		keyGroup{factsFieldSyncKeys, "", linesNotIn(syncLines(head), syncLines(next))},
	)
	for d := range head.Delegations.All() {
		var kept []string
		if after, ok := next.Delegations.Get(d.Name); ok {
			kept = listLines(after.Keys)
		}
		groups = append(groups, keyGroup{factsFieldDelegations, d.Name, linesNotIn(listLines(d.Value.Keys), kept)})
	}
	return groups
}

func keptBreakGlass(head, next policydoc.Doc) ([]keptKeyDoc, error) {
	var out []keptKeyDoc
	for _, line := range breakGlassLines(head) {
		if !holdsLine(breakGlassLines(next), line) {
			continue
		}
		fp, err := entryFingerprint(line)
		if err != nil {
			return nil, fmt.Errorf("a break-glass key that the drops keep does not read, so nothing was recorded: %w", err)
		}
		out = append(out, keptKeyDoc{Field: keys.CutFieldBreakGlass, Fingerprint: fp})
	}
	return out, nil
}

func droppedAgentNames(head, next policydoc.Doc) []string {
	var out []string
	for _, a := range droppedAgentsOf(head, next) {
		out = append(out, a.Name)
	}
	slices.Sort(out)
	return out
}

type access struct{ carried, regains, losesAgain *byWho }

// accessOf reads access off the carry cr by the keep that the lines read ([carry.targetKeep]), so that the object and the
// lines say the same of every entry. A nil cr touches nothing.
func accessOf(head policydoc.Doc, cr *carry, short bool) (access, error) {
	a := access{carried: &byWho{}, regains: &byWho{}, losesAgain: &byWho{}}
	if cr == nil {
		return a, nil
	}
	keep, err := cr.targetKeep()
	if err != nil {
		return access{}, err
	}
	naming, err := cr.names(head)
	if err != nil {
		return access{}, err
	}
	for _, rec := range cr.plan.Records {
		for i, e := range rec.Entries {
			if !e.Counts {
				continue
			}
			who, err := whoOf(head, naming, rec.ID, i, e.Target)
			if err != nil {
				return access{}, fmt.Errorf("the entry %d of the record %s can't be named, so nothing was recorded: %w", i, rec.ID, err)
			}
			k := keep(rec.ID, false, i)
			if k.kept {
				a.carried.add(who, e.CarryOn)
			}
			stops, _ := lapses(rec, e.Verdict, k)
			a.regains.add(who, stops)
		}
		for i, r := range rec.Retires {
			if err := a.losesAgain.addRetire(cr, head, naming, rec, r, keep(rec.ID, true, i)); err != nil {
				return access{}, fmt.Errorf("the retire %d of the record %s can't be described, so nothing was recorded: %w", i, rec.ID, err)
			}
		}
	}
	if short {
		a.regains, a.losesAgain = &byWho{}, &byWho{}
	}
	return a, nil
}

func whoOf(head policydoc.Doc, naming carryNames, id string, i int, t bundle.Target) (string, error) {
	if t.Key != "" {
		for a := range head.Agents.All() {
			if names.SameKey(a.Value.Key, t.Key) {
				return a.Name, nil
			}
		}
	}
	who, _, err := naming.words(id, i, t)
	return who, err
}

type byWho struct {
	order   []string
	servers map[string]map[string]bool
}

// add joins servers to who's. A who with no server touches no access on the head, so it is not added.
func (b *byWho) add(who string, servers []string) {
	if len(servers) == 0 {
		return
	}
	if b.servers == nil {
		b.servers = map[string]map[string]bool{}
	}
	if b.servers[who] == nil {
		b.servers[who] = map[string]bool{}
		b.order = append(b.order, who)
	}
	for _, s := range servers {
		b.servers[who][s] = true
	}
}

func (b *byWho) addRetire(cr *carry, head policydoc.Doc, naming carryNames, rec bundle.DroppedRecord, r bundle.RetireVerdict, k keptItem) error {
	target, served, err := cr.retireTarget(r)
	if err != nil || !served {
		return err
	}
	stops, _ := lapses(rec, r.Verdict, k)
	for i, t := range target.Add.All() {
		if bundle.Spent(bundle.Revocation{Add: bundle.NewList(t)}, cr.now) {
			continue
		}
		who, err := whoOf(head, naming, r.Target, i, t)
		if err != nil {
			return err
		}
		b.add(who, stops)
	}
	return nil
}

func (b *byWho) docs() []byWhoDoc {
	out := make([]byWhoDoc, 0, len(b.order))
	for _, who := range b.order {
		out = append(out, byWhoDoc{Who: who, Servers: sortedKeys(b.servers[who])})
	}
	return out
}

func candidateDoc(head policydoc.Doc, k policydoc.AdminKey, ownRead string) (recoverAppCandidate, error) {
	fp, err := entryFingerprint(k.Key)
	if err != nil {
		return recoverAppCandidate{}, err
	}
	c := recoverAppCandidate{Label: k.Label, Fingerprint: fp, Kind: k.Kind}
	if reads := deviceReadKeys(head, k.Label, ownRead); len(reads) > 0 {
		if c.ReadFingerprint, err = entryFingerprint(reads[0]); err != nil {
			return recoverAppCandidate{}, err
		}
	}
	c.Signers = []string{}
	return c, nil
}

func holdsLine(lines []string, line string) bool {
	return slices.ContainsFunc(lines, func(l string) bool { return names.SameKey(l, line) })
}

func linesNotIn(from, in []string) []string {
	var out []string
	for _, line := range from {
		if !holdsLine(in, line) {
			out = append(out, line)
		}
	}
	return out
}

func nonEmpty(line string) []string {
	if line == "" {
		return nil
	}
	return []string{line}
}

func syncLines(doc policydoc.Doc) []string { return listLines(doc.SyncKeys) }

func listLines(l policydoc.List[string]) []string {
	var out []string
	for _, line := range l.All() {
		out = append(out, line)
	}
	return out
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
