package bundle

import (
	"errors"
	"iter"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

type cand struct {
	rev  Revocation
	id   string
	keys []ssh.PublicKey
	// unsigned is set for a draft, which has no keys to count, so holdToRole skips the quorum.
	unsigned bool
}

type Admission struct {
	Record Record
	// Err is why the candidate is refused: an [ErrScope], [ErrQuorum], [ErrCap] or entry error, or [ErrHeldRefused] when
	// the host already holds a refused copy of the record and the candidate is no better.
	Err error
	// Copy is the index in the batch of the candidate whose copy this verdict is for: the candidate's own index, unless
	// the batch holds more copies of the record, and then the one kept.
	Copy int
	// Held is set when the host holds a copy of the record that is no worse, so the candidate changes nothing and Err is
	// the held copy's verdict. A better candidate replaces the held copy and leaves Held unset.
	Held bool
	// Exempt is set for an admitted candidate that replaces a quarantined copy and adds nothing to what the live
	// generation revokes, so neither the cap on entries in force nor the host's safety net judges it.
	Exempt bool
}

type heldCopy struct {
	keys    []ssh.PublicKey
	refused bool
	live    *liveSet
}

func (h heldCopy) quarantined() bool { return h.live != nil }

func heldOf(copies map[string]heldCopy, id string) (heldCopy, bool) {
	h, ok := copies[id]
	return h, ok && !h.quarantined()
}

type liveSet struct {
	read func(SetQuery) SetIndex
}

func (l *liveSet) index(q SetQuery) SetIndex {
	if l.read == nil {
		return SetIndex{}
	}
	return l.read(q)
}

func exemptCopies(copies map[string]heldCopy, out []Admission, queue []ready, now time.Time) map[string]bool {
	var live *liveSet
	var q SetQuery
	for _, c := range queue {
		if h := copies[c.rec.id]; h.quarantined() {
			live = h.live
			q.ask(&c.rec, now)
		}
	}
	if live == nil {
		return nil
	}
	set := live.index(q)
	var exempt map[string]bool
	for _, c := range queue {
		if copies[c.rec.id].quarantined() && set.covers(&c.rec, now) {
			if exempt == nil {
				exempt = map[string]bool{}
			}
			exempt[c.rec.id], out[c.at].Exempt = true, true
		}
	}
	return exempt
}

// AdmitFrom is [Admit] for a batch of verified records over a stream of the held records, with an [Admission] for each input in input
// order. Candidates are admitted in record-ID order, so the verdicts match admitting them 1 at a time in that order. held is read up to
// 5 times and must give the same records each time.
func AdmitFrom(g Grants, held iter.Seq2[Stored, error], batch []Parsed, now time.Time, live func(SetQuery) SetIndex) ([]Admission, error) {
	return admitInputs(g, held, len(batch), func(i int) (cand, error) { return candidate(batch[i]) }, heldCopies(held, live), now)
}

func heldCopies(held iter.Seq2[Stored, error], live func(SetQuery) SetIndex) func([]cand) (map[string]heldCopy, error) {
	return func(cands []cand) (map[string]heldCopy, error) {
		ids := make(map[string]bool, len(cands))
		for _, c := range cands {
			ids[c.id] = true
		}
		set := &liveSet{read: live}
		copies := map[string]heldCopy{}
		for st, err := range held {
			if err != nil {
				return nil, err
			}
			if _, dup := copies[st.ID]; ids[st.ID] && !dup {
				if _, _, err := loadRecord(st); err != nil {
					// A copy that parses ranks above every inert copy of its ID, so an inert copy, signed by a key that has
					// since moved to the candidate's role, must not hold the candidate back.
					if errors.Is(err, ErrUnloadable) {
						copies[st.ID] = heldCopy{live: set}
					}
					continue
				}
				copies[st.ID] = heldCopy{keys: st.Signers, refused: st.Refused}
			}
		}
		return copies, nil
	}
}

func admitInputs(g Grants, held iter.Seq2[Stored, error], n int, read func(i int) (cand, error),
	copies func([]cand) (map[string]heldCopy, error), now time.Time,
) ([]Admission, error) {
	return judgeInputs(n, read, func(cands []cand) ([]Admission, error) {
		var found map[string]heldCopy
		if copies != nil {
			var err error
			if found, err = copies(cands); err != nil {
				return nil, err
			}
		}
		s := newScope(g)
		return admitBatch(s, newAdmitSource(s, held), found, cands, now)
	})
}

func judgeInputs(n int, read func(i int) (cand, error), judge func([]cand) ([]Admission, error)) ([]Admission, error) {
	out := make([]Admission, n)
	cands := make([]cand, 0, n)
	at := make([]int, 0, n)
	for i := range n {
		out[i].Copy = i
		c, err := read(i)
		if err != nil {
			out[i].Err = err
			continue
		}
		cands, at = append(cands, c), append(at, i)
	}
	if len(cands) == 0 {
		return out, nil
	}
	res, err := judge(cands)
	if err != nil {
		return nil, err
	}
	for k, i := range at {
		out[i] = res[k]
		out[i].Copy = at[res[k].Copy]
	}
	return out, nil
}

func candidate(p Parsed) (cand, error) {
	rev, ok := p.Revocation()
	if !ok {
		return cand{}, refuse(ErrInvalid, "%v is not a revocation record", p.Kind())
	}
	return cand{rev: rev, id: RecordID(p.signer.Message()), keys: p.Keys()}, nil
}

// CheckDraft holds the unsigned revocation record d to what [Admit] and [AdmitFrom] hold a signed one to, except the count
// of signers, so a signer checks the exact bytes before it signs them. Passing it admits nothing, and the caller passes
// the same g and held that it will store under.
func CheckDraft(g Grants, held iter.Seq2[Stored, error], d Draft, now time.Time) error {
	rev, ok := d.DraftRevocation()
	if !ok {
		return refuse(ErrInvalid, "%v is not a revocation record", d.DraftKind())
	}
	raw, err := canon.Encode(&rev)
	if err != nil {
		return err
	}
	s := newScope(g)
	out, err := admitBatch(s, newAdmitSource(s, held), nil, []cand{{rev: rev, id: RecordID(raw), unsigned: true}}, now)
	if err != nil {
		return err
	}
	return out[0].Err
}

// CheckTenantRecord holds the verified record p to the role rules and quorum of [AdmitFrom] by the tenant's policy keys,
// without the cap on entries in force; policy must be the projection that policydoc.CheckTenantRecord builds. The error is
// [ErrInvalid] for another kind, [ErrScope] for another tenant, a server, a keyless role or a forbidden entry, and
// [ErrQuorum] for too few signatures.
func CheckTenantRecord(policy Grants, p Parsed) (Record, error) {
	c, err := candidate(p)
	if err != nil {
		return Record{}, err
	}
	return newScope(policy).checkPolicyRecord(c, true)
}

// CheckPolicyRecord is [CheckTenantRecord] for a record of any scope of the tenant, so a record for 1 server is not
// refused. policy has to be the projection that policydoc.CheckPolicyRecord builds.
func CheckPolicyRecord(policy Grants, p Parsed) (Record, error) {
	c, err := candidate(p)
	if err != nil {
		return Record{}, err
	}
	return newScope(policy).checkPolicyRecord(c, false)
}

// CheckStoredRecord is [CheckPolicyRecord] for a stored copy, read from st's bytes and signers and verified by nothing,
// so st's Signers must be keys whose signatures verified over its bytes. The error wraps [ErrUnloadable] for a copy
// that does not load or does not hash to its ID.
func CheckStoredRecord(policy Grants, st Stored) (Record, error) {
	return StoredRecordChecker(policy)(st)
}

// StoredRecordChecker is [CheckStoredRecord] for many copies under 1 document: it reads policy once, and the returned
// function judges each copy as CheckStoredRecord(policy, st) does. The function is safe for concurrent use, and policy
// must not change while it is in use.
func StoredRecordChecker(policy Grants) func(st Stored) (Record, error) {
	s := newScope(policy)
	return func(st Stored) (Record, error) {
		c, err := storedCandidate(st)
		if err != nil {
			return Record{}, err
		}
		return s.checkPolicyRecord(c, false)
	}
}

// checkPolicyRecord only reads s, so 1 scope serves every call of a function that [StoredRecordChecker] returns.
func (s scope) checkPolicyRecord(c cand, tenantOnly bool) (Record, error) {
	if c.rev.Tenant != s.g.Tenant {
		return Record{}, refuse(ErrScope, "the record is for tenant %s, not for tenant %s", quote([]byte(c.rev.Tenant)), quote([]byte(s.g.Tenant)))
	}
	if tenantOnly && c.rev.Scope != scopeTenant {
		return Record{}, refuse(ErrScope, "the record is for %s, and the coordinator stores a record for the whole tenant", quote([]byte(c.rev.Scope)))
	}
	return holdToRole(s, c)
}

func (s scope) better(role string, held, cand []ssh.PublicKey) bool {
	keys, _ := s.roleKeys(role)
	return countKeys(keys, cand) > countKeys(keys, held)
}

type ready struct {
	at  int
	rec Record
}

func prepareBatch(s scope, heldCopies map[string]heldCopy, in []cand) (out []Admission, best map[string]int, queue []ready) {
	out = make([]Admission, len(in))
	best = map[string]int{}
	for i, c := range in {
		if w, seen := best[c.id]; !seen || s.better(c.rev.Role, in[w].keys, c.keys) {
			best[c.id] = i
		}
	}
	ids := make([]string, 0, len(best))
	for id := range best {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		i := best[id]
		c := in[i]
		h, isHeld := heldOf(heldCopies, id)
		if isHeld && !s.better(c.rev.Role, h.keys, c.keys) {
			out[i].Held = true
			if h.refused {
				out[i].Err = refuse(ErrHeldRefused, "the host refused the copy it holds, and this one is no better")
			}
			continue
		}
		rec, err := prepare(s, c)
		if err != nil && isHeld && !h.refused {
			// A better copy of a record that the host kept active takes the held copy's verdict whatever the document now
			// says of its entries or its role, since an active record is never demoted.
			rec, err = keptActive(s, c)
		}
		if err != nil {
			out[i].Err = err
			continue
		}
		queue = append(queue, ready{i, rec})
	}
	return out, best, queue
}

func shareCopies(out []Admission, in []cand, best map[string]int) {
	for i, c := range in {
		w := best[c.id]
		out[i] = out[w]
		out[i].Copy = w
	}
}

func keep(out []Admission, queue []ready, run []Record, verdicts []error) (admitted []Record) {
	for k, v := range verdicts {
		out[queue[k].at].Err = v
		if v == nil {
			admitted = append(admitted, run[k])
			out[queue[k].at].Record = run[k]
		}
	}
	return admitted
}

// admitBatch admits the candidates in record-ID order over held. 1 walk of the store serves every capped candidate until
// an owner candidate that holds a retire is admitted, since it changes which entries count for the candidates after it.
func admitBatch(s scope, held source, heldCopies map[string]heldCopy, in []cand, now time.Time) ([]Admission, error) {
	out, best, queue := prepareBatch(s, heldCopies, in)
	exempt := exemptCopies(heldCopies, out, queue, now)
	var extra []Record
	for pos := 0; pos < len(queue); {
		end := pos
		for end < len(queue) && !endsRun(queue[end].rec) {
			end++
		}
		run := make([]Record, end-pos)
		for k := range run {
			run[k] = queue[pos+k].rec
		}
		verdicts, err := capRun(s, held, heldCopies, exempt, extra, run, now)
		if err != nil {
			return nil, err
		}
		extra = append(extra, keep(out, queue[pos:end], run, verdicts)...)
		if end < len(queue) {
			out[queue[end].at].Record = queue[end].rec
			extra = append(extra, queue[end].rec)
			end++
		}
		pos = end
	}
	shareCopies(out, in, best)
	return out, nil
}

func endsRun(rec Record) bool {
	return roleCap(rec.rev.Role) == 0 && rec.rev.Retire.Len() > 0
}

// capRun gives the verdict, nil for admitted, on each record of run, in order, by its role's cap on entries in force, and a
// repeated entry counts again so repeats gain no room. The cap is a verdict on the record, so the host keeps a refused
// record and counts it in its digest.
func capRun(s scope, held source, heldCopies map[string]heldCopy, exempt map[string]bool, extra, run []Record, now time.Time) ([]error, error) {
	verdicts := make([]error, len(run))
	roles := map[string]bool{}
	for _, r := range run {
		if roleCap(r.rev.Role) > 0 {
			roles[r.rev.Role] = true
		}
	}
	if len(roles) == 0 {
		return verdicts, nil
	}
	notYet := map[string]bool{}
	dups := map[string]bool{}
	for _, r := range run {
		if h, isHeld := heldOf(heldCopies, r.id); isHeld && !h.refused {
			dups[r.id] = true
		} else {
			notYet[r.id] = true
		}
	}
	for _, r := range extra {
		if h, isHeld := heldOf(heldCopies, r.id); isHeld && !h.refused {
			dups[r.id] = true
		}
	}
	cs, err := newCapState(s, withRecords{held, slices.Concat(extra, run)}, now, nil)
	if err != nil {
		return nil, err
	}
	if err := cs.load(func(role string) bool { return roles[role] }, notYet, dups); err != nil {
		return nil, err
	}
	for k := range run {
		r := &run[k]
		// A better copy of a held record that the host kept active adds no entry, and an active record is never demoted,
		// so it takes the held copy's verdict, which is admitted. An exempt copy is admitted whatever the cap, and its
		// entries count for the records after it.
		switch h, isHeld := heldOf(heldCopies, r.id); {
		case roleCap(r.rev.Role) == 0 || isHeld && !h.refused:
		case exempt[r.id]:
			cs.add(r)
		default:
			verdicts[k] = cs.try(r)
		}
	}
	return verdicts, nil
}
