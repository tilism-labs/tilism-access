package ownerchange

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"sort"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

// maxWaitingBytes and maxEndedBytes are the 2 rooms of [localstate.OwnerChangesFile], which never take from each other, so that a
// service that lists many changes can't push out an end. maxRecordFile bounds the file.
const (
	maxWaitingBytes = 3 << 20
	maxEndedBytes   = 1 << 20
	maxRecordFile   = maxWaitingBytes + maxEndedBytes
)

const keep = 24 * time.Hour

const maxAnswered = 20

// Record is what this device keeps of owner changes between reads: waiting changes with no end yet, and the ends decided in the last day,
// each decided once so that a later head that takes an approved change back leaves it approved. The caller saves it under a second hold of
// the owner lock only when the file still holds what it loaded, so that 2 reads never merge their ends.
type Record struct {
	waiting []Seen
	ended   []Answered
}

// Seen is an owner change that this device saw waiting, with HeldAt, the read_at of the first read whose verified head held
// it, or the zero time. Unheld is that the head of the first read that listed the change did not hold it, so that only a head
// that this device followed later approved it.
type Seen struct {
	Change Change
	HeldAt time.Time
	Unheld bool
}

// readUnder keeps a HeldAt once set, because the first read that saw the change held is the earliest time that this device
// knows of.
func (s Seen) readUnder(head policydoc.Doc, now time.Time) Seen {
	if s.HeldAt.IsZero() && s.Change.HeldBy(head) {
		s.HeldAt = now
	}
	return s
}

type Answered struct {
	Change  Change
	Ended   Ended
	decided time.Time
	unheld  bool
}

// approvedAfterAsk reports whether a is an approval made by a head that this device followed after the change was asked.
// An approval of a change that the head already held when the service first listed it is not, because a service can list a
// change of what the head holds.
func (a Answered) approvedAfterAsk() bool { return a.Ended.End == EndApproved && a.unheld }

// recordFile is the content of [localstate.OwnerChangesFile]. HeldAt and Unheld sit beside Waiting rather than in it so that a
// file written before them still loads, with every HeldAt the zero time and no change unheld.
type recordFile struct {
	Waiting []json.RawMessage `json:"waiting"`
	HeldAt  map[string]int64  `json:"held_at,omitempty"`
	Unheld  []string          `json:"unheld,omitempty"`
	Ended   []endedEntry      `json:"ended"`
}

type endedEntry struct {
	Change     json.RawMessage `json:"change"`
	End        string          `json:"end"`
	At         int64           `json:"at"`
	Device     string          `json:"device"`
	Console    bool            `json:"console"`
	SessionKey string          `json:"session_key"`
	Decided    int64           `json:"decided"`
	Unheld     bool            `json:"unheld,omitempty"`
}

// LoadRecord reads the record of the owner state directory owner, and a record that is not there is empty. A damaged one is
// an error that names the file and its remedy, because it stops every `tilism pending`.
func LoadRecord(owner string) (Record, error) {
	path := filepath.Join(owner, localstate.OwnerChangesFile)
	raw, err := localstate.ReadFile(path, maxRecordFile)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return Record{}, nil
	case err != nil:
		return Record{}, fmt.Errorf("%s can't be read: %w", path, err)
	}
	r, err := decodeRecord(raw)
	if err != nil {
		return Record{}, fmt.Errorf("%s is damaged, and removing it loses the answered entries of the last 24 hours and the ends still to be decided: %w", path, err)
	}
	return r, nil
}

func decodeRecord(raw []byte) (Record, error) {
	var f recordFile
	if err := localstate.DecodeJSON(raw, &f); err != nil {
		return Record{}, fmt.Errorf("it is not a record that this Tilism Access reads: %w", err)
	}
	var r Record
	unheld := make(map[string]bool, len(f.Unheld))
	for _, id := range f.Unheld {
		unheld[id] = true
	}
	for i, w := range f.Waiting {
		c, err := decodeChange(w)
		if err != nil {
			return Record{}, fmt.Errorf("waiting change %d: %w", i, err)
		}
		s := Seen{Change: c, Unheld: unheld[c.ID]}
		if at, ok := f.HeldAt[c.ID]; ok {
			s.HeldAt = time.Unix(at, 0).UTC()
		}
		r.waiting = append(r.waiting, s)
	}
	for i, e := range f.Ended {
		c, err := decodeChange(e.Change)
		if err != nil {
			return Record{}, fmt.Errorf("end %d: %w", i, err)
		}
		if !slices.Contains([]string{EndApproved, EndDenied, EndExpired}, e.End) {
			return Record{}, fmt.Errorf("end %d: %q is not an end", i, e.End)
		}
		ended := Ended{End: e.End, At: time.Unix(e.At, 0).UTC(), Device: e.Device, Console: e.Console, SessionKey: e.SessionKey}
		r.ended = append(r.ended, Answered{Change: c, Ended: ended, decided: time.Unix(e.Decided, 0).UTC(), unheld: e.Unheld})
	}
	return r, nil
}

func decodeChange(raw json.RawMessage) (Change, error) {
	var m ownerv1.OwnerChange
	if err := protojson.Unmarshal(raw, &m); err != nil {
		return Change{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return Parse(&m)
}

// Ended reports whether r holds an end for the change id. A change with an end is never decided again and is not in
// `waiting`, even when the service lists it again.
func (r Record) Ended(id string) bool {
	return slices.ContainsFunc(r.ended, func(a Answered) bool { return a.Change.ID == id })
}

// Update is r after a read of the listing at now. A change that r has an end for never waits again, and a waiting change
// missing from listed is due an end unless more is true and it is not past its expiry. decide is called once, only when a
// change is due, and a due change that it gives no end is dropped a day past its expiry so that a service whose log stays down
// can't fill the record.
func (r Record) Update(listed []Change, head policydoc.Doc, more bool, now time.Time, decide func(due []Seen) map[string]Ended) Record {
	var out Record
	for _, c := range listed {
		if r.Ended(c.ID) || slices.ContainsFunc(out.waiting, func(w Seen) bool { return w.Change.ID == c.ID }) {
			continue
		}
		s := Seen{Change: c, Unheld: !c.HeldBy(head)}
		if at := slices.IndexFunc(r.waiting, func(w Seen) bool { return w.Change.ID == c.ID }); at >= 0 {
			s.HeldAt, s.Unheld = r.waiting[at].HeldAt, r.waiting[at].Unheld
		}
		out.waiting = append(out.waiting, s.readUnder(head, now))
	}
	var due []Seen
	for _, s := range r.waiting {
		switch {
		case slices.ContainsFunc(listed, func(l Change) bool { return l.ID == s.Change.ID }):
		case more && !now.After(s.Change.ExpiresAt()):
			out.waiting = append(out.waiting, s.readUnder(head, now))
		default:
			due = append(due, s.readUnder(head, now))
		}
	}
	for _, a := range r.ended {
		if now.Sub(a.decided) < keep {
			out.ended = append(out.ended, a)
		}
	}
	if len(due) == 0 {
		return out
	}
	ends := decide(due)
	for _, s := range due {
		e, ok := ends[s.Change.ID]
		switch {
		case ok:
			out.ended = append(out.ended, Answered{Change: s.Change, Ended: e, decided: now, unheld: s.Unheld})
		case now.Sub(s.Change.ExpiresAt()) <= keep:
			out.waiting = append(out.waiting, s)
		}
	}
	return out
}

func (r Record) Answered() []Answered {
	out := slices.Clone(r.ended)
	slices.SortFunc(out, func(a, b Answered) int {
		return cmp.Or(b.Ended.At.Compare(a.Ended.At), cmp.Compare(a.Change.ID, b.Change.ID))
	})
	return out[:min(len(out), maxAnswered)]
}

// Save writes r in place of the record of owner, atomically and 0600, each of its 2 rooms held to its own bytes. Of the ends,
// approvals after the ask ([Answered.approvedAfterAsk]) rank ahead, 1 for each distinct change ([rankedFirst]), so that a
// service that fills the room with denials, expiries or copies of 1 ask can't push out such an approval.
func (r Record) Save(owner string) error {
	waiting := slices.Clone(r.waiting)
	slices.SortStableFunc(waiting, func(a, b Seen) int { return a.Change.AskedAt.Compare(b.Change.AskedAt) })
	ended := slices.Clone(r.ended)
	first := rankedFirst(ended)
	slices.SortFunc(ended, func(a, b Answered) int {
		return cmp.Or(boolFirst(first[a.Change.ID], first[b.Change.ID]), b.decided.Compare(a.decided))
	})
	waiting, err := fitting(waiting, maxWaitingBytes, func(w []Seen) ([]byte, error) { return encodeRecord(w, nil) })
	if err == nil {
		ended, err = fitting(ended, maxEndedBytes, func(e []Answered) ([]byte, error) { return encodeRecord(nil, e) })
	}
	var raw []byte
	if err == nil {
		raw, err = encodeRecord(waiting, ended)
	}
	if err != nil {
		return fmt.Errorf("%s can't be written: %w", localstate.OwnerChangesFile, err)
	}
	return localstate.WriteFile(filepath.Join(owner, localstate.OwnerChangesFile), append(raw, '\n'))
}

// rankedFirst is the IDs of the ends that the ends room keeps ahead of the rest: for each distinct change, the approval after
// the ask that was asked first, then of the lowest ID. A service can list 1 ask under many IDs, so only 1 copy may rank ahead
// of the ends of other changes.
func rankedFirst(ended []Answered) map[string]bool {
	firsts := map[string]Answered{}
	for _, a := range ended {
		if !a.approvedAfterAsk() {
			continue
		}
		key := a.Change.content()
		if f, ok := firsts[key]; !ok || cmp.Or(a.Change.AskedAt.Compare(f.Change.AskedAt), cmp.Compare(a.Change.ID, f.Change.ID)) < 0 {
			firsts[key] = a
		}
	}
	out := make(map[string]bool, len(firsts))
	for _, a := range firsts {
		out[a.Change.ID] = true
	}
	return out
}

func boolFirst(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return -1
	}
	return 1
}

func fitting[T any](items []T, room int, encode func([]T) ([]byte, error)) ([]T, error) {
	var failed error
	n := sort.Search(len(items)+1, func(n int) bool {
		raw, err := encode(items[:n])
		if err != nil {
			failed = err
			return true
		}
		return len(raw) > room
	})
	if failed != nil {
		return nil, failed
	}
	return items[:max(0, n-1)], nil
}

func encodeRecord(waiting []Seen, ended []Answered) ([]byte, error) {
	f := recordFile{Waiting: []json.RawMessage{}, HeldAt: map[string]int64{}, Ended: []endedEntry{}}
	for _, s := range waiting {
		raw, err := protojson.Marshal(s.Change.wire)
		if err != nil {
			return nil, err
		}
		f.Waiting = append(f.Waiting, raw)
		if !s.HeldAt.IsZero() {
			f.HeldAt[s.Change.ID] = s.HeldAt.Unix()
		}
		if s.Unheld {
			f.Unheld = append(f.Unheld, s.Change.ID)
		}
	}
	for _, a := range ended {
		raw, err := protojson.Marshal(a.Change.wire)
		if err != nil {
			return nil, err
		}
		e := a.Ended
		f.Ended = append(f.Ended, endedEntry{
			Change: raw, End: e.End, At: e.At.Unix(), Device: e.Device, Console: e.Console, SessionKey: e.SessionKey, Decided: a.decided.Unix(),
			Unheld: a.unheld,
		})
	}
	return json.MarshalIndent(f, "", "  ")
}
