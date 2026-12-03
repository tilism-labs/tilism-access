package ownerchange

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

// maxRecordFile bounds [localstate.OwnerChangesFile]. A write past it keeps the newest ends and the first changes that
// wait.
const maxRecordFile = 4 << 20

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
// it, or the zero time. [Answer] takes HeldAt as an approval's time when the service's page holds no row of the head's
// publish.
type Seen struct {
	Change Change
	HeldAt time.Time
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
}

// recordFile is the content of [localstate.OwnerChangesFile]. HeldAt sits beside Waiting rather than in it so that a file
// written before it still loads, with every HeldAt the zero time.
type recordFile struct {
	Waiting []json.RawMessage `json:"waiting"`
	HeldAt  map[string]int64  `json:"held_at,omitempty"`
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
	for i, w := range f.Waiting {
		c, err := decodeChange(w)
		if err != nil {
			return Record{}, fmt.Errorf("waiting change %d: %w", i, err)
		}
		s := Seen{Change: c}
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
		r.ended = append(r.ended, Answered{Change: c, Ended: ended, decided: time.Unix(e.Decided, 0).UTC()})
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
// missing from listed is due an end unless more is true and it is not past its expiry. decide is called once, and only when a
// change is due, because it costs a call to the service.
func (r Record) Update(listed []Change, head policydoc.Doc, more bool, now time.Time, decide func(due []Seen) map[string]Ended) Record {
	var out Record
	for _, c := range listed {
		if r.Ended(c.ID) || slices.ContainsFunc(out.waiting, func(w Seen) bool { return w.Change.ID == c.ID }) {
			continue
		}
		s := Seen{Change: c}
		if at := slices.IndexFunc(r.waiting, func(w Seen) bool { return w.Change.ID == c.ID }); at >= 0 {
			s.HeldAt = r.waiting[at].HeldAt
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
		if e, ok := ends[s.Change.ID]; ok {
			out.ended = append(out.ended, Answered{Change: s.Change, Ended: e, decided: now})
		} else {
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

// Save writes r in place of the record of owner, atomically and 0600. Past [maxRecordFile] it keeps the newer half of the ends,
// and then the first half of the changes that wait, until it fits.
func (r Record) Save(owner string) error {
	ended := slices.Clone(r.ended)
	slices.SortFunc(ended, func(a, b Answered) int { return b.decided.Compare(a.decided) })
	waiting := r.waiting
	raw, err := encodeRecord(waiting, ended)
	for err == nil && len(raw)+1 > maxRecordFile && len(ended)+len(waiting) > 0 {
		if len(ended) > 0 {
			ended = ended[:len(ended)/2]
		} else {
			waiting = waiting[:len(waiting)/2]
		}
		raw, err = encodeRecord(waiting, ended)
	}
	if err != nil {
		return fmt.Errorf("%s can't be written: %w", localstate.OwnerChangesFile, err)
	}
	return localstate.WriteFile(filepath.Join(owner, localstate.OwnerChangesFile), append(raw, '\n'))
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
	}
	for _, a := range ended {
		raw, err := protojson.Marshal(a.Change.wire)
		if err != nil {
			return nil, err
		}
		e := a.Ended
		f.Ended = append(f.Ended, endedEntry{
			Change: raw, End: e.End, At: e.At.Unix(), Device: e.Device, Console: e.Console, SessionKey: e.SessionKey, Decided: a.decided.Unix(),
		})
	}
	return json.MarshalIndent(f, "", "  ")
}
