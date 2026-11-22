package revert

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
	"github.com/tilism-labs/tilism-access/internal/names"
)

// RecordName is the file of the state directory that holds the Record, which is there exactly while a change waits to be
// confirmed.
const RecordName = "unconfirmed.json"

// ErrRecord is a record that cannot be believed: it does not decode, or a value of it is outside its grammar. The run
// that meets it applies nothing and shows danger, because guessing the document to go back to could widen access.
var ErrRecord = errors.New("revert: the unconfirmed record cannot be believed, so the deadline of the change that waits cannot be enforced")

// Record is the change that waits for the owner to confirm it. It names the documents by hash and holds no revocations, so
// that a revert can only use the ones the host holds when it runs.
type Record struct {
	Confirmed string `bundle:"confirmed"`
	Deadline  int64  `bundle:"deadline"`
	ID        string `bundle:"id"`
	// Unconfirmed is the hash of every document that was applied since the confirmed one, oldest first, 1 to maxUnconfirmed
	// hashes, none twice. A revert hands them to the caller in Result.Unconfirmed, which must refuse every one of them when
	// sync sends it again.
	Unconfirmed []string `bundle:"unconfirmed"`
	// Window is the seconds from the moment of Arm to Deadline, 0 for a change that is confirmed or reverted by the run
	// that armed it. A time earlier than Deadline-Window can only be a clock that was set back.
	Window int64 `bundle:"window"`
	// Before is the deadline, ID and window that the last Arm replaced with a later deadline of its own, which Disarm
	// restores, and zero when the last Arm replaced none. It holds 1 level only, because Disarm only ever takes back the
	// last Arm.
	Before Armed `bundle:"before,omitempty"`
	// Reverting is that the owner asked to revert the change (MarkReverting): the record then always counts as expired, so
	// the next run finishes the revert whatever the deadline, the window or a login probe says.
	Reverting bool `bundle:"reverting,omitempty"`
}

type Armed struct {
	Deadline int64  `bundle:"deadline"`
	ID       string `bundle:"id"`
	Window   int64  `bundle:"window"`
}

func (r Record) armed() Armed { return Armed{Deadline: r.Deadline, ID: r.ID, Window: r.Window} }

func (a Armed) validate() error {
	switch {
	case a.Window < 0 || a.Deadline <= a.Window:
		return errors.New("window and deadline are not a window that ends at a Unix time")
	case !idGrammar.MatchString(a.ID):
		return errors.New("id is not one that Arm makes")
	}
	return nil
}

// maxUnconfirmed is how many documents a record may name as unconfirmed. Arm refuses the next one, so the owner confirms
// or reverts before stacking more.
const maxUnconfirmed = 64

var (
	recordLimits = canon.Limits{MaxBytes: maxUnconfirmed*80 + 1<<10, MaxDepth: 2, MaxKey: 16, MaxString: 128, MaxEntries: maxUnconfirmed, MaxValues: maxUnconfirmed + 11, MaxHeld: 16 << 10}
	// idGrammar is what rand.Text makes, and a subset of the ids that runner's pins for the timer and the watchdog take.
	idGrammar = regexp.MustCompile(`^[A-Z2-7]{26}$`)
)

func (r Record) validate() error {
	switch {
	case !names.ValidPreviousHash(r.Confirmed):
		return errors.New("confirmed is not a document hash")
	case len(r.Unconfirmed) == 0 || len(r.Unconfirmed) > maxUnconfirmed:
		return fmt.Errorf("unconfirmed is not 1 to %d documents", maxUnconfirmed)
	case slices.ContainsFunc(r.Unconfirmed, func(h string) bool { return !names.ValidPreviousHash(h) }):
		return errors.New("unconfirmed holds a string that is not a document hash")
	case len(slices.Compact(slices.Sorted(slices.Values(r.Unconfirmed)))) != len(r.Unconfirmed):
		return errors.New("unconfirmed names a document twice")
	case r.Before == (Armed{}):
	case len(r.Unconfirmed) < 2 || r.Before.Deadline >= r.Deadline:
		return errors.New("before is not a deadline that an Arm over a change that waits replaced with a later one")
	default:
		if err := r.Before.validate(); err != nil {
			return fmt.Errorf("before: %w", err)
		}
	}
	return r.armed().validate()
}

// clockSkew is how many seconds the wall clock may stand before the time a record was made without counting as set back,
// since a small step (an NTP correction) says nothing about the deadline, and reverting for it would give back what the
// change took away.
const clockSkew = 300

func (r Record) Expired(now time.Time) bool {
	return r.Reverting || now.Unix() >= r.Deadline || r.SetBack(now)
}

// SetBack is whether the clock at now stands more than clockSkew seconds earlier than the time the record was made, so
// that no bound counted from that time can be read against it.
func (r Record) SetBack(now time.Time) bool {
	return now.Unix() < r.Deadline-r.Window-clockSkew
}

func (g *Guard) recordPath() string { return filepath.Join(g.dir, RecordName) }

// Read is the record, and false when no change waits. A path that someone other than root can replace, and a record that
// is damaged, are ErrRecord.
func (g *Guard) Read(ctx context.Context) (Record, bool, error) {
	if err := ctx.Err(); err != nil {
		return Record{}, false, fmt.Errorf("revert: %w", err)
	}
	if why := rootowned.Problem(g.recordPath()); why != "" {
		return Record{}, false, fmt.Errorf("%w: %s", ErrRecord, why)
	}
	f, err := os.Open(g.recordPath())
	if errors.Is(err, fs.ErrNotExist) {
		return Record{}, false, nil
	}
	if err != nil {
		return Record{}, false, fmt.Errorf("revert: %w", err)
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, int64(recordLimits.MaxBytes)+1))
	if err != nil {
		return Record{}, false, fmt.Errorf("revert: %w", err)
	}
	r, err := canon.DecodeChecked(b, recordLimits, Record.validate)
	if err != nil {
		return Record{}, false, fmt.Errorf("%w: %w", ErrRecord, err)
	}
	return r, true, nil
}

// write holds r to the rules that Read holds a record to, so that it never writes one that the next run takes for damage.
func (g *Guard) write(r Record) error {
	if err := r.validate(); err != nil {
		return fmt.Errorf("revert: %w", err)
	}
	b, err := canon.Encode(&r)
	if err != nil {
		return fmt.Errorf("revert: %w", err)
	}
	if err := g.run.WriteFile(g.recordPath(), b, 0o600); err != nil {
		return fmt.Errorf("revert: %w", err)
	}
	return nil
}

// Confirm accepts the change: the applied document is then the confirmed one. A timer that is still armed finds no record
// and starts an apply run that has nothing to revert.
func (g *Guard) Confirm(context.Context) error { return g.drop() }

// Expire makes the change that waits due at now before the caller reverts it for a reason other than its deadline, so that a
// revert that fails is retried by the next run's RevertIfExpired. It keeps the ID and the window, and does nothing when no
// change waits or the one that waits is already due.
func (g *Guard) Expire(ctx context.Context, now time.Time) error {
	rec, held, err := g.Read(ctx)
	if err != nil || !held || rec.Expired(now) {
		return err
	}
	rec.Deadline, rec.Before = now.Unix(), Armed{}
	return g.write(rec)
}

// MarkReverting records, durably, that the owner asked to revert the change that waits, and is the first step of that
// revert. From then on the change is expired whatever its deadline, so that a revert that fails or that a crash cuts
// before its swap is finished by the next run's RevertIfExpired.
func (g *Guard) MarkReverting(ctx context.Context) error {
	rec, held, err := g.Read(ctx)
	if err != nil || !held || rec.Reverting {
		return err
	}
	rec.Reverting, rec.Before = true, Armed{}
	return g.write(rec)
}

func (g *Guard) drop() error {
	if err := g.run.Remove(g.recordPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("revert: %w", err)
	}
	return nil
}
