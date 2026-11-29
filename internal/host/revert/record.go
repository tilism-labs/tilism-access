package revert

import (
	"context"
	"crypto/rand"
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
	"github.com/tilism-labs/tilism-access/internal/host/platform"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
	"github.com/tilism-labs/tilism-access/internal/names"
)

// RecordName is the file of the state directory that holds the Record, which is there exactly while a change waits to be
// confirmed.
const RecordName = "unconfirmed.json"

// ErrRecord is a record that cannot be believed: it does not decode, a value of it is outside its grammar, its path is one that someone other than root can replace, or it no
// longer describes what the host runs. Guessing the document to go back to could widen access, so neither a revert nor a confirm can run by it.
var ErrRecord = errors.New("revert: the unconfirmed record cannot be believed, so the deadline of the change that waits cannot be enforced")

// setAsideMark follows the name of each file that Believe sets aside. No reader opens a name that has it, so a file set
// aside never counts again, even once a repair makes it readable.
const setAsideMark = ".set-aside-"

// Record is the change that waits for the owner to confirm it; it names the documents by hash and holds no revocations, so
// that a revert can only use the ones the host holds when it runs. Its deadline is on the boot clock and never on the wall
// clock, so no setting of the wall clock moves it, and a reboot ends it.
type Record struct {
	// BootAt is the boot clock's reading at the first Arm, rounded down so that the deadline it gives is never later than
	// the span. BootID is the boot of that reading, and "" when the host could not read it, which makes the change due at
	// once.
	BootAt    int64  `bundle:"boot_at"`
	BootID    string `bundle:"boot_id"`
	Confirmed string `bundle:"confirmed"`
	// Due is that the change counts as expired whatever the boot clock says, because the owner asked to revert it
	// (MarkReverting) or the login probe refused it (Expire).
	Due bool   `bundle:"due,omitempty"`
	ID  string `bundle:"id"`
	// Unconfirmed is the hash of every document that was applied since the confirmed one, oldest first, 1 to maxUnconfirmed
	// hashes, none twice. A revert hands them to the caller in Result.Unconfirmed, which must refuse every one of them when
	// sync sends it again.
	Unconfirmed []string `bundle:"unconfirmed"`
	// Window is the span in seconds, at most maxWindow, and 0 for a change that is confirmed or reverted by the run that
	// armed it.
	Window int64 `bundle:"window"`
}

// maxUnconfirmed is how many documents a record may name as unconfirmed. Arm refuses the next one, so the owner confirms
// or reverts before stacking more.
const maxUnconfirmed = 64

// maxBootAt is 136 years of boot clock in seconds, which keeps BootAt and a span after it inside a time.Duration.
const maxBootAt = 1 << 32

var (
	recordLimits = canon.Limits{MaxBytes: maxUnconfirmed*80 + 1<<10, MaxDepth: 2, MaxKey: 16, MaxString: 128, MaxEntries: maxUnconfirmed, MaxValues: maxUnconfirmed + 8, MaxHeld: 16 << 10}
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
	case r.Window < 0 || r.Window > int64(maxWindow/time.Second):
		return errors.New("window is not a span of 0 seconds to 1 hour")
	case r.BootAt < 0 || r.BootAt > maxBootAt:
		return errors.New("boot_at is not a reading of the boot clock")
	case r.BootID != "" && !platform.ValidBootID(r.BootID):
		return errors.New("boot_id is not a boot ID that a platform gives")
	case !idGrammar.MatchString(r.ID):
		return errors.New("id is not one that Arm makes")
	}
	return nil
}

func (r Record) Expired(now platform.Boot) bool {
	return r.Due || r.Past(now, time.Duration(r.Window)*time.Second)
}

// Past is whether span has passed since the first Arm by the boot clock at now. It is so as well whenever now cannot be
// compared with that Arm's reading (another boot, no boot named, or a boot clock below the Arm's reading), since none
// of those may hold a revert off.
func (r Record) Past(now platform.Boot, span time.Duration) bool {
	armed := time.Duration(r.BootAt) * time.Second
	return now.ID == "" || now.ID != r.BootID || now.Since < armed || now.Since >= armed+span
}

func (g *Guard) recordPath() string { return filepath.Join(g.dir, RecordName) }

// Read is the record, and false when no change waits or Believe could not set aside a bad record. A path that someone
// other than root can replace, and a damaged record, are ErrRecord.
func (g *Guard) Read(ctx context.Context) (Record, bool, error) {
	if err := ctx.Err(); err != nil {
		return Record{}, false, fmt.Errorf("revert: %w", err)
	}
	if g.absent {
		return Record{}, false, nil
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

// SetAside is what Believe did with a record that it could not believe. Why is Read's error, nil when the record was
// believed or none is there; To is the path that each file went to.
type SetAside struct {
	Why error
	To  []string
}

// Believe is the first read of the record in a run; it sets aside a record that it cannot believe, so the run goes on as one with no change that
// waits. A record that reads is believed only while it still names running. companions move first and the record last, so that a crash never leaves
// a companion with no record.
func (g *Guard) Believe(ctx context.Context, running func(context.Context) (string, error), companions ...string) (SetAside, error) {
	g.absent = false
	rec, held, why := g.Read(ctx)
	if why == nil && held {
		hash, err := running(ctx)
		if err != nil {
			return SetAside{}, err
		}
		why = disbelief(g.dir, rec, hash, companions)
	}
	switch {
	case why == nil:
		return SetAside{}, nil
	case ctx.Err() != nil:
		return SetAside{}, why
	}
	aside, id := SetAside{Why: why}, rand.Text()
	for _, name := range append(slices.Clip(companions), RecordName) {
		from := filepath.Join(g.dir, name)
		to := from + setAsideMark + id
		switch err := g.run.Rename(from, to); {
		case errors.Is(err, fs.ErrNotExist): // a companion that is not there, as a crash between the moves leaves it
		case err != nil:
			g.absent = true
			return aside, fmt.Errorf("revert: set %s aside as %s: %w", name, to, err)
		default:
			aside.To = append(aside.To, to)
		}
	}
	return aside, nil
}

// disbelief is why Believe cannot believe rec, and nil when it can: a companion is not there, or rec names running neither as
// its confirmed one nor as one of its unconfirmed ones. The confirmed one counts, since a crash between an Arm and the swap
// of its document leaves the confirmed document running under a record that still holds.
func disbelief(dir string, rec Record, running string, companions []string) error {
	for _, name := range companions {
		if _, err := os.Lstat(filepath.Join(dir, name)); err != nil {
			return fmt.Errorf("%w: %s, which every record has beside it, is not there: %w", ErrRecord, name, err)
		}
	}
	if running != rec.Confirmed && !slices.Contains(rec.Unconfirmed, running) {
		return fmt.Errorf("%w: it names the document %q that the host runs neither as confirmed nor as unconfirmed, so it no longer describes what the host runs", ErrRecord, running)
	}
	return nil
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
	g.absent = false
	return nil
}

// Confirm accepts the change: the applied document is then the confirmed one. A timer that is still armed finds no record
// and starts an apply run that has nothing to revert.
func (g *Guard) Confirm(context.Context) error { return g.drop() }

// Expire makes the change that waits Due before the caller reverts it for a reason other than its deadline, so that a
// revert that fails is retried by the next run's RevertIfExpired. It keeps the ID and the window, and leaves a change
// armed with no window as it is, since its span of 0 has passed at every reading.
func (g *Guard) Expire(ctx context.Context) error {
	rec, held, err := g.Read(ctx)
	if err != nil || !held || rec.Due || rec.Window == 0 {
		return err
	}
	rec.Due = true
	return g.write(rec)
}

// MarkReverting records, durably, that the owner asked to revert the change that waits, and is the first step of that
// revert. From then on it is Due, so that a revert that fails or that a crash cuts before its swap is finished by the
// next run's RevertIfExpired.
func (g *Guard) MarkReverting(ctx context.Context) error {
	rec, held, err := g.Read(ctx)
	if err != nil || !held || rec.Due {
		return err
	}
	rec.Due = true
	return g.write(rec)
}

func (g *Guard) drop() error {
	if err := g.run.Remove(g.recordPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("revert: %w", err)
	}
	return nil
}
