package join

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

// MaxMisses is how many well-formed codes that differ an approver takes for 1 invite on 1 device, across runs, before it
// cancels the invite with CANCEL_REASON_MISMATCH.
const MaxMisses = 3

const (
	// pinSkew is how long past an invite's expires no write of its pin or count can be under way, after which [OpenPins]
	// sweeps the temporary files that a crash left for the invite.
	pinSkew    = 30 * time.Second
	maxPinFile = 128
	// maxKeptFile caps the read of a kept request: a signed join request of at most 2,048 bytes with its signature, the 2
	// values that the run read and the sign-in identity.
	maxKeptFile = 16 << 10
)

// ErrPinned is a join of an invite for which this device pinned another join. The approver refuses with it and cancels
// nothing, because the pinned join may still be approved here.
var ErrPinned = errors.New("this device pinned another join of the invite, and it reveals for and approves only that one")

// Pins is the approver's store of the joins that it pinned and of the codes that differed. Every file is made by create-if-absent, so 2 approvers on 1
// device take distinct tries without a lock, and a pin is kept after its invite ended so a clock that steps back cannot let a run pin another join.
type Pins struct{ dir string }

// OpenPins opens the pin store of the owner state directory owner and makes its directory 0700 when it is missing. It
// refuses a directory or pin file that is a link or that someone else may reach, so that nothing planted there decides a
// pin. It removes the temporary files of every pin whose invite's expires plus 30 seconds is before now, and keeps the
// pin and its count.
func OpenPins(owner string, now time.Time) (*Pins, error) {
	return openPinsIn(filepath.Join(owner, localstate.InvitePinsDir), now, 0)
}

// OpenRequestPins is [OpenPins] for the join requests of device-signin, in a directory of its own. A request_id is chosen by
// the new device, so 1 directory would let a joiner name its request after an invite whose pin and count this device keeps.
func OpenRequestPins(owner string, now time.Time) (*Pins, error) {
	return openPinsIn(filepath.Join(owner, localstate.JoinRequestPinsDir), now, ConfirmLife-requestRun)
}

// openPinsIn is the 1 body of [OpenPins] and [OpenRequestPins]. keptFor is how long past a pin's expires its kept request
// stays, and 0 for a store that keeps none.
func openPinsIn(dir string, now time.Time, keptFor time.Duration) (*Pins, error) {
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, fmt.Errorf("join: the invite pins: %w", err)
	}
	names, err := privateDirNames(dir)
	if err != nil {
		return nil, err
	}
	p := &Pins{dir: dir}
	for _, name := range names {
		if ownerv1.CheckID(name) != nil {
			continue
		}
		raw, err := p.read(name)
		if err != nil {
			return nil, err
		}
		expires, err := pinExpires(raw)
		if err != nil {
			return nil, fmt.Errorf("join: the invite pin %s: %w", filepath.Join(dir, name), err)
		}
		if now.After(expires.Add(pinSkew)) {
			if err := p.sweep(name, names); err != nil {
				return nil, err
			}
		}
		if keptFor > 0 && slices.Contains(names, keptName(name)) && now.After(expires.Add(keptFor)) {
			if err := os.Remove(filepath.Join(dir, keptName(name))); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return nil, fmt.Errorf("join: sweep the ended request's kept confirmation: %w", err)
			}
		}
	}
	return p, nil
}

// privateDirNames lists dir after [localstate.OpenPrivateDir] has held it to this user alone.
func privateDirNames(dir string) ([]string, error) {
	d, err := localstate.OpenPrivateDir(dir)
	switch {
	case errors.Is(err, localstate.ErrNotPrivateDir):
		return nil, fmt.Errorf("join: the invite pins: %w. Move it away", err)
	case err != nil:
		return nil, fmt.Errorf("join: the invite pins: %w", err)
	}
	defer func() { _ = d.Close() }()
	names, err := d.Readdirnames(-1)
	if err != nil {
		return nil, fmt.Errorf("join: the invite pins: %w", err)
	}
	return names, nil
}

// Pin records join, the bytes of the join document that the approver verified, as the 1 join of the invite id. It returns
// nil when this call made the pin or the store held it already, and [ErrPinned] when the store holds anything else for id;
// the approver reveals only after Pin returned nil.
func (p *Pins) Pin(id string, join []byte, expires time.Time) error {
	if err := ownerv1.CheckID(id); err != nil {
		return fmt.Errorf("join: the invite pin: %w", err)
	}
	line := pinLine(sha256.Sum256(join), expires)
	err := p.create(id, line)
	if !errors.Is(err, fs.ErrExist) {
		return err
	}
	held, err := p.read(id)
	switch {
	case err != nil:
		return err
	case !bytes.Equal(held, line):
		return ErrPinned
	}
	return nil
}

// Misses is how many well-formed codes that differ the store holds for the invite id, 0 to [MaxMisses]. Every entry at a count
// path counts, whatever it is, so that something planted there can only take tries away.
func (p *Pins) Misses(id string) (int, error) {
	if err := ownerv1.CheckID(id); err != nil {
		return 0, fmt.Errorf("join: the invite pin: %w", err)
	}
	n := 0
	for i := 1; i <= MaxMisses; i++ {
		_, err := os.Lstat(filepath.Join(p.dir, missName(id, i)))
		switch {
		case err == nil:
			n++
		case !errors.Is(err, fs.ErrNotExist):
			return 0, fmt.Errorf("join: the invite pin's count: %w", err)
		}
	}
	return n, nil
}

// Miss records 1 more well-formed code that differs for the invite id, which must be pinned, and returns the count after it.
// It takes the first count file that no one has made, so 2 approvers that miss at once take 2 tries, and at [MaxMisses] it
// makes nothing and returns MaxMisses.
func (p *Pins) Miss(id string) (int, error) {
	if err := ownerv1.CheckID(id); err != nil {
		return 0, fmt.Errorf("join: the invite pin: %w", err)
	}
	if _, err := os.Lstat(filepath.Join(p.dir, id)); err != nil {
		return 0, fmt.Errorf("join: a miss counts only with its invite's pin: %w", err)
	}
	for i := 1; i <= MaxMisses; i++ {
		err := p.create(missName(id, i), nil)
		switch {
		case err == nil:
			return i, nil
		case !errors.Is(err, fs.ErrExist):
			return 0, err
		}
	}
	return MaxMisses, nil
}

// Way is what an approver has shown of the pairing code in 1 run, which decides the inputs that the run still takes.
type Way int

const (
	WayNone Way = iota
	// WayText is a run that has shown its code as text, in compare and confirm, which takes only the owner's Approve.
	WayText
	// WaySwap is a run that has shown its role swap's QR code, which takes only the proof that the new device sends.
	WaySwap
)

// The 2 spellings of a way mark, the side file `<id>.way`. The swap's holds the run's secret after a space, as 32 lower-case
// hex digits.
const (
	wayTextLine = "text\n"
	waySwapWord = "swap "
)

// ShowText records that the run id, which must be pinned, shows its code as text. The first way that any run records
// stands: it returns nil when the run shows text, and [ErrWayClosed] when an earlier run showed the role swap's QR code.
func (p *Pins) ShowText(id string) error {
	if err := p.mark(id, []byte(wayTextLine)); err != nil {
		return err
	}
	switch way, err := p.Way(id); {
	case err != nil:
		return err
	case way != WayText:
		return ErrWayClosed
	}
	return nil
}

// ShowSwap records that the run id, which must be pinned, shows its role swap's QR code, and returns the run's secret. The
// first call draws the secret from rand and keeps it, so every QR code of the run carries 1 secret; a run that showed its
// code as text first is [ErrWayClosed].
func (p *Pins) ShowSwap(id string, rand io.Reader) ([agentdoc.SwapSecretSize]byte, error) {
	way, secret, err := p.readWay(id)
	switch {
	case err != nil:
		return secret, err
	case way == WaySwap:
		return secret, nil
	case way == WayText:
		return secret, ErrWayClosed
	}
	if _, err := io.ReadFull(rand, secret[:]); err != nil {
		return secret, fmt.Errorf("join: the role swap's secret could not be drawn: %w", err)
	}
	line := []byte(waySwapWord + hex.EncodeToString(secret[:]) + "\n")
	clear(secret[:])
	err = p.mark(id, line)
	clear(line)
	if err != nil {
		return secret, err
	}
	switch way, secret, err = p.readWay(id); {
	case err != nil:
		return secret, err
	case way != WaySwap:
		return secret, ErrWayClosed
	}
	return secret, nil
}

func (p *Pins) Way(id string) (Way, error) {
	way, secret, err := p.readWay(id)
	clear(secret[:])
	return way, err
}

// mark makes the way mark of the pinned run id with line, by create-if-absent, and takes a mark that is there already as
// the run's.
func (p *Pins) mark(id string, line []byte) error {
	if err := ownerv1.CheckID(id); err != nil {
		return fmt.Errorf("join: the invite pin: %w", err)
	}
	if _, err := os.Lstat(filepath.Join(p.dir, id)); err != nil {
		return fmt.Errorf("join: a way is recorded only with its run's pin: %w", err)
	}
	if err := p.create(wayName(id), line); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	return nil
}

// readWay is the way mark of the run id and, for [WaySwap], the secret that it keeps. A mark in no spelling of the 2 is
// refused, because something other than a run wrote it.
func (p *Pins) readWay(id string) (Way, [agentdoc.SwapSecretSize]byte, error) {
	var secret [agentdoc.SwapSecretSize]byte
	if err := ownerv1.CheckID(id); err != nil {
		return WayNone, secret, fmt.Errorf("join: the invite pin: %w", err)
	}
	raw, err := p.read(wayName(id))
	defer clear(raw)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return WayNone, secret, nil
	case err != nil:
		return WayNone, secret, err
	case string(raw) == wayTextLine:
		return WayText, secret, nil
	}
	hexSecret, ok := bytes.CutPrefix(raw, []byte(waySwapWord))
	hexSecret, nl := bytes.CutSuffix(hexSecret, []byte("\n"))
	// The secret is checked as bytes, so that no copy of it is made that clear can't reach.
	if ok && nl && len(hexSecret) == hex.EncodedLen(len(secret)) && !bytes.ContainsAny(hexSecret, "ABCDEF") {
		if _, err := hex.Decode(secret[:], hexSecret); err == nil {
			return WaySwap, secret, nil
		}
	}
	return WayNone, secret, fmt.Errorf("join: the way mark %s is not one that a run writes. Move it away", filepath.Join(p.dir, wayName(id)))
}

func wayName(id string) string { return id + ".way" }

// Answer is the answer nonce E of the pinned join request id. The first call draws E from rand and keeps it in
// `<id>.answer` by create-if-absent, so the run of 1 request posts 1 E on this device; the caller clears E.
func (p *Pins) Answer(id string, rand io.Reader) ([]byte, error) {
	if err := ownerv1.CheckID(id); err != nil {
		return nil, fmt.Errorf("join: the request pin: %w", err)
	}
	if _, err := os.Lstat(filepath.Join(p.dir, id)); err != nil {
		return nil, fmt.Errorf("join: an answer is kept only with its request's pin: %w", err)
	}
	drawn := make([]byte, agentdoc.NonceSize)
	defer clear(drawn)
	if _, err := io.ReadFull(rand, drawn); err != nil {
		return nil, fmt.Errorf("join: the answer could not be drawn: %w", err)
	}
	line := []byte(hex.EncodeToString(drawn) + "\n")
	err := p.create(answerName(id), line)
	clear(line)
	if err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	return p.keptAnswer(id)
}

func (p *Pins) keptAnswer(id string) ([]byte, error) {
	raw, err := p.read(answerName(id))
	defer clear(raw)
	if err != nil {
		return nil, err
	}
	hexAnswer, nl := bytes.CutSuffix(raw, []byte("\n"))
	answer := make([]byte, agentdoc.NonceSize)
	// The answer is checked as bytes, so that no copy of it is made that clear can't reach.
	if nl && len(hexAnswer) == hex.EncodedLen(len(answer)) && !bytes.ContainsAny(hexAnswer, "ABCDEF") {
		if _, err := hex.Decode(answer, hexAnswer); err == nil {
			return answer, nil
		}
	}
	clear(answer)
	return nil, fmt.Errorf("join: the answer %s is not one that a run writes. Move it away", filepath.Join(p.dir, answerName(id)))
}

func answerName(id string) string { return id + ".answer" }

// create makes the file name of the store with data, by create-if-absent. An error that [errors.Is] matches with [fs.ErrExist]
// is a file there already.
func (p *Pins) create(name string, data []byte) error {
	return localstate.CreateNew(filepath.Join(p.dir, name), filepath.Join(p.dir, localstate.TempName(name)), data)
}

// read returns the pin file name of the store. It opens the file with O_NOFOLLOW, so that a link is refused, and O_NONBLOCK,
// so that a FIFO can't hang the open, and judges the Fstat by [localstate.PrivateFileFault] before a bounded read.
func (p *Pins) read(name string) ([]byte, error) { return p.readUpTo(name, maxPinFile) }

func (p *Pins) readUpTo(name string, limit int) ([]byte, error) {
	path := filepath.Join(p.dir, name)
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: an invite_id that CheckID held to hex, in the store's directory
	if err != nil {
		return nil, fmt.Errorf("join: the invite pin %s can't be opened, and a link there is refused. Move it away: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("join: the invite pin: %w", err)
	}
	if why := localstate.PrivateFileFault(fi, os.Geteuid()); why != "" {
		return nil, fmt.Errorf("join: the invite pin %s %s", path, why)
	}
	raw, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	switch {
	case err != nil:
		return nil, fmt.Errorf("join: the invite pin: %w", err)
	case len(raw) > limit:
		return nil, fmt.Errorf("join: the invite pin %s is over %d bytes: %w", path, limit, localstate.ErrTooLarge)
	}
	return raw, nil
}

// sweep removes the temporary files of the ended invite id that names, the store's listing, holds. It keeps the pin and
// its count.
func (p *Pins) sweep(id string, names []string) error {
	for _, name := range names {
		if !localstate.IsTemp(name) || !strings.HasPrefix(name, "."+id) {
			continue
		}
		if err := os.Remove(filepath.Join(p.dir, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("join: sweep the ended invite's temporary file: %w", err)
		}
	}
	return nil
}

func missName(id string, i int) string { return id + "." + strconv.Itoa(i) }

// pinLine is the 1 spelling of a pin, so that a pin is compared by its bytes.
func pinLine(join [sha256.Size]byte, expires time.Time) []byte {
	return []byte(hex.EncodeToString(join[:]) + " " + strconv.FormatInt(expires.Unix(), 10) + "\n")
}

func pinExpires(raw []byte) (time.Time, error) {
	hash, unix, _ := strings.Cut(strings.TrimSuffix(string(raw), "\n"), " ")
	sum, herr := hex.DecodeString(hash)
	secs, serr := strconv.ParseInt(unix, 10, 64)
	if herr == nil && serr == nil && len(sum) == sha256.Size {
		if expires := time.Unix(secs, 0); bytes.Equal(raw, pinLine([sha256.Size]byte(sum), expires)) {
			return expires, nil
		}
	}
	return time.Time{}, errors.New("it is not a pin. Move it away")
}
