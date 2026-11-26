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
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

// MaxMisses is how many well-formed codes that differ an approver takes for 1 invite on 1 device, across runs, before it
// cancels the invite with CANCEL_REASON_MISMATCH.
const MaxMisses = 3

const (
	// pinSkew is how long past an invite's expires its pin and count are kept before an approver may drop them.
	pinSkew    = 30 * time.Second
	maxPinFile = 128
)

var ErrPinned = errors.New("this device pinned another join of the invite, and it reveals for and approves only that one")

// Pins is the approver's store of the joins that it pinned and of the codes that differed, shared by every tilism process on
// this device. Every file is made by create-if-absent, so 2 approvers on 1 device take distinct tries and the store takes no
// lock.
type Pins struct{ dir string }

// OpenPins opens the pin store of the owner state directory owner and makes its directory 0700 when it is missing. It
// refuses a directory or pin file that is a link or that someone else may reach, so that nothing planted there decides a
// pin. It drops every pin whose invite's expires plus 30 seconds is before now.
func OpenPins(owner string, now time.Time) (*Pins, error) {
	dir := filepath.Join(owner, localstate.InvitePinsDir)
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
			if err := p.drop(name, names); err != nil {
				return nil, err
			}
		}
	}
	return p, nil
}

// privateDirNames lists dir after judging it by [localstate.PrivateDirFault]. It opens dir with O_NOFOLLOW, so that a link
// to a private directory is refused too, and judges the Fstat of the open directory.
func privateDirNames(dir string) ([]string, error) {
	d, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0) //nolint:gosec // G304: a fixed name in the owner state directory
	switch {
	case errors.Is(err, syscall.ELOOP), errors.Is(err, syscall.ENOTDIR), errors.Is(err, syscall.EMLINK):
		return nil, fmt.Errorf("join: the invite pins %s is a link or not a directory. Move it away", dir)
	case err != nil:
		return nil, fmt.Errorf("join: the invite pins: %w", err)
	}
	defer func() { _ = d.Close() }()
	fi, err := d.Stat()
	if err != nil {
		return nil, fmt.Errorf("join: the invite pins: %w", err)
	}
	if why := localstate.PrivateDirFault(fi, os.Geteuid()); why != "" {
		return nil, fmt.Errorf("join: the invite pins %s %s", dir, why)
	}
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

// create makes the file name of the store with data, by create-if-absent. An error that [errors.Is] matches with [fs.ErrExist]
// is a file there already.
func (p *Pins) create(name string, data []byte) error {
	return localstate.CreateNew(filepath.Join(p.dir, name), filepath.Join(p.dir, localstate.TempName(name)), data)
}

// read returns the pin file name of the store. It opens the file with O_NOFOLLOW, so that a link is refused, and O_NONBLOCK,
// so that a FIFO can't hang the open, and judges the Fstat by [localstate.PrivateFileFault] before a bounded read.
func (p *Pins) read(name string) ([]byte, error) {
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
	raw, err := io.ReadAll(io.LimitReader(f, maxPinFile+1))
	switch {
	case err != nil:
		return nil, fmt.Errorf("join: the invite pin: %w", err)
	case len(raw) > maxPinFile:
		return nil, fmt.Errorf("join: the invite pin %s is over %d bytes: %w", path, maxPinFile, localstate.ErrTooLarge)
	}
	return raw, nil
}

// drop removes the pin id with its count and their temporary files. The pin goes last, so that a crash part way leaves a pin
// that the next [OpenPins] drops again.
func (p *Pins) drop(id string, names []string) error {
	var gone []string
	for i := MaxMisses; i >= 1; i-- {
		gone = append(gone, missName(id, i))
	}
	for _, name := range names {
		if localstate.IsTemp(name) && strings.HasPrefix(name, "."+id) {
			gone = append(gone, name)
		}
	}
	for _, name := range append(gone, id) {
		if err := os.Remove(filepath.Join(p.dir, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("join: drop the ended invite pin: %w", err)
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
