package hostjoin

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/scrypt"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

const (
	// recordVersion is the v of a [Record], of an answered mark and of the marks' salt. A reader refuses any other.
	recordVersion = 1
	// maxRecordFile caps the read and the write of a record: an answer of 81,920 bytes, an offer of 8,192 in base64, and
	// 16 KiB for the rest.
	maxRecordFile = 192 << 10
	maxMarkFile   = 256
	// maxClaimFile caps the read and the write of a kept claim: an offer of [hostanchor.MaxOffer] bytes as the 10,924 of
	// its base64, and 5 KiB for the rest.
	maxClaimFile = 16 << 10

	// claimLife is how long a code lives at the server, which bounds a record whose answer never went out, from its claim.
	claimLife = 900 * time.Second
	// claimLapse is how long the service holds a claim that has no answer.
	claimLapse = 300 * time.Second
	// answeredLife is how long the device keeps the record of a code that it answered: the code's 900 seconds and 30 of
	// margin.
	answeredLife = 930 * time.Second

	// markN is scrypt's cost of a secret's mark, with r 8 and p 1: about 50 ms and 32 MiB for each mark, so that a reader of
	// the owner state who tries each of the 2^40 secrets spends centuries and not the minutes of a bare hash.
	markN = 1 << 15
	// saltSize is the bytes of the marks' salt, 1 for each device, so that no table of marks serves 2 devices.
	saltSize = 16
	lockPoll = 50 * time.Millisecond

	recordPrefix = "record-"
	markPrefix   = "answered-"
	claimPrefix  = "claim-"
	lockPrefix   = "lock-"
	jsonSuffix   = ".json"
	// marksLock is the lock of the marks, which [Store.markAnswered] takes so that its look for a mark and its new mark
	// are 1 step.
	saltFile  = "salt.json"
	marksLock = "marks.lock"
)

// End is the id of a record's end, as `tilism host join --json` names it. A record with an End is final, and a run for its
// name says that end again.
type End string

// The ends that the run gives a record. The CLI gives the ends of the steps after Ta with [Run.EndJoin].
const (
	EndWrongCode End = "wrong-code"
	EndMismatch  End = "mismatch"
	EndCancelled End = "cancelled"
	EndExpired   End = "expired"
	EndLost      End = "lost"
)

// ErrTried is a code whose secret this device has answered, whatever handle came with it.
var ErrTried = errors.New("hostjoin: this device already answered that code")

// Record is what the owner state keeps of 1 join for the server name Name, from its claim to its end. Offer, Ya and SID are
// the service's word until Confirmed, and TaSHA256 is a hash so that a reader of the owner state learns nothing that makes a
// Ta.
type Record struct {
	V            int      `json:"v"`
	Name         string   `json:"name"`
	Handle       string   `json:"handle"`
	Mark         string   `json:"mark"`
	SID          []byte   `json:"sid"`
	Ya           []byte   `json:"ya"`
	Offer        []byte   `json:"offer"`
	Addrs        []string `json:"addrs"`
	Anchor       []byte   `json:"anchor"`
	Answer       []byte   `json:"answer"`
	Yb           []byte   `json:"yb"`
	Tb           []byte   `json:"tb"`
	TaSHA256     []byte   `json:"ta_sha256"`
	AccountCheck string   `json:"account_check"`
	// ClaimedAt is the Unix time of the claim that message 1 came from, and AnsweredAt that of the answer, 0 until it was made.
	// Answered is the mark that the service said it holds the answer, which `answered` reports.
	ClaimedAt  int64 `json:"claimed_at"`
	AnsweredAt int64 `json:"answered_at"`
	Answered   bool  `json:"answered"`
	Confirmed  bool  `json:"confirmed"`
	// Approved is set by [Run.Approve] once the approval has published the server. Nothing past the approval is undone, so a
	// cancel leaves such a record.
	Approved bool `json:"approved"`
	// CA is what the approval's publish did to the routine CA, the zero value before the approval.
	CA     RoutineCA `json:"routine_ca"`
	End    End       `json:"end"`
	Reason string    `json:"reason"`
	Detail string    `json:"detail"`
}

// Ending is an end with the reason and the detail that its document carries, both "" for an end that has neither.
type Ending struct {
	End    End
	Reason string
	Detail string
}

// lapsed is whether r has lapsed at now: 930 seconds after its answer was made, or 900 after its claim when it has
// none.
func (r Record) lapsed(now time.Time) bool {
	if r.AnsweredAt != 0 {
		return !now.Before(time.Unix(r.AnsweredAt, 0).Add(answeredLife))
	}
	return !now.Before(time.Unix(r.ClaimedAt, 0).Add(claimLife))
}

// ended is r with the end e and without its TaSHA256, which nothing needs once a record has ended.
func (r Record) ended(e Ending) Record {
	r.End, r.Reason, r.Detail, r.TaSHA256 = e.End, e.Reason, e.Detail, nil
	return r
}

// keptClaim is the message 1 of a claim that a peek kept under its handle, which the answering run answers from because
// the owner confirmed the sheet from its offer. Only the code whose mark is Mark takes it.
type keptClaim struct {
	V         int    `json:"v"`
	Handle    string `json:"handle"`
	Mark      string `json:"mark"`
	SID       []byte `json:"sid"`
	Ya        []byte `json:"ya"`
	Offer     []byte `json:"offer"`
	ClaimedAt int64  `json:"claimed_at"`
}

func (c keptClaim) lapsed(now time.Time) bool {
	return !now.Before(time.Unix(c.ClaimedAt, 0).Add(claimLapse))
}

// sameClaim is whether c and o are 1 claim of 1 code: a repeat claim by the claiming tenant changes nothing at the
// service, so its 300 seconds still run from the first.
func (c keptClaim) sameClaim(o keptClaim) bool {
	return c.Handle == o.Handle && c.Mark == o.Mark && bytes.Equal(c.SID, o.SID) && bytes.Equal(c.Ya, o.Ya) && bytes.Equal(c.Offer, o.Offer)
}

// Store is the records of server joins, the kept claims and the marks of the answered secrets, in [localstate.HostJoinsDir].
// A mark is made under the marks' lock so that 2 runs, in 1 process or 2, never both answer 1 secret, and a name's record is
// read and written only under its lock ([Store.lockName]).
type Store struct {
	dir  string
	salt []byte
	n    int
}

// OpenStore opens the store of the owner state directory owner, an absolute path, and makes its directory 0700 and the
// marks' salt when either is missing. It refuses a directory that is a link or that someone else may reach.
func OpenStore(owner string) (*Store, error) { return openStore(owner, markN) }

// openStore is [OpenStore] with the marks made at scrypt's cost n, which only a test lowers.
func openStore(owner string, n int) (*Store, error) {
	dir := filepath.Join(owner, localstate.HostJoinsDir)
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, fmt.Errorf("hostjoin: the join records: %w", err)
	}
	d, err := localstate.OpenPrivateDir(dir)
	if err != nil {
		return nil, fmt.Errorf("hostjoin: the join records: %w. Move it away", err)
	}
	_ = d.Close()
	s := &Store{dir: dir, n: n}
	if s.salt, err = s.readSalt(); err != nil {
		return nil, err
	}
	return s, nil
}

type salt struct {
	V    int    `json:"v"`
	Salt []byte `json:"salt"`
}

// readSalt reads the marks' salt, and makes it from crypto/rand when it is missing. 2 processes that make it at once
// both get the 1 that linked first.
func (s *Store) readSalt() ([]byte, error) {
	path := filepath.Join(s.dir, saltFile)
	for range 2 {
		var got salt
		switch found, err := readPrivate(path, maxMarkFile, &got); {
		case err != nil:
			return nil, err
		case found && (got.V != recordVersion || len(got.Salt) != saltSize):
			return nil, fmt.Errorf("hostjoin: %s is of another version or size. Move it away", path)
		case found:
			return got.Salt, nil
		}
		fresh := make([]byte, saltSize)
		_, _ = rand.Read(fresh)
		raw, err := json.Marshal(salt{V: recordVersion, Salt: fresh})
		if err != nil {
			return nil, err
		}
		if err := localstate.CreateNew(path, filepath.Join(s.dir, localstate.TempName(saltFile)), raw); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("hostjoin: the marks' salt: %w", err)
		}
	}
	return nil, fmt.Errorf("hostjoin: %s does not read after it was made", path)
}

// markOf is scrypt of code's secret under the device's salt, in hexadecimal. The mark is kept only inside files, never in
// a file name or an error, and its cost is what keeps a reader of those files from the secret.
func (s *Store) markOf(code agentdoc.JoinCode) (string, error) {
	sum, err := scrypt.Key([]byte(code.Secret()), s.salt, s.n, 8, 1, 32)
	if err != nil {
		return "", fmt.Errorf("hostjoin: the answered mark: %w", err)
	}
	return hex.EncodeToString(sum), nil
}

type mark struct {
	V    int    `json:"v"`
	At   int64  `json:"at"`
	Mark string `json:"mark"`
}

// answered is whether this device has answered the secret whose mark is m. A mark file that does not read is an error,
// because it may be m's.
func (s *Store) answered(m string) (bool, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return false, fmt.Errorf("hostjoin: the join records: %w", err)
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), markPrefix) {
			continue
		}
		var got mark
		switch found, err := readPrivate(filepath.Join(s.dir, e.Name()), maxMarkFile, &got); {
		case err != nil:
			return false, err
		case found && got.V != recordVersion:
			return false, fmt.Errorf("hostjoin: the answered mark %s is of another version. Move it away", e.Name())
		case found && subtle.ConstantTimeCompare([]byte(got.Mark), []byte(m)) == 1:
			return true, nil
		}
	}
	return false, nil
}

// markAnswered checks that the secret whose mark is m is unanswered and records it as answered at now in 1 step under
// the marks' lock, and a secret that has a mark is [ErrTried]. The new mark's file is named at random, because a name
// made from m would put m in every error that names the path.
func (s *Store) markAnswered(ctx context.Context, m string, now time.Time) (err error) {
	lock, err := localstate.WaitLock(ctx, filepath.Join(s.dir, marksLock), lockPoll)
	if err != nil {
		return fmt.Errorf("hostjoin: the answered marks: %w", err)
	}
	defer func() {
		if rerr := lock.Release(); rerr != nil {
			err = errors.Join(err, rerr)
		}
	}()
	if err := s.dropLapsed(now); err != nil {
		return err
	}
	switch answered, err := s.answered(m); {
	case err != nil:
		return err
	case answered:
		return ErrTried
	}
	raw, err := json.Marshal(mark{V: recordVersion, At: now.Unix(), Mark: m})
	if err != nil {
		return err
	}
	name := markPrefix + rand.Text() + jsonSuffix
	return localstate.CreateNew(filepath.Join(s.dir, name), filepath.Join(s.dir, localstate.TempName(name)), raw)
}

// dropLapsed removes every mark 930 seconds old at now and every kept claim whose code is 900 seconds old. A file that
// does not read is kept, because a secret is never answered twice on a guess that its mark is old.
func (s *Store) dropLapsed(now time.Time) error {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return fmt.Errorf("hostjoin: the join records: %w", err)
	}
	for _, e := range entries {
		name := e.Name()
		if localstate.IsTemp(name) {
			continue
		}
		path := filepath.Join(s.dir, name)
		var at int64
		var life time.Duration
		switch {
		case strings.HasPrefix(name, markPrefix):
			var m mark
			if found, err := readPrivate(path, maxMarkFile, &m); err != nil || !found || m.V != recordVersion {
				continue
			}
			at, life = m.At, answeredLife
		case strings.HasPrefix(name, claimPrefix):
			var c keptClaim
			if found, err := readPrivate(path, maxClaimFile, &c); err != nil || !found || c.V != recordVersion {
				continue
			}
			at, life = c.ClaimedAt, claimLife
		default:
			continue
		}
		if now.Before(time.Unix(at, 0).Add(life)) {
			continue
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("hostjoin: a lapsed answered mark or kept claim: %w", err)
		}
	}
	return nil
}

// keepClaim replaces the claim kept under c.Handle with c. A kept claim that is c's own claim again keeps its ClaimedAt,
// which the service's lapse counts from.
func (s *Store) keepClaim(c keptClaim) error {
	var was keptClaim
	switch found, err := readPrivate(s.claimPath(c.Handle), maxClaimFile, &was); {
	case err != nil:
		return err
	case found && was.V == recordVersion && was.sameClaim(c):
		c.ClaimedAt = min(c.ClaimedAt, was.ClaimedAt)
	}
	c.V = recordVersion
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if len(raw) > maxClaimFile {
		return fmt.Errorf("hostjoin: the kept claim of %s is over %d bytes", c.Handle, maxClaimFile)
	}
	return localstate.WriteFile(s.claimPath(c.Handle), raw)
}

// readClaim returns the claim that a peek kept under handle for the secret whose mark is m, and false when there is none
// or a peek of another code with the same handle kept it.
func (s *Store) readClaim(handle, m string) (keptClaim, bool, error) {
	var c keptClaim
	found, err := readPrivate(s.claimPath(handle), maxClaimFile, &c)
	switch {
	case err != nil:
		return keptClaim{}, false, err
	case !found:
		return keptClaim{}, false, nil
	case c.V != recordVersion || c.Handle != handle:
		return keptClaim{}, false, fmt.Errorf("hostjoin: the kept claim of %s is of another version or another handle. Move it away", handle)
	case c.Mark != m:
		return keptClaim{}, false, nil
	}
	return c, true, nil
}

func (s *Store) dropClaim(handle string) error {
	if err := os.Remove(s.claimPath(handle)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("hostjoin: the kept claim of %s: %w", handle, err)
	}
	return nil
}

// claimPath is the path of the claim kept under handle, which [agentdoc.ReadJoinCode] read, so it is 4 Crockford
// characters and safe in a path.
func (s *Store) claimPath(handle string) string {
	return filepath.Join(s.dir, claimPrefix+handle+jsonSuffix)
}

// nameLock is a held lock of 1 server name's record. A run lets it go only while it waits on the service for message 3
// ([Run.poll]), and reads the record again once it holds the lock again.
type nameLock struct {
	path string
	held *localstate.FileLock
}

// lockName takes name's lock, waiting for it while ctx lasts. A name that is not a server name is refused before it becomes
// a path.
func (s *Store) lockName(ctx context.Context, name string) (*nameLock, error) {
	path, err := s.namePath(lockPrefix, name, "")
	if err != nil {
		return nil, err
	}
	l := &nameLock{path: path}
	return l, l.take(ctx)
}

func (l *nameLock) take(ctx context.Context) error {
	held, err := localstate.WaitLock(ctx, l.path, lockPoll)
	if err != nil {
		return fmt.Errorf("hostjoin: the lock of the join record: %w", err)
	}
	l.held = held
	return nil
}

func (l *nameLock) release() error {
	if l.held == nil {
		return nil
	}
	err := l.held.Release()
	l.held = nil
	return err
}

func (l *nameLock) releaseTo(err *error) {
	if rerr := l.release(); rerr != nil {
		*err = errors.Join(*err, rerr)
	}
}

// Read returns the record of the server name name, and false when there is none. A name that is not a server name is refused
// before it becomes a path.
func (s *Store) Read(name string) (Record, bool, error) {
	path, err := s.namePath(recordPrefix, name, jsonSuffix)
	if err != nil {
		return Record{}, false, err
	}
	var r Record
	found, err := readPrivate(path, maxRecordFile, &r)
	switch {
	case err != nil:
		return Record{}, false, err
	case !found:
		return Record{}, false, nil
	case r.V != recordVersion || r.Name != name:
		return Record{}, false, fmt.Errorf("hostjoin: the join record %s is of another version or another name. Move it away", path)
	}
	return r, true, nil
}

// readJoin is name's record while it is the join of sid and holds no end, for a run that holds name's lock. Any other is
// [ErrEnded], with the record's end, or with cancelled when another run replaced the join or the record is gone.
func (s *Store) readJoin(name string, sid []byte) (Record, error) {
	rec, found, err := s.Read(name)
	switch {
	case err != nil:
		return Record{}, err
	case !found || !bytes.Equal(rec.SID, sid):
		return Record{}, fmt.Errorf("%w: %s", ErrEnded, EndCancelled)
	case rec.End != "":
		return Record{}, fmt.Errorf("%w: %s", ErrEnded, rec.End)
	}
	return rec, nil
}

// Write replaces the record of r.Name with r, setting its V, under r.Name's lock, so that it never lands between a run's read
// of the record and its write. It waits for the lock with no deadline.
func (s *Store) Write(r Record) (err error) {
	lock, err := s.lockName(context.Background(), r.Name)
	if err != nil {
		return err
	}
	defer lock.releaseTo(&err)
	return s.write(r)
}

// write is [Store.Write] for a run that holds r.Name's lock already.
func (s *Store) write(r Record) error {
	path, err := s.namePath(recordPrefix, r.Name, jsonSuffix)
	if err != nil {
		return err
	}
	r.V = recordVersion
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if len(raw) > maxRecordFile {
		return fmt.Errorf("hostjoin: the join record of %s is over %d bytes", r.Name, maxRecordFile)
	}
	return localstate.WriteFile(path, raw)
}

func (s *Store) namePath(prefix, name, suffix string) (string, error) {
	if !bundle.ValidServer(name) {
		return "", fmt.Errorf("%w: %s is not a server name", bundle.ErrName, canon.Quote([]byte(name)))
	}
	return filepath.Join(s.dir, prefix+name+suffix), nil
}

func readPrivate(path string, limit int, v any) (bool, error) {
	f, err := localstate.OpenPrivateFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("hostjoin: %w. Move it away", err)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	switch {
	case err != nil:
		return false, fmt.Errorf("hostjoin: %s: %w", path, err)
	case len(raw) > limit:
		return false, fmt.Errorf("hostjoin: %s is over %d bytes: %w", path, limit, localstate.ErrTooLarge)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return false, fmt.Errorf("hostjoin: %s does not read: %w", path, err)
	}
	return true, nil
}
