// Package approvaljournal is the append-only record of the certificates that an approver signed, so that a request gets
// at most 1 certificate. It takes no lock: the caller holds the directory of the file for as long as the journal is
// open.
package approvaljournal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

const (
	phaseSigned = "signed"
	phasePosted = "posted"

	// maxJournal bounds the read of the journal at start. [Journal.compact] runs on every pass, so a file over the cap is one
	// that something else has filled.
	maxJournal = 16 << 20

	// retention is how long after its ts a line is kept: the 15 minutes of a request's window ([agentdoc.CheckStoredWindow])
	// and a minute for the clock skew and a margin.
	retention = 16 * time.Minute
)

var (
	// ErrJournal is a journal that cannot be believed or written: a line that does not decode or breaks the journal's
	// rules, a file over its cap, or an append that failed. The caller exits and signs nothing, because a certificate that
	// the journal cannot record could be signed twice.
	ErrJournal        = errors.New("approvaljournal: the journal cannot be used")
	ErrReplay         = errors.New("approvaljournal: the request has a signed line already")
	ErrOtherRequest   = errors.New("approvaljournal: the request is not the one that was signed")
	ErrNotCertificate = errors.New("approvaljournal: the journaled bytes are not a certificate")
	// ErrFinal is what an [Upload]'s error wraps when the coordinator answered that it will not store the certificate.
	// [Journal.Post] then journals the line as posted, so it is not uploaded again.
	ErrFinal = errors.New("approvaljournal: the coordinator will not store this certificate")
)

// Upload sends the certificate that was journaled for the request id to the coordinator. It returns nil once the
// coordinator holds those bytes, whether it stored them or already had them, an error that wraps [ErrFinal] when the
// coordinator answered that it never will, and any other error for a call that failed.
type Upload func(ctx context.Context, id string, cert []byte) error

type Signed struct {
	ID     string
	Cert   []byte
	Digest []byte
}

// Matches is nil when req is the request that s was signed for, and [ErrOtherRequest] when it is another document. Callers that send
// a journaled certificate again use it, so that a service that lists another document under the same ID gets nothing sent.
func (s Signed) Matches(req agentdoc.Request) error {
	digest, err := DigestOf(req)
	if err != nil {
		return err
	}
	if !bytes.Equal(digest, s.Digest) {
		return ErrOtherRequest
	}
	return nil
}

// ParseCert is the certificate in journaled bytes, or an [ErrNotCertificate] that says whether they are no key or a key that
// is no certificate.
func ParseCert(raw []byte) (*ssh.Certificate, error) {
	pub, err := ssh.ParsePublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: they are no public key: %w", ErrNotCertificate, err)
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok {
		return nil, fmt.Errorf("%w: they are a %s key", ErrNotCertificate, pub.Type())
	}
	return cert, nil
}

// line is 1 line of the file. A signed line holds the SHA-256 of the request's canonical bytes and no more of the request,
// because a request holds the agent's reason and CI token.
type line struct {
	ID     string `json:"id"`
	TS     uint64 `json:"ts"`
	Phase  string `json:"phase"`
	Cert   []byte `json:"cert,omitempty"`
	Digest []byte `json:"digest,omitempty"`
}

// DigestOf is the SHA-256 of the request's canonical bytes, which are the bytes that the agent signed, so that 2
// requests have 1 digest only when they are the same document.
func DigestOf(req agentdoc.Request) ([]byte, error) {
	raw, err := canon.Encode(req)
	if err != nil {
		return nil, fmt.Errorf("approvaljournal: encode the request: %w", err)
	}
	sum := sha256.Sum256(raw)
	return sum[:], nil
}

type record struct {
	line
	posted bool
}

// Journal is the append-only record of what an approver signed, each line synced before the next step. [Journal.Sign]
// records a certificate before anything uploads it, and [Journal.Post] uploads the journaled bytes and only then records
// that it did. A refusal is never journaled, so a request that was refused is decided again.
type Journal struct {
	path   string
	f      *os.File
	recs   map[string]record
	failed error // the first failed append, returned by every later one, since the file's tail is then unknown
}

// Open reads the journal at path, drops the records that are past [record.keep], and rewrites the file, making it when there
// is none. A last line with no newline is an append that a crash cut short and was never acted on, so it is dropped. Any
// other line that does not decode or that [Journal.admit] refuses is an [ErrJournal].
func Open(path string, now time.Time) (*Journal, error) {
	j := &Journal{path: path, recs: map[string]record{}}
	raw, err := localstate.ReadFile(path, maxJournal)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: %w", ErrJournal, err)
	}
	lines := bytes.Split(raw, []byte{'\n'})
	for i, b := range lines[:len(lines)-1] {
		var l line
		if err := localstate.DecodeJSON(b, &l); err != nil {
			return nil, fmt.Errorf("%w: line %d: %w", ErrJournal, i+1, err)
		}
		if err := j.admit(l); err != nil {
			return nil, fmt.Errorf("%w: line %d: %w", ErrJournal, i+1, err)
		}
		j.apply(l)
	}
	maps.DeleteFunc(j.recs, func(_ string, r record) bool { return !r.keep(now) })
	if err := j.rewrite(); err != nil {
		return nil, err
	}
	return j, nil
}

// Compact drops the records that nothing can replay any more, and rewrites the file only when a record went. A
// long-running caller runs it at the start of every pass, which keeps the file under [maxJournal].
func (j *Journal) Compact(now time.Time) error {
	if j.failed != nil {
		return j.failed
	}
	before := len(j.recs)
	maps.DeleteFunc(j.recs, func(_ string, r record) bool { return !r.keep(now) })
	if len(j.recs) == before {
		return nil
	}
	return j.rewrite()
}

// rewrite replaces the file by a temporary file, a sync and a rename, then reopens it for appending, because the open
// handle would append to the old inode. Any error is final: the handle may be on the wrong file.
func (j *Journal) rewrite() (err error) {
	defer func() {
		if err != nil {
			err = fmt.Errorf("%w: rewrite: %w", ErrJournal, err)
			j.failed = err
		}
	}()
	if err = localstate.WriteFile(j.path, j.encode()); err != nil {
		return err
	}
	f, err := os.OpenFile(j.path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	old := j.f
	j.f = f
	if old != nil {
		return old.Close()
	}
	return nil
}

// admit is the 1 rule of what a line may be, read at start or about to be written: a signed line carries a certificate
// within the coordinator's cap and its request's digest and follows no signed line, and a posted line follows its signed
// line.
func (j *Journal) admit(l line) error {
	_, seen := j.recs[l.ID]
	switch {
	case !names.ValidHex16(l.ID):
		return errors.New("the ID is not 32 lower-case hex digits")
	case l.TS > canon.MaxSafeInt:
		return errors.New("the ts is not a safe integer")
	case l.Phase == phaseSigned && seen:
		return fmt.Errorf("%w: %s", ErrReplay, l.ID)
	case l.Phase == phaseSigned && (len(l.Cert) == 0 || len(l.Cert) > ownerv1.MaxCert):
		return fmt.Errorf("a signed line holds a certificate of 1 to %d bytes", ownerv1.MaxCert)
	case l.Phase == phaseSigned && len(l.Digest) != sha256.Size:
		return fmt.Errorf("a signed line holds the %d-byte digest of its request", sha256.Size)
	case l.Phase == phasePosted && (!seen || len(l.Cert) != 0 || len(l.Digest) != 0):
		return errors.New("a posted line follows its signed line and carries nothing")
	case l.Phase != phaseSigned && l.Phase != phasePosted:
		return errors.New("the phase is neither signed nor posted")
	}
	return nil
}

func (j *Journal) apply(l line) {
	if l.Phase == phaseSigned {
		j.recs[l.ID] = record{line: l}
		return
	}
	r := j.recs[l.ID]
	r.posted = true
	j.recs[l.ID] = r
}

// keep reports whether the line may still be replayed. A ts ahead of the clock keeps its line, because a clock that was set
// back makes the request readable again when it catches up.
func (r record) keep(now time.Time) bool {
	behind := now.Unix() - int64(r.TS) //nolint:gosec // admit holds ts to a safe integer
	return behind <= int64(retention/time.Second)
}

func (j *Journal) encode() []byte {
	var out []byte
	for _, id := range slices.Sorted(maps.Keys(j.recs)) {
		r := j.recs[id]
		out = append(out, marshal(r.line)...)
		if r.posted {
			out = append(out, marshal(line{ID: id, TS: r.TS, Phase: phasePosted})...)
		}
	}
	return out
}

func marshal(l line) []byte {
	b, _ := json.Marshal(l)
	return append(b, '\n')
}

func (j *Journal) Close() error { return j.f.Close() }

// Signed reports whether the journal holds a signed line for the request id, which is the replay check.
func (j *Journal) Signed(id string) bool { _, ok := j.recs[id]; return ok }

// Sign journals a certificate that the caller made for the verified request req and returns once the line is synced. The
// caller uploads it only through [Journal.Post] and never when Sign fails. An [ErrReplay] is a request that was signed
// already, and an [ErrJournal] is the end of the caller.
func (j *Journal) Sign(req agentdoc.Request, cert []byte) error {
	digest, err := DigestOf(req)
	if err != nil {
		return err
	}
	return j.append(line{ID: req.ID, TS: req.TS, Phase: phaseSigned, Cert: cert, Digest: digest})
}

// Post uploads the certificate that the journal holds for id, then journals that it did, and uploads nothing for a
// request that is posted already. A failed call leaves the line pending for [Journal.Pending]. An answer that wraps
// [ErrFinal] journals the line as posted too, and Post returns that error.
func (j *Journal) Post(ctx context.Context, id string, upload Upload) error {
	r, ok := j.recs[id]
	if !ok {
		return fmt.Errorf("approvaljournal: %s has no signed line", id)
	}
	if r.posted {
		return nil
	}
	err := upload(ctx, id, r.Cert)
	if err == nil || errors.Is(err, ErrFinal) {
		if appendErr := j.append(line{ID: id, TS: r.TS, Phase: phasePosted}); appendErr != nil {
			return appendErr
		}
	}
	if err != nil {
		return fmt.Errorf("approvaljournal: upload %s: %w", id, err)
	}
	return nil
}

// Pending is the certificates that were signed and not posted, whose request is still inside its window, in order of
// ID.
func (j *Journal) Pending(now time.Time) []Signed {
	var out []Signed
	for _, id := range slices.Sorted(maps.Keys(j.recs)) {
		if r := j.recs[id]; !r.posted && agentdoc.CheckStoredWindow(r.TS, now) == nil {
			out = append(out, Signed{ID: id, Cert: r.Cert, Digest: r.Digest})
		}
	}
	return out
}

// append writes l whole, syncs it, and only then counts it. A failure is final, since the file may now end in half a line
// that a later line would bury.
func (j *Journal) append(l line) error {
	if j.failed != nil {
		return j.failed
	}
	if err := j.admit(l); err != nil {
		return err
	}
	_, err := j.f.Write(marshal(l))
	if err == nil {
		err = j.f.Sync()
	}
	if err != nil {
		j.failed = fmt.Errorf("%w: append: %w", ErrJournal, err)
		return j.failed
	}
	j.apply(l)
	return nil
}
