package ca

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	cav1 "github.com/tilism-labs/tilism-access/pkg/proto/ca/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/routinecert"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// Signer is the routine CA's key. Check 2 holds its public key to the head's routine_ca.
type Signer interface {
	PublicKey() ssh.PublicKey
	Sign(rand io.Reader, data []byte) (*ssh.Signature, error)
}

// Heads gives the tenant's policy head as [policydoc.Follower.Head] does: ok false before there is one, and an error that
// wraps [policydoc.ErrExpired] for one that has expired at now. The caller advances it before it judges a batch.
type Heads interface {
	Head(now time.Time) (head policydoc.Parsed, ok bool, err error)
}

// Revocations answers check 6: whether an active revocation record revokes, at now, the ask's agent key, the agent's
// name as a certificate ID, or the principal `account@host` of the ask. An error is no answer, and the CA decides
// nothing on it.
type Revocations interface {
	Revoked(ctx context.Context, d policydoc.Doc, ask agentdoc.Ask, now time.Time) (bool, error)
}

// Spends is the CA's record of the ask IDs it has signed for, which check 4 reads.
type Spends interface {
	Spent(id string) (Spend, bool)
	// Spend records s, and returns only once the record survives a crash of the process or of the machine. It refuses
	// an ID that is spent already.
	Spend(ctx context.Context, s Spend) error
	// Prune forgets the spends that no retry can need any more. The judge calls it, under its lock.
	Prune(ctx context.Context, now time.Time) error
}

// Spend is 1 certificate that the CA signed under an ask's ID, with the SHA-256 of the ask's payload, which tells a retry
// of the same bytes from another ask under the ID. The zero Digest is a spend whose bytes are unknown, so no ask is the
// same bytes as it.
type Spend struct {
	ID     string
	Digest [sha256.Size]byte
	TS     uint64
	Issued int64
	Cert   []byte
}

type Outcome int

const (
	Refused Outcome = iota + 1
	Issued
	// Reposted is the stored certificate of a retry of the same ask bytes, which costs no signature.
	Reposted
)

func (o Outcome) String() string {
	switch o {
	case Refused:
		return "refused"
	case Issued:
		return "issued"
	case Reposted:
		return "reposted"
	}
	return "unknown"
}

// Result is the CA's answer to 1 ask job, which the relay posts with PostResult. Version and Hash name the head that
// judged the job, and are 0 and empty for a job refused with Expired, which no head judged.
type Result struct {
	Outcome Outcome
	Cert    []byte
	Refusal ownerv1.Refusal
	Version uint64
	Hash    string
}

const pass = ownerv1.Refusal_REFUSAL_UNSPECIFIED

func refused(r ownerv1.Refusal) Result { return Result{Outcome: Refused, Refusal: r} }

type Config struct {
	// Tenant is the coordinator's tenant ID that the CA's config names and that every ask must carry. The CA compares
	// an ask with its own, which no document gave it.
	Tenant   string
	Key      Signer
	RelayKey ssh.PublicKey
	// Hosted is true for the vendor's hosted CA, whose heads have no routine_ca_operator, and false for a customer's CA,
	// whose heads say customer.
	Hosted bool
	// Verifier checks each ask's signature, and must be the dual verifier ([sshsig.OpenSSHVerifier]) or a gate around it.
	Verifier    sigdoc.Verifier
	Heads       Heads
	Revocations Revocations
	Spends      Spends
}

// Judge answers the ask jobs of 1 tenant. It judges 1 job at a time, so that 2 jobs of 1 ID cannot both pass check 4
// before either is spent, and it is safe for concurrent use.
type Judge struct {
	mu     sync.Mutex
	c      Config
	pruned time.Time
}

const pruneEvery = time.Minute

func New(c Config) (*Judge, error) {
	if c.Tenant == "" || c.Key == nil || c.RelayKey == nil || c.Verifier == nil || c.Heads == nil || c.Revocations == nil || c.Spends == nil {
		return nil, errors.New("ca: a judge needs a tenant, a key, a relay key, a verifier, heads, revocations and spends")
	}
	return &Judge{c: c}, nil
}

// Judge answers job at now by the CA's checks in order and returns the refusal of the first that fails. It signs, holds
// the certificate to [routinecert.Check] and spends it before returning it, so that every certificate that leaves the
// CA is one that a restart finds. An error is no verdict and spends nothing, and a later poll offers the job again.
func (j *Judge) Judge(ctx context.Context, job *cav1.AskJob, now time.Time) (Result, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.prune(ctx, now); err != nil {
		return Result{}, fmt.Errorf("ca: prune the spends: %w", err)
	}
	head, ok, err := j.c.Heads.Head(now)
	switch {
	case errors.Is(err, policydoc.ErrExpired) || err == nil && !ok:
		return refused(ownerv1.Refusal_REFUSAL_EXPIRED), nil
	case err != nil:
		return Result{}, fmt.Errorf("ca: the policy head: %w", err)
	}
	d := head.Doc()
	r, err := j.judge(ctx, d, job, now)
	if err != nil {
		return Result{}, err
	}
	r.Version, r.Hash = d.Version, head.Hash()
	return r, nil
}

// prune prunes the spends at now unless that was done less than [pruneEvery] before. A clock that stepped back prunes
// again at once, which only keeps more; the caller holds j.mu.
func (j *Judge) prune(ctx context.Context, now time.Time) error {
	if d := now.Sub(j.pruned); d >= 0 && d < pruneEvery {
		return nil
	}
	if err := j.c.Spends.Prune(ctx, now); err != nil {
		return err
	}
	j.pruned = now
	return nil
}

func (j *Judge) judge(ctx context.Context, d policydoc.Doc, job *cav1.AskJob, now time.Time) (Result, error) {
	if j.released(d) {
		return refused(ownerv1.Refusal_REFUSAL_RELEASED), nil
	}
	ask, r, err := j.verify(ctx, d, job)
	if r != pass || err != nil {
		return refused(r), err
	}
	digest := sha256.Sum256(job.GetAsk().GetPayload())
	if s, ok := j.c.Spends.Spent(ask.ID); ok {
		if s.Digest != digest {
			return refused(ownerv1.Refusal_REFUSAL_INVALID), nil
		}
		return j.repost(ctx, d, ask, s, now)
	}
	if agentdoc.CheckWindow(ask.TS, now) != nil {
		return refused(ownerv1.Refusal_REFUSAL_WINDOW), nil //nolint:nilerr // a refusal is a verdict, which is no error of the judge
	}
	if r, err := j.revoked(ctx, d, ask, now); r != pass || err != nil {
		return refused(r), err
	}
	cert, err := routinecert.Build(d, j.c.Tenant, ask, now)
	if err != nil {
		return certRefused(err)
	}
	return j.issue(ctx, d, ask, digest, cert, now)
}

func (j *Judge) released(d policydoc.Doc) bool {
	operator := names.OperatorCustomer
	if j.c.Hosted {
		operator = ""
	}
	return d.RoutineCAOperator != operator || !sameKey(d.RoutineCA, j.c.Key.PublicKey()) || !sameKey(d.CAHost.RelayKey, j.c.RelayKey)
}

// sameKey reports whether line is the key k, by the wire form, so that a line with another comment is the same key.
func sameKey(line string, k ssh.PublicKey) bool {
	got, err := names.KeyLine(line)
	if err != nil {
		return false
	}
	return bytes.Equal(got.Marshal(), k.Marshal())
}

// verify is check 3. An agent that d does not have has no key line, which KeyLine refuses, so its ask is UntrustedKey
// before the verifier runs.
func (j *Judge) verify(ctx context.Context, d policydoc.Doc, job *cav1.AskJob) (agentdoc.Ask, ownerv1.Refusal, error) {
	agent, _ := d.Agents.Get(job.GetAgent())
	key, err := names.KeyLine(agent.Key)
	if err != nil {
		return agentdoc.Ask{}, ownerv1.Refusal_REFUSAL_UNTRUSTED_KEY, nil //nolint:nilerr // a refusal is a verdict, which is no error of the judge
	}
	e := agentdoc.Expect{Key: key, Tenant: j.c.Tenant, Agent: job.GetAgent()}
	ask, err := agentdoc.VerifyAsk(ctx, j.c.Verifier, e, job.GetAsk().GetPayload(), job.GetAsk().GetSig())
	switch {
	case err == nil:
		return ask, pass, nil
	case errors.Is(err, sshsig.ErrCannotVerify), ctx.Err() != nil:
		return agentdoc.Ask{}, pass, fmt.Errorf("ca: verify the ask: %w", err)
	case errors.Is(err, bundle.ErrScope):
		return agentdoc.Ask{}, ownerv1.Refusal_REFUSAL_SCOPE, nil
	}
	return agentdoc.Ask{}, ownerv1.Refusal_REFUSAL_UNTRUSTED_KEY, nil
}

func (j *Judge) revoked(ctx context.Context, d policydoc.Doc, ask agentdoc.Ask, now time.Time) (ownerv1.Refusal, error) {
	revoked, err := j.c.Revocations.Revoked(ctx, d, ask, now)
	switch {
	case err != nil:
		return pass, fmt.Errorf("ca: the revocation records: %w", err)
	case revoked:
		return ownerv1.Refusal_REFUSAL_REVOKED, nil
	}
	return pass, nil
}

// repost answers a retry of the bytes that s was spent for, running check 6 and [routinecert.Check] under the current
// head before it hands out the stored certificate, so a narrowing since the issue is Revoked or Scope here. It skips
// check 5, because a retry may come after the ts has left the window, and it signs nothing.
func (j *Judge) repost(ctx context.Context, d policydoc.Doc, ask agentdoc.Ask, s Spend, now time.Time) (Result, error) {
	if r, err := j.revoked(ctx, d, ask, now); r != pass || err != nil {
		return refused(r), err
	}
	cert, err := parseCert(s.Cert)
	if err != nil {
		return Result{}, err
	}
	if err := routinecert.Check(d, j.c.Tenant, ask, cert, now); err != nil {
		return certRefused(err)
	}
	return Result{Outcome: Reposted, Cert: s.Cert}, nil
}

// certRefused is the refusal of a routinecert refusal: Scope for an ask that no grant covers, and Invalid for the rest.
// Any other error is no verdict.
func certRefused(err error) (Result, error) {
	switch {
	case errors.Is(err, policydoc.ErrScope):
		return refused(ownerv1.Refusal_REFUSAL_SCOPE), nil
	case errors.Is(err, routinecert.ErrInvalid), errors.Is(err, routinecert.ErrUntrustedKey):
		return refused(ownerv1.Refusal_REFUSAL_INVALID), nil
	}
	return Result{}, fmt.Errorf("ca: %w", err)
}

// issue signs cert, checks it as the coordinator will, and spends it. The check needs the signature, so a key that
// signs under another key than its public key says is caught here and goes no further.
func (j *Judge) issue(ctx context.Context, d policydoc.Doc, ask agentdoc.Ask, digest [sha256.Size]byte, cert *ssh.Certificate, now time.Time) (Result, error) {
	if err := cert.SignCert(rand.Reader, j.c.Key); err != nil {
		return Result{}, fmt.Errorf("ca: sign: %w", err)
	}
	if err := routinecert.Check(d, j.c.Tenant, ask, cert, now); err != nil {
		return Result{}, fmt.Errorf("ca: the signed certificate fails its own check: %w", err)
	}
	raw := cert.Marshal()
	if err := j.c.Spends.Spend(ctx, Spend{ID: ask.ID, Digest: digest, TS: ask.TS, Issued: now.Unix(), Cert: raw}); err != nil {
		return Result{}, fmt.Errorf("ca: spend %s: %w", ask.ID, err)
	}
	return Result{Outcome: Issued, Cert: raw}, nil
}

func parseCert(raw []byte) (*ssh.Certificate, error) {
	k, err := ssh.ParsePublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: a stored certificate does not parse: %w", ErrSpends, err)
	}
	cert, ok := k.(*ssh.Certificate)
	if !ok {
		return nil, fmt.Errorf("%w: a stored key is no certificate", ErrSpends)
	}
	return cert, nil
}
