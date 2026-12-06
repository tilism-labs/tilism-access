package agentdir

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/certshape"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/sshconfig"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/approval"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const maxApprovedFile = 8 << 10

var (
	// ErrOtherRequest is an approval whose request document is not the one that the agent signed and kept, so nothing of the
	// answer is believed.
	ErrOtherRequest = errors.New("agentdir: the request that the coordination service returned is not the one this agent signed")
	// ErrNoCertificate is an approval that holds no certificate, or bytes that are no user certificate. Only a certificate
	// that the policy accepts is an approval, whatever the service's state says.
	ErrNoCertificate = errors.New("agentdir: the coordination service returned no certificate for the approved request")
	// ErrCertRefused is a certificate that the agent's own copy of the owner's policy does not accept for the request. It wraps
	// the approval package's refusal, and [agentdoc.ErrWindow] when the certificate was issued outside the 15 minutes that the
	// agent can still check.
	ErrCertRefused = errors.New("agentdir: the certificate is not one that the owner's policy accepts for this request")
	ErrCertEnded   = errors.New("agentdir: the certificate has already ended")
	// ErrCertKept is a failure after the certificate was written: its login is not ready yet, and running `wait` again goes on
	// from the kept certificate with no new check.
	ErrCertKept = errors.New("agentdir: the certificate is kept, and its login is not ready")
	// ErrLoginLeftOut is a kept certificate whose login the owner's policy gives no block in the ssh config. It wraps with
	// [ErrCertKept], and unlike that error's other causes, running `wait` again cannot cure it: only the owner's policy can.
	ErrLoginLeftOut = errors.New("agentdir: the owner's policy leaves this login out of the ssh config")
)

// Approval is what `wait` has of an approved request: the request as the agent signed and kept it, and what the coordination
// service returned beside it.
type Approval struct {
	// Kept is the signed request, and Req its decoded document, which is the only source of the account, host and
	// lifetime that the certificate is checked against.
	Kept KeptRequest
	Req  agentdoc.Request
	// Payload is the request document that the service returned with the certificate, and Cert is the certificate. Both are the
	// service's word until [Accept] has checked them.
	Payload, Cert []byte
}

// Accepted is a login that [Accept] made ready: `ssh Account@Host` works until Until.
type Accepted struct {
	Account, Host string
	Until         time.Time
}

// Accept keeps the certificate of an approved request only when the agent's own copy of the owner's policy accepts it, then writes the ssh config and starts the login holder, under
// the mode lock and the agent lock, which the caller does not hold. The refusals [ErrOtherRequest], [ErrNoCertificate], [ErrCertEnded], [ErrCertRefused] and those of [Follow] come
// before anything is written. [ErrCertKept] is everything after the file was written, with [ErrLoginLeftOut] beside it when the policy is the reason.
func Accept(ctx context.Context, a keys.Admin, paths localstate.Paths, key *keys.AgentKey, exe string, in Approval) (Accepted, error) {
	if !bytes.Equal(in.Payload, in.Kept.Payload) {
		return Accepted{}, ErrOtherRequest
	}
	cert, err := parseCertificate(in.Cert)
	if err != nil {
		return Accepted{}, err
	}
	now := a.Now()
	if ended(cert, now) {
		return Accepted{}, ErrCertEnded
	}
	ml, err := localstate.LockMode(paths)
	if err != nil {
		return Accepted{}, err
	}
	defer func() { _ = ml.Release() }()
	al, err := ml.LockAgent(paths)
	if err != nil {
		return Accepted{}, err
	}
	defer func() { _ = al.Release() }()

	rec, err := Load(paths.Agent)
	if err != nil {
		return Accepted{}, err
	}
	path, err := localstate.ApprovedCertFile(paths.Agent, in.Req.Account, in.Req.Host)
	if err != nil {
		return Accepted{}, err
	}
	head, err := Follow(ctx, paths.Agent, key.Read, now)
	if err != nil {
		return Accepted{}, err
	}
	name, err := Self(head, key.PublicKey())
	if err != nil {
		return Accepted{}, err
	}
	if name != in.Req.Agent {
		return Accepted{}, fmt.Errorf("%w: the request names the agent %s, and this machine's key is the agent %s", ErrCertRefused, canon.Quote([]byte(in.Req.Agent)), canon.Quote([]byte(name)))
	}
	if !keptFor(path, cert, in.Req.ID) {
		if err := verifyApproval(head.Doc(), rec.Tenant, in.Req, cert, now); err != nil {
			return Accepted{}, fmt.Errorf("%w: %w", ErrCertRefused, err)
		}
		if err := localstate.WriteFile(path, ssh.MarshalAuthorizedKey(cert)); err != nil {
			return Accepted{}, err
		}
	}
	login := sshconfig.Login{Account: in.Req.Account, Host: in.Req.Host}
	cfg := sshconfig.AgentInput{Dir: paths.Agent, Exe: exe, Head: head.Doc(), Agent: name, Key: key.PublicKey()}
	if err := prepareLogin(ctx, a, cfg, login, now); err != nil {
		return Accepted{}, fmt.Errorf("%w: %w", ErrCertKept, err)
	}
	return Accepted{Account: login.Account, Host: login.Host, Until: time.Unix(int64(min(cert.ValidBefore, math.MaxInt64)), 0)}, nil
}

// verifyApproval says whether cert approves req under head, the agent's own verified copy of the owner's policy. An admin key's
// certificate goes to [approval.CheckOwnerCert], a delegation key's to [approval.CheckDelegateCert], and any other key is
// [approval.ErrUntrustedKey].
func verifyApproval(head policydoc.Doc, tenant string, req agentdoc.Request, cert *ssh.Certificate, now time.Time) error {
	if cert != nil && cert.SignatureKey != nil && !head.IsAdminKey(cert.SignatureKey) {
		if delegation, ok := head.DelegationOf(cert.SignatureKey); ok {
			return approval.CheckDelegateCert(head, tenant, delegation, req, cert, now)
		}
	}
	return approval.CheckOwnerCert(head, tenant, req, cert, now)
}

// parseCertificate is the user certificate in the wire bytes that the service returned, or [ErrNoCertificate].
func parseCertificate(raw []byte) (*ssh.Certificate, error) {
	pub, err := ssh.ParsePublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: it is no public key: %w", ErrNoCertificate, err)
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok || cert.CertType != ssh.UserCert {
		return nil, fmt.Errorf("%w: it is no user certificate", ErrNoCertificate)
	}
	return cert, nil
}

func ended(cert *ssh.Certificate, now time.Time) bool {
	return uint64(now.Unix()) >= cert.ValidBefore //nolint:gosec // G115: a clock before 1970 is no clock that this agent runs on
}

// keptFor reports whether the file at path holds exactly cert and cert is the one that request id made. Checking the serial
// keeps a service that answers another request with a kept certificate from getting it taken for this request's approval.
func keptFor(path string, cert *ssh.Certificate, id string) bool {
	serial, err := certshape.Serial(id)
	return err == nil && cert.Serial == serial && holds(path, cert)
}

func holds(path string, cert *ssh.Certificate) bool {
	raw, err := localstate.ReadFile(path, maxApprovedFile)
	if err != nil {
		return false
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(raw)
	if err != nil || pub == nil {
		return false
	}
	return bytes.Equal(pub.Marshal(), cert.Marshal())
}

// prepareLogin drops the approved certificates that have ended, writes the ssh files that cfg describes and has the login
// holder keep the agent's key. It calls [sshconfig.WriteAgent] itself and not [WriteSSHFiles], because it must read which
// login the writer left out. A login that [keepApproved] does not return would pass for ready, so it is refused before the
// files are written.
func prepareLogin(ctx context.Context, a keys.Admin, cfg sshconfig.AgentInput, login sshconfig.Login, now time.Time) error {
	var err error
	if cfg.Approved, err = keepApproved(cfg.Dir, now); err != nil {
		return err
	}
	if !slices.Contains(cfg.Approved, login) {
		return fmt.Errorf("the certificate for %s is not one that this agent keeps, so no ssh would use it", login.Name())
	}
	skipped, err := sshconfig.WriteAgent(cfg)
	if err != nil {
		return err
	}
	for _, s := range skipped {
		if s.Name == login.Name() {
			return fmt.Errorf("%w: the ssh config has no login for %s: %s", ErrLoginLeftOut, s.Name, s.Reason)
		}
	}
	_, err = HoldLoginKey(ctx, a, cfg.Dir, true)
	return err
}

// keepApproved removes the approved certificates of dir that have ended at now, and returns the logins of the ones that have
// not. A file that is not a readable user certificate is left where it is and is not offered as a login.
func keepApproved(dir string, now time.Time) ([]sshconfig.Login, error) {
	found, err := localstate.ListApprovedCerts(dir)
	if err != nil {
		return nil, err
	}
	var logins []sshconfig.Login
	for _, f := range found {
		raw, err := localstate.ReadFile(f.Path, maxApprovedFile)
		if err != nil {
			continue
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey(raw)
		cert, ok := pub.(*ssh.Certificate)
		switch {
		case err != nil || !ok:
		case ended(cert, now):
			if err := os.Remove(f.Path); err != nil {
				return nil, fmt.Errorf("agentdir: %w", err)
			}
		default:
			logins = append(logins, sshconfig.Login{Account: f.Account, Host: f.Host})
		}
	}
	return logins, nil
}
