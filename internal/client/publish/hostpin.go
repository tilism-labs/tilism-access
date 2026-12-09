package publish

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/enrol"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/hostcert"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// The refusals of [Publisher.PinFromHostCert] and [Publisher.ServedHeadGrants]. Each text names the host through %q and
// holds no key material, but [ErrNotHeadHost], about a name that no policy holds, clips the name through [canon.Quote].
var (
	// ErrNotHeadHost is a name that the head policy holds no host for. The name is not yet held to the host grammar,
	// and no grants or key document was read for it.
	ErrNotHeadHost = errors.New("publish: your published policy holds no host of that name")
	// ErrPinned is a host that this device holds a record for. A host certificate never replaces a pin, so a device
	// that pinned the host some other way keeps that pin.
	ErrPinned = errors.New("publish: this device already holds a record for the host, and a host certificate never replaces a pin")
	// ErrUnfollowed is a server whose grants document this device can't follow ([servedReader.head]). Its text says why.
	ErrUnfollowed = errors.New("publish: this device can't follow the access rules that the coordination service holds for the host")
	ErrNoGrants   = errors.New("publish: the coordination service holds no access rules for the host")
	// ErrNotHeadGrants is a grants document that is followable and does not tie to the head policy ([signer.CheckBundleTie]),
	// such as one that an older policy's admin keys approved.
	ErrNotHeadGrants = errors.New("publish: the host's access rules do not tie to your published policy")
	// ErrNoHostCert is a grants document that carries no certificate, including one that says to keep the certificate that
	// the host has.
	ErrNoHostCert = errors.New("publish: the host's access rules carry no host certificate")
	// ErrCertNames is a certificate whose key ID or principals are not the ones that the head policy gives the host
	// ([hosts.CertNames]), such as another host's certificate in this host's document.
	ErrCertNames = errors.New("publish: the host certificate does not name the host as your published policy gives it")
	// ErrCertNotProbed is a certificate for another key than the one that the probe read from the host, so it says
	// nothing about the host that this device reached.
	ErrCertNotProbed = errors.New("publish: the host certificate is for another key than the one that the host presents")
	// ErrCertTainted is a certificate that a distrusted key signed: a recovery's lost key, or a key that only the lost key's
	// versions added. The head's chain accepts such a key's certificate until the recovery publishes the policy without it.
	ErrCertTainted = errors.New("publish: the host certificate was signed by a key that this recovery does not trust")
	// ErrKeyDocTainted is the same refusal for the signature of the host's key document, which also names the report key that
	// the pin keeps.
	ErrKeyDocTainted = errors.New("publish: the host's key document was signed by a key that this recovery does not trust")
	// ErrHostKeyRevoked is a host key that the head's `revoked_host_keys` lists. No device trusts it for any server, so it is
	// never pinned, plain or in a certificate.
	ErrHostKeyRevoked = errors.New("publish: the host key is one that your published policy revokes")
	// ErrNoHeadReport is a host that has not reported, freshly and under its key document, that it runs the grants document
	// whose certificate would pin its key.
	ErrNoHeadReport = errors.New("publish: the host has not reported that it runs the access rules whose certificate would pin its key")
)

// ServedHeadGrants is the grants document that the coordination service serves for server, read through the head's chain and
// held to head by [signer.CheckBundleTie], and the caller holds the owner lock, because the floor is saved. A server whose
// chain can't be followed is [ErrUnfollowed], one with no document [ErrNoGrants], and one whose document is another policy's
// [ErrNotHeadGrants].
func (p Publisher) ServedHeadGrants(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, read coordinator.Signer, head policydoc.Doc, server string) (policy.Head, error) {
	reader, err := p.newServedReader(ctx, paths, service, s, read, head)
	if err != nil {
		return policy.Head{}, err
	}
	heads, stuck, err := p.servedHeads(ctx, paths, service, s, read, reader, []string{server})
	if err != nil {
		return policy.Head{}, err
	}
	served, ok := heads[server]
	switch {
	case stuck[server] != "":
		return policy.Head{}, fmt.Errorf("%w: %s", ErrUnfollowed, stuck[server])
	case !ok:
		return policy.Head{}, fmt.Errorf("%w: host %q", ErrNoGrants, server)
	}
	if err := signer.CheckBundleTie(head, served.head.Grants); err != nil {
		return policy.Head{}, fmt.Errorf("%w: host %q: %w", ErrNotHeadGrants, server, err)
	}
	return served.head, nil
}

// PinFromHostCert gives a device that holds no record for name a [hosts.PinHostCert] pin and saves it, and the caller
// holds the owner lock. The certificate must certify expect, the key that the probe read, and no other, so a nil expect is
// refused.
func (p Publisher) PinFromHostCert(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, read coordinator.Signer, name string, expect ssh.PublicKey) (hosts.Host, error) {
	if expect == nil {
		return hosts.Host{}, fmt.Errorf("%w: host %q", ErrCertNotProbed, name)
	}
	head, verifier, err := p.FollowHead(ctx, paths, service, s, read)
	if err != nil {
		return hosts.Host{}, err
	}
	_, kept := s.HostKeyDocs[name]
	record, err := p.pinFromCert(ctx, pinCall{paths: paths, service: service, s: s, read: read, head: head, verifier: verifier, name: name, expect: expect})
	if err != nil {
		return hosts.Host{}, err
	}
	return record, p.saveKeyDocDrop(paths, *s, kept)
}

// saveKeyDocDrop saves s when dropped says an entry was dropped, and must run only once hosts.json was saved with a record that
// keeps the host's document, or without the host. The caller holds the owner lock.
func (p Publisher) saveKeyDocDrop(paths localstate.Paths, s keys.State, dropped bool) error {
	if !dropped {
		return nil
	}
	return keys.Saved(p.Admin.Err, keys.Save(paths.Owner, s))
}

// pinCall is what [Publisher.pinFromCert] pins a host from: the head that the caller followed once, with its verifier,
// state, service and read key, all under the owner lock that the caller holds.
type pinCall struct {
	paths    localstate.Paths
	service  *svc.Service
	s        *keys.State
	read     coordinator.Signer
	head     policydoc.Parsed
	verifier sigdoc.Verifier
	name     string
	// expect is the key that a probe read from the host, which the certificate must certify. A recovery has no probe and
	// leaves it nil, which skips only that check.
	expect ssh.PublicKey
	// distrust says that the key signed nothing that this device may rely on, such as a recovery's lost key, which the
	// head's own verification does not tell from the owner's. nil distrusts none.
	distrust func(ssh.PublicKey) bool
}

// pinFromCert is the 1 owner of the question whether the head vouches for a host's key, for [Publisher.PinFromHostCert] and
// for the recovery of a device that lost its keys. The certificate vouches only because an admin key of the head that
// [Publisher.FollowHead] verified signed it, and nothing in a response decides who may sign. The refusals run in order, the
// first is returned, and nothing is saved before the last step.
func (p Publisher) pinFromCert(ctx context.Context, c pinCall) (hosts.Host, error) {
	store, err := hosts.Load(c.paths.Owner)
	if err != nil {
		return hosts.Host{}, err
	}
	if _, pinned := store[c.name]; pinned {
		return hosts.Host{}, fmt.Errorf("%w: host %q", ErrPinned, c.name)
	}
	head := c.head.Doc()
	entry, ok := head.Hosts.Get(c.name)
	if !ok {
		return hosts.Host{}, fmt.Errorf("%w: host %s", ErrNotHeadHost, canon.Quote([]byte(c.name)))
	}
	served, err := p.ServedHeadGrants(ctx, c.paths, c.service, c.s, c.read, head, c.name)
	if err != nil {
		return hosts.Host{}, err
	}
	line := served.Grants.HostCert
	if line == "" {
		return hosts.Host{}, fmt.Errorf("%w: host %q", ErrNoHostCert, c.name)
	}
	cert, err := bundle.HostCert(line)
	if err != nil {
		return hosts.Host{}, fmt.Errorf("%w: %w", hostcert.ErrHostCert, err)
	}
	// This device has no key of its own for the host, so the key that CheckHostCert compares with is the certificate's own and
	// the check is trivially true. The trust is the signature check under the head's admin keys.
	now := p.Admin.Now()
	if err := hostcert.CheckHostCert(line, cert.Key, policydoc.NamespaceKeys(head), now); err != nil {
		return hosts.Host{}, err
	}
	if keyID, principals := hosts.CertNames(c.name, entry); cert.KeyId != keyID || !slices.Equal(cert.ValidPrincipals, principals) {
		return hosts.Host{}, fmt.Errorf("%w: host %q, key ID %s", ErrCertNames, c.name, canon.Quote([]byte(cert.KeyId)))
	}
	if head.RevokesHostKey(cert.Key) {
		return hosts.Host{}, fmt.Errorf("%w: host %q", ErrHostKeyRevoked, c.name)
	}
	if err := store.CheckNotHeld(c.name, cert.Key); err != nil {
		return hosts.Host{}, err
	}
	if c.expect != nil && !bytes.Equal(cert.Key.Marshal(), c.expect.Marshal()) {
		return hosts.Host{}, fmt.Errorf("%w: host %q", ErrCertNotProbed, c.name)
	}
	if c.distrust != nil && c.distrust(cert.SignatureKey) {
		return hosts.Host{}, fmt.Errorf("%w: host %q", ErrCertTainted, c.name)
	}
	read := enrol.KeyDocRead{Service: c.service, Tenant: c.s.Tenant, Host: c.name, Read: c.read, Verifier: c.verifier, Head: head, Kept: c.s.HostKeyDocs[c.name], Dropped: c.s.DroppedAdminKeys(), Now: now}
	doc, kept, err := enrol.ReadKeyDoc(ctx, read)
	if err != nil {
		return hosts.Host{}, err
	}
	if c.distrust != nil {
		if err := checkKeyDocSigner(kept, c.distrust); err != nil {
			return hosts.Host{}, fmt.Errorf("host %q: %w", c.name, err)
		}
	}
	if err := checkRunsServed(ctx, read, doc, served); err != nil {
		return hosts.Host{}, err
	}
	record := keyDocRecord(cert.Key, hosts.PinHostCert, doc, kept)
	record.HostCert = line
	store[c.name] = record
	if err := hosts.Save(c.paths.Owner, store); err != nil {
		return hosts.Host{}, err
	}
	c.s.DropHostKeyDoc(c.name)
	return record, nil
}

// checkRunsServed checks that the host's fresh report, verified under doc, shows that the host applied served, through
// [enrol.Judge], so that a report that names served as both run and refused shows nothing applied.
func checkRunsServed(ctx context.Context, r enrol.KeyDocRead, doc hostreport.KeyDoc, served policy.Head) error {
	report, err := enrol.AppliedUnder(ctx, r, doc)
	if err != nil {
		return fmt.Errorf("%w: host %q: %w", ErrNoHeadReport, r.Host, err)
	}
	verdict, _ := enrol.Judge(report, served.Hash, hosts.PinHostCert)
	switch {
	case verdict == enrol.Applied:
		return nil
	case verdict == enrol.Refused:
		return fmt.Errorf("%w: host %q refused the served document at version %d", ErrNoHeadReport, r.Host, served.Grants.Version)
	case report.Hash == "":
		return fmt.Errorf("%w: host %q runs no access rules, and the service serves version %d", ErrNoHeadReport, r.Host, served.Grants.Version)
	}
	return fmt.Errorf("%w: host %q runs version %d, and the service serves version %d", ErrNoHeadReport, r.Host, report.Version, served.Grants.Version)
}

// checkKeyDocSigner is [ErrKeyDocTainted] when the key of the 1 signature that kept holds is distrusted. A record with no
// signature, or one that does not read, is refused too, because nothing then says who vouched.
func checkKeyDocSigner(kept *hosts.KeptKeyDoc, distrust func(ssh.PublicKey) bool) error {
	if kept == nil {
		return fmt.Errorf("%w: no signature to read", ErrKeyDocTainted)
	}
	signed, err := sshsig.Signer([]byte(kept.Sig))
	switch {
	case err != nil:
		return fmt.Errorf("%w: %w", ErrKeyDocTainted, err)
	case distrust(signed):
		return ErrKeyDocTainted
	}
	return nil
}

func keyDocRecord(key ssh.PublicKey, pin hosts.Pin, doc hostreport.KeyDoc, kept *hosts.KeptKeyDoc) hosts.Host {
	return hosts.Host{
		Key:        keyLine(key),
		ReportKey:  doc.Key,
		Pin:        pin,
		KeyDoc:     kept,
		EnrolledAt: int64(doc.TS), //nolint:gosec // G115: ReadKeyDoc held ts to at most the clock plus 10 minutes (hostreport.CheckReplaces)
	}
}

func keyLine(key ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}
