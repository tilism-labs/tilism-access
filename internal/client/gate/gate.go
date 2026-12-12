// Package gate is the one place an admin key signs on this device: it signs only the exact SSHSIG or certificate
// to-be-signed bytes that a call site registered, and once. The 2 kinds are registered apart, so neither can be spent as
// the other.
package gate

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// ErrNotRegistered is a request to sign bytes that no call site registered, or that a registration already paid for.
var ErrNotRegistered = errors.New("gate: refusing to sign what no call site registered")

// ErrNoBaseline is a request to sign a policy, a bundle object or a host certificate while this device has no policy to
// follow. Only the device that made the account may start the chain.
var ErrNoBaseline = errors.New("gate: refusing to sign a policy, a bundle object or a host certificate with no published policy to follow")

// Baseline is what the owner state says about the policy chain, which decides whether the gate signs a policy, a bundle
// object or a host certificate. The zero value is no baseline.
type Baseline struct {
	Published  bool
	NewAccount bool
}

// ErrNotCertificate is a request to register bytes as a certificate's that do not begin with a certificate key type,
// which includes every SSHSIG preimage.
var ErrNotCertificate = errors.New("gate: refusing to register bytes that do not begin with a certificate key type")

var ErrNoCertificate = errors.New("gate: no host certificate to sign")

// ErrNotHostCert is a request to sign, as host certificates, a list that holds a nil entry, a certificate with no key, or a
// certificate of another type. Nothing is signed.
var ErrNotHostCert = errors.New("gate: refusing to sign as a host certificate what is not one")

// ErrUseSignHostCerts is a request to [Gate.SignCert] to sign a host certificate, which only [Gate.SignHostCerts] signs,
// so that every host certificate meets the baseline check.
var ErrUseSignHostCerts = errors.New("gate: a host certificate is signed by SignHostCerts alone")

var ErrBadSignature = errors.New("gate: a signature does not verify under the signing key")

const certNonceSize = 32

// startsAsCertificate reports whether tbs begins with a certificate key type as an SSH string, which no SSHSIG preimage
// can. This is an allow-list on purpose: a deny-list of the SSHSIG magic would let every other non-certificate payload
// through.
func startsAsCertificate(tbs []byte) bool {
	var head struct {
		KeyType string
		Rest    []byte `ssh:"rest"`
	}
	if ssh.Unmarshal(tbs, &head) != nil {
		return false
	}
	switch head.KeyType {
	case ssh.CertAlgoED25519v01, ssh.CertAlgoSKED25519v01, ssh.CertAlgoECDSA256v01, ssh.CertAlgoECDSA384v01,
		ssh.CertAlgoECDSA521v01, ssh.CertAlgoSKECDSA256v01, ssh.CertAlgoRSAv01:
		return true
	}
	return false
}

// Gate hands out signatures only for registered SSHSIGs and registered certificates. It is an [ssh.Signer] and an
// [sshsig.MessageSigner], so [sshsig.Sign] and [ssh.Certificate.SignCert] take it in place of the signer, and it never
// gives the signer back.
type Gate struct {
	signer     ssh.Signer
	config     signer.Config
	baseline   Baseline
	ask        func() error
	once       sync.Once
	answer     error
	chain      *signer.Chain
	followOnce sync.Once
	followErr  error
	// noBases is that the follow found a helper that answers `follow` with `unknown command` and keeps no bases, so a
	// publish sends it none of the dropped keys' records.
	noBases bool

	mu         sync.Mutex
	registered map[string][]byte
	certs      map[string][]byte
}

// New returns a gate over s, with nothing registered. It takes a signer and never returns one.
func New(s ssh.Signer) *Gate {
	return &Gate{signer: s, registered: map[string][]byte{}, certs: map[string][]byte{}}
}

// Load returns the gate over the signer that [signer.Load] makes for c. It and [LoadAsking] are the only ways outside a
// test to get a signer of an admin key that state.json records.
func Load(ctx context.Context, c signer.Config) (*Gate, error) { return LoadAsking(ctx, c, nil) }

// LoadAsking is [Load] with ask for the passphrase of a key file, and a nil ask is Load's.
func LoadAsking(ctx context.Context, c signer.Config, ask signer.Ask) (*Gate, error) {
	s, err := signer.LoadAsking(ctx, c, ask)
	if err != nil {
		return nil, err
	}
	return New(s), nil
}

// WithConfig records c, the config that the gate's signer was loaded from, and returns the gate. Only [Gate.Asking] reads it.
func (g *Gate) WithConfig(c signer.Config) *Gate {
	g.config = c
	return g
}

func (g *Gate) Asking(what string) string { return g.config.Asking(what) }

// WithBaseline sets what the gate knows of the policy chain, and returns the gate. Until it is set, the gate signs no
// policy, no bundle object and no host certificate.
func (g *Gate) WithBaseline(b Baseline) *Gate {
	g.baseline = b
	return g
}

// WithConfirm sets what the gate asks the owner before it signs the documents of a publish 1 at a time, since a helper that
// answers `unknown command` shows nothing of them. ask runs once for the gate, and a refusal signs nothing. While ask is nil,
// [Gate.SignRecoveryEachAlone] refuses an exec helper.
func (g *Gate) WithConfirm(ask func() error) *Gate {
	g.ask = ask
	return g
}

// WithFollow sets the chain that the gate brings its helper to before it sends `sign-publish` or `sign-host-certs`, so a
// helper off the owner's chain is never sent a batch. A signature of 1 document or certificate is never held to the
// follow.
func (g *Gate) WithFollow(c signer.Chain) *Gate {
	g.chain = &c
	return g
}

func (g *Gate) followed() error {
	g.followOnce.Do(func() {
		if g.chain == nil {
			return
		}
		g.followErr = signer.FollowChain(g.signer, *g.chain)
		if errors.Is(g.followErr, signer.ErrFollowUnsupported) {
			g.followErr, g.noBases = nil, true
		}
	})
	return g.followErr
}

// confirmed is nil when a document may be signed on its own: there is no question, or the owner said yes to it. It asks
// once, and a refusal is the answer of every later call.
func (g *Gate) confirmed() error {
	g.once.Do(func() {
		if g.ask != nil {
			g.answer = g.ask()
		}
	})
	return g.answer
}

// Register allows 1 signature of msg in namespace. A policy, a host key document or a bundle object is refused with
// [ErrNoBaseline] unless the baseline allows it. An owner record that holds a retire is refused with [ErrUseSignRecord],
// and a message in its namespace that does not read as one with [ErrUnreadableOwnerRecord], so no retire is signed unseen.
func (g *Gate) Register(namespace string, msg []byte) error {
	if err := g.checkBaseline(namespace, msg); err != nil {
		return err
	}
	if namespace == bundle.NamespaceRevokeOwner {
		switch retires, err := retiresOf(msg); {
		case err != nil:
			return err
		case retires:
			return ErrUseSignRecord
		}
	}
	g.register(namespace, msg)
	return nil
}

// register allows 1 signature of msg in namespace. It is the 1 place that fills [Gate.registered], after the refusals
// of [Gate.Register].
func (g *Gate) register(namespace string, msg []byte) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.registered[string(sshsig.Preimage(namespace, msg))] = bytes.Clone(msg)
}

// checkBaseline decides whether a document in a namespace may be signed with no published policy behind it. A new account
// is let through for its first policy and its grants document only, and the host key document has no exemption.
func (g *Gate) checkBaseline(namespace string, msg []byte) error {
	if !needsBaseline(namespace) || g.baseline.Published {
		return nil
	}
	if g.baseline.NewAccount && (namespace == bundle.NamespaceGrants || (namespace == policydoc.Namespace && isFirstPolicy(msg))) {
		return nil
	}
	return ErrNoBaseline
}

func needsBaseline(namespace string) bool {
	_, isBundle := bundle.NamespaceKeys(bundle.Grants{}, namespace)
	return namespace == policydoc.Namespace || namespace == hostreport.NamespaceHostKey || isBundle
}

func isFirstPolicy(msg []byte) bool {
	d, err := policydoc.ParseDraft(msg)
	return err == nil && d.DraftDoc().Version == 1
}

// spend uses up a registration: data must be a key of regs whose value equals msg, and the entry is deleted under the
// lock, so concurrent calls get 1 signature.
func (g *Gate) spend(regs map[string][]byte, data, msg []byte) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	want, ok := regs[string(data)]
	if !ok || !bytes.Equal(want, msg) {
		return ErrNotRegistered
	}
	delete(regs, string(data))
	return nil
}

func (g *Gate) PublicKey() ssh.PublicKey { return g.signer.PublicKey() }

// KeepsBaseline is whether the helper behind the gate keeps a baseline, which tells whether a policy that it signed can be
// signed again. It signs nothing, so it needs no registration.
func (g *Gate) KeepsBaseline() bool { return signer.KeepsBaseline(g.signer) }

// Held is what the helper behind the gate holds, by its answer to a `follow` with no entries. It signs nothing and moves
// nothing the helper holds, so it needs no registration and no baseline.
func (g *Gate) Held() (signer.Held, error) { return signer.Follow(g.signer, signer.FollowRequest{}) }

// FollowFrom brings the helper behind the gate to c's head from held, what the helper answered to [Gate.Held] before. The
// helper verifies every document that it takes and signs nothing, so it needs no registration and no baseline.
func (g *Gate) FollowFrom(c signer.Chain, held signer.Held) error {
	return signer.FollowFrom(g.signer, c, held)
}

// ReadToken is the device token that the helper behind the gate reads from the owner on its own surface. It signs nothing, so
// it needs no registration and no baseline.
func (g *Gate) ReadToken() (string, error) { return signer.ReadToken(g.signer) }

// ReadJoinConfirm is the confirmation code of a sign-in join that the helper behind the gate reads from the owner on its own
// surface, after the owner read the keys of c's head. It signs nothing, so it needs no registration and no baseline.
func (g *Gate) ReadJoinConfirm(c signer.JoinConfirm) (string, error) {
	return signer.ReadJoinConfirm(g.signer, c)
}

// SealPub is the seal key that the helper behind the gate answers to `seal-pub`, with its errors. It signs nothing, so
// it needs no registration and no baseline.
func (g *Gate) SealPub() (string, error) { return signer.SealPub(g.signer) }

// OpenSeal is the reveal nonce that the helper behind the gate opens its own entry of seal to. It signs nothing, so it
// needs no registration and no baseline, and the caller holds the nonce to the invite's commitment.
func (g *Gate) OpenSeal(seal []byte, inviteKey string) ([]byte, error) {
	return signer.OpenSeal(g.signer, seal, inviteKey)
}

// RegisterCert allows 1 signature of tbs, the to-be-signed bytes of a certificate, by [Gate.Sign]; a second signature
// needs a second registration. Bytes that do not begin with a certificate key type, such as an SSHSIG preimage or empty
// bytes, are refused with [ErrNotCertificate]. tbs is cloned once, so a caller that edits tbs meanwhile cannot register
// bytes that were not checked.
func (g *Gate) RegisterCert(tbs []byte) error {
	tbs = bytes.Clone(tbs)
	if !startsAsCertificate(tbs) {
		return ErrNotCertificate
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.certs[string(tbs)] = nil
	return nil
}

// Sign signs data only when it is the exact bytes that [Gate.RegisterCert] registered, once, and refuses anything else,
// including a registered SSHSIG preimage, with [ErrNotRegistered]. The registration is spent before the signer runs, so
// a failed signature fails closed and a retry registers again. data is cloned once, so a caller that edits it meanwhile
// cannot have other bytes signed.
func (g *Gate) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	data = bytes.Clone(data)
	if err := g.spend(g.certs, data, nil); err != nil {
		return nil, err
	}
	return g.signer.Sign(r, data)
}

// SignCert signs cert as [ssh.Certificate.SignCert] does, registering its to-be-signed bytes itself, so the bytes that the
// caller showed are the bytes that are signed. A host certificate is refused with [ErrUseSignHostCerts], because the
// baseline check is [Gate.SignHostCerts]'s.
func (g *Gate) SignCert(cert *ssh.Certificate) error {
	if cert.CertType == ssh.HostCert {
		return ErrUseSignHostCerts
	}
	nonce := newCertNonce()
	tbs, err := toBeSigned(cert, g.PublicKey(), nonce)
	if err != nil {
		return err
	}
	if err := g.RegisterCert(tbs); err != nil {
		return err
	}
	return cert.SignCert(io.MultiReader(bytes.NewReader(nonce), rand.Reader), g)
}

func newCertNonce() []byte {
	nonce := make([]byte, certNonceSize)
	_, _ = rand.Read(nonce)
	return nonce
}

// toBeSigned gives the bytes that a signature of cert covers, by a dry run of [ssh.Certificate.SignCert] on a copy, since
// the library does not export them. The real run must read the same nonce first for its bytes to be these.
func toBeSigned(cert *ssh.Certificate, pub ssh.PublicKey, nonce []byte) ([]byte, error) {
	dry := *cert
	rec := &dryRunSigner{pub: pub}
	if err := dry.SignCert(bytes.NewReader(nonce), rec); err != nil {
		return nil, err
	}
	return rec.tbs, nil
}

// dryRunSigner is the authority of a dry run of SignCert: it keeps the bytes that it is asked to sign and signs nothing.
type dryRunSigner struct {
	pub ssh.PublicKey
	tbs []byte
}

func (r *dryRunSigner) PublicKey() ssh.PublicKey { return r.pub }

func (r *dryRunSigner) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	r.tbs = bytes.Clone(data)
	return &ssh.Signature{Format: r.pub.Type()}, nil
}

// SignMessage signs data, an SSHSIG preimage that commits to msg, when that pair was registered. An RSA signer behind
// the gate yields a signature that [sshsig.Assemble] refuses; admin keys are sk-ecdsa and P-256 helper keys, so that
// cannot arise.
func (g *Gate) SignMessage(data, msg []byte) (*ssh.Signature, error) {
	data, msg = bytes.Clone(data), bytes.Clone(msg)
	if err := g.spend(g.registered, data, msg); err != nil {
		return nil, err
	}
	if ms, ok := g.signer.(sshsig.MessageSigner); ok {
		return ms.SignMessage(data, msg)
	}
	return g.signer.Sign(rand.Reader, data)
}

// SignFirstPublish signs an account's first policy and its key list under 1 approval, or each on its own when the helper
// answers `unknown command`. keyList must be the key list of policy ([signer.ErrShape] otherwise), and a declined pair
// gives [signer.ErrDeclined] and signs nothing.
func (g *Gate) SignFirstPublish(policy, keyList []byte) (policySig, keyListSig []byte, err error) {
	signed, err := g.signPublish(func(s ssh.Signer, p signer.Publish) (signer.Signatures, error) {
		return signer.SignFirstPublish(s, p.Policy, p.KeyList)
	}, Publish{Policy: policy, KeyList: keyList})
	return signed.Policy, signed.KeyList, err
}

// Publish is the documents of 1 publish after the first, as the bytes of the messages that are signed: the policy, its key list, the grants
// documents of its servers and the host key documents ([hostreport.KeyDoc]) that it registers.
//
// Records are the owner records that sign again what the owner keeps of the records of a key that the policy drops, and Entries are the dropped
// keys' records, each with its signatures.
type Publish struct {
	Policy, KeyList  []byte
	Grants, HostKeys [][]byte
	Entries          []signer.Entry
	Records          [][]byte
}

// Signed is the armored signatures of a [Publish], 1 for each document and in its order. A signature is of the namespace
// its document is signed in, which tells a grants signature from a host key signature.
type Signed struct {
	Policy, KeyList  []byte
	Grants, HostKeys [][]byte
	Records          [][]byte
}

// SignPublish is [Gate.SignFirstPublish] for a policy of version 2 or above, signed only once the baseline holds a
// published policy, with its grants and host key documents in the same approval. A decline gives [signer.ErrDeclined], and
// nothing is then signed 1 document at a time. A helper that signs the pair and declines the rest gives
// [signer.ErrExtrasDeclined] with the pair's signatures.
func (g *Gate) SignPublish(p Publish) (Signed, error) {
	return g.signPublish(func(s ssh.Signer, sp signer.Publish) (signer.Signatures, error) {
		sp.Entries, sp.Records = p.carried()
		sp.RecordsAlone = g.noBases
		sigs, err := signer.SignPublish(s, sp)
		if sp.RecordsAlone && errors.Is(err, signer.ErrRecordUnsupported) {
			// A batch without the records would move the helper's baseline under an approval that held none of them, and the
			// records could then never be signed. Signed each on its own, the pair waits for the owner's yes to a description
			// that names every record.
			return signer.Signatures{}, fmt.Errorf("%w: %w", signer.ErrBatchUnsupported, err)
		}
		return sigs, err
	}, p)
}

func (p Publish) carried() ([]signer.Entry, []signer.Document) {
	records := make([]signer.Document, len(p.Records))
	for i, r := range p.Records {
		records[i] = message{bundle.NamespaceRevokeOwner, r}.document()
	}
	return p.Entries, records
}

type message struct {
	namespace string
	msg       []byte
}

func (m message) document() signer.Document {
	return signer.Document{Data: sshsig.Preimage(m.namespace, m.msg), Msg: m.msg}
}

// documents is the messages of p in the order that a helper is asked for them and signs them (the policy, its key list,
// the grants documents, the host key documents), and the same documents as a [signer.Publish].
func (p Publish) documents() ([]message, signer.Publish) {
	msgs := []message{{policydoc.Namespace, p.Policy}, {policydoc.KeyListNamespace, p.KeyList}}
	for _, b := range p.Grants {
		msgs = append(msgs, message{bundle.NamespaceGrants, b})
	}
	for _, k := range p.HostKeys {
		msgs = append(msgs, message{hostreport.NamespaceHostKey, k})
	}
	docs := make([]signer.Document, len(msgs))
	for i, m := range msgs {
		docs[i] = m.document()
	}
	firstHostKey := 2 + len(p.Grants)
	return msgs, signer.Publish{Policy: docs[0], KeyList: docs[1], Bundles: docs[2:firstHostKey], HostKeys: docs[firstHostKey:]}
}

// signPublish signs the documents of p through batchOf, under 1 approval when the helper has the batch, and each on its own
// after the question of [Gate.WithConfirm] when it answers `unknown command`. Records that the batch did not sign are
// signed after the documents. A failure there, or a declined rest after the pair, still returns the signatures already made
// with the error.
func (g *Gate) signPublish(batchOf func(ssh.Signer, signer.Publish) (signer.Signatures, error), p Publish) (Signed, error) {
	if err := g.checkBaseline(policydoc.Namespace, p.Policy); err != nil {
		return Signed{}, err
	}
	if err := g.followed(); err != nil {
		return Signed{}, err
	}
	msgs, sp := p.documents()
	batch, batchErr := batchOf(g.signer, sp)
	declined := errors.Is(batchErr, signer.ErrExtrasDeclined)
	if batchErr != nil && !declined && !errors.Is(batchErr, signer.ErrBatchUnsupported) {
		return Signed{}, batchErr
	}
	batched := batchErr == nil || declined
	if !batched {
		if err := g.confirmed(); err != nil {
			return Signed{}, err
		}
	}
	if declined {
		msgs = msgs[:2]
	}
	signed := slices.Concat([]*ssh.Signature{batch.Policy, batch.KeyList}, batch.Bundles, batch.HostKeys)
	sigs := make([][]byte, len(msgs))
	for i, m := range msgs {
		var err error
		if batched {
			sigs[i], err = sshsig.Assemble(g.PublicKey(), m.namespace, m.msg, signed[i])
		} else if err = g.Register(m.namespace, m.msg); err == nil {
			sigs[i], err = sshsig.Sign(g, m.namespace, m.msg)
		}
		if err != nil {
			return Signed{}, err
		}
	}
	out := Signed{Policy: sigs[0], KeyList: sigs[1]}
	if !declined {
		firstHostKey := 2 + len(p.Grants)
		out.Grants, out.HostKeys = sigs[2:firstHostKey], sigs[firstHostKey:]
	}
	var err error
	if out.Records, err = g.signCarried(p, batch.Records, !batched && g.ask != nil); err != nil {
		if !batched {
			return Signed{}, err
		}
		// A batch moves a helper's baseline to the pair's version, which it never signs again, so a record that fails
		// after it must not cost the pair: it comes back with the error for the caller to keep and send.
		return out, err
	}
	if declined {
		return out, batchErr
	}
	return out, nil
}

// signCarried is the armored signatures of p's records, 1 for each and in order, taken from batched when the helper signed 1
// for each and otherwise signed each on its own. A helper signs through [Gate.SignRecord], which shows the owner the record
// and what its retires end, because a helper that took no records in the batch showed none of them. confirmed is that the
// helper had no batch and the owner said yes to the gate's own question ([Gate.WithConfirm]).
func (g *Gate) signCarried(p Publish, batched []*ssh.Signature, confirmed bool) ([][]byte, error) {
	_, helper := g.signer.(sshsig.MessageSigner)
	switch {
	case len(p.Records) == 0:
		return nil, nil
	case len(batched) == len(p.Records):
		sigs := make([][]byte, len(p.Records))
		for i, rec := range p.Records {
			var err error
			if sigs[i], err = sshsig.Assemble(g.PublicKey(), bundle.NamespaceRevokeOwner, rec, batched[i]); err != nil {
				return nil, fmt.Errorf("record %d: %w", i, err)
			}
		}
		return sigs, nil
	case helper:
		return g.signEachRecord(p, confirmed)
	}
	return g.signRecords(p.Records)
}

// signEachRecord signs each record of p through [Gate.SignRecord], with the entries that its retires name as the named
// records. A helper without `sign-record` signs a record by `sign --message-stdin` when confirmed, and otherwise gives
// [signer.ErrRecordUnsupported], which stops the publish, because neither its own approval nor the gate showed the owner the
// records.
func (g *Gate) signEachRecord(p Publish, confirmed bool) ([][]byte, error) {
	var shown ConfirmRetire
	if confirmed {
		// The yes to the publish, after a description that names what each retire ends, is the yes to each of its records.
		shown = func([]byte, [][]byte) error { return nil }
	}
	sigs := make([][]byte, len(p.Records))
	for i, rec := range p.Records {
		var err error
		if sigs[i], err = g.SignRecord(rec, signer.NamedRecords(rec, p.Entries), shown); err != nil {
			return nil, fmt.Errorf("record %d: %w", i, err)
		}
	}
	return sigs, nil
}

// signRecords signs each owner record in [bundle.NamespaceRevokeOwner] with a signature of its own, through [Gate.register],
// which skips [Gate.Register]'s refusal of a retire. The caller owes that a carried retire reaches here only after the owner
// saw a line naming what it ends.
func (g *Gate) signRecords(records [][]byte) ([][]byte, error) {
	sigs := make([][]byte, len(records))
	for i, rec := range records {
		if err := g.checkBaseline(bundle.NamespaceRevokeOwner, rec); err != nil {
			return nil, err
		}
		g.register(bundle.NamespaceRevokeOwner, rec)
		sig, err := sshsig.Sign(g, bundle.NamespaceRevokeOwner, rec)
		if err != nil {
			return nil, fmt.Errorf("record %d: %w", i, err)
		}
		sigs[i] = sig
	}
	return sigs, nil
}

// ErrNoApproval is a request to [Gate.SignApproved] with an [Approval] that [Gate.SignHostCerts] did not make, which is
// the zero value. Nothing was signed and no helper ran.
var ErrNoApproval = errors.New("gate: no approved publish to sign")

// ErrNotApproved is a request to [Gate.SignApproved] whose grants documents are not what the approval showed with only the
// certificates added. Nothing was signed and no helper ran.
var ErrNotApproved = errors.New("gate: refusing to sign access rules that are not the ones the owner approved")

// Approval is the publish that [Gate.SignHostCerts] sent to the helper with the certificates, which the owner approved.
// [Gate.SignApproved] holds the follow-on to those bytes, so a caller that was led astray cannot ask for a signature of
// grants documents that the owner never saw.
type Approval struct {
	publish Publish
	certs   map[string][]byte
}

// clone is p with every byte slice copied, so that a caller that edits its slices later changes nothing of it.
func (p Publish) clone() Publish {
	entries := make([]signer.Entry, len(p.Entries))
	for i, e := range p.Entries {
		entries[i] = signer.Entry{Doc: bytes.Clone(e.Doc), Sigs: cloneAll(e.Sigs)}
	}
	return Publish{Policy: bytes.Clone(p.Policy), KeyList: bytes.Clone(p.KeyList), Grants: cloneAll(p.Grants), HostKeys: cloneAll(p.HostKeys), Entries: entries, Records: cloneAll(p.Records)}
}

func cloneAll(docs [][]byte) [][]byte {
	var out [][]byte
	for _, d := range docs {
		out = append(out, bytes.Clone(d))
	}
	return out
}

// SignHostCerts signs certs under 1 approval that also covers the `sign-publish` that follows, which [Gate.SignApproved]
// then signs with no second prompt. Only [signer.ErrBatchUnsupported] leads to signing each certificate on its own. Every
// signature is verified under the gate's key before any certificate is changed, so an error leaves every certificate as it
// was.
func (g *Gate) SignHostCerts(certs []*ssh.Certificate, p Publish) (Approval, error) {
	if err := g.checkBaseline(policydoc.Namespace, p.Policy); err != nil {
		return Approval{}, err
	}
	if len(certs) == 0 {
		return Approval{}, ErrNoCertificate
	}
	for _, c := range certs {
		if c == nil || c.Key == nil || c.CertType != ssh.HostCert {
			return Approval{}, ErrNotHostCert
		}
	}
	p = p.clone()
	if err := p.checkCertified(certs); err != nil {
		return Approval{}, err
	}
	pub := g.PublicKey()
	nonces, tbs := make([][]byte, len(certs)), make([][]byte, len(certs))
	for i, c := range certs {
		var err error
		nonces[i] = newCertNonce()
		if tbs[i], err = toBeSigned(c, pub, nonces[i]); err != nil {
			return Approval{}, err
		}
	}
	if err := g.followed(); err != nil {
		return Approval{}, err
	}
	_, sp := p.documents()
	sigs, err := signer.SignHostCerts(g.signer, sp, tbs)
	if errors.Is(err, signer.ErrBatchUnsupported) {
		sigs, err = g.signEach(tbs)
	}
	if err != nil {
		return Approval{}, err
	}
	for i, b := range tbs {
		if err := pub.Verify(b, sigs[i]); err != nil {
			return Approval{}, fmt.Errorf("%w: host certificate %d: %w", ErrBadSignature, i, err)
		}
	}
	recorded := make(map[string][]byte, len(certs))
	for i, c := range certs {
		c.Nonce, c.SignatureKey, c.Signature = nonces[i], pub, sigs[i]
		recorded[c.KeyId] = c.Marshal()
	}
	return Approval{publish: p, certs: recorded}, nil
}

// checkCertified holds certs to the grants documents of p: each key ID is the server of 1 of them, no 2 certificates have
// the same key ID, and a certified server's grants document has no `host_cert_keep`. The error is [signer.ErrShape].
func (p Publish) checkCertified(certs []*ssh.Certificate) error {
	keep := make(map[string]bool, len(p.Grants))
	for _, raw := range p.Grants {
		doc, _, err := cutHostCert(raw)
		if err != nil {
			return fmt.Errorf("%w: a set of access rules: %w", signer.ErrShape, err)
		}
		keep[doc.Server] = doc.HostCertKeep
	}
	seen := make(map[string]bool, len(certs))
	for _, c := range certs {
		kept, ofBundle := keep[c.KeyId]
		switch {
		case !ofBundle:
			return fmt.Errorf("%w: a host certificate for %q, which no access rules of the publish are for", signer.ErrShape, c.KeyId)
		case seen[c.KeyId]:
			return fmt.Errorf("%w: 2 host certificates for %q", signer.ErrShape, c.KeyId)
		case kept:
			return fmt.Errorf("%w: the access rules of %q say host_cert_keep, and the server gets a certificate", signer.ErrShape, c.KeyId)
		}
		seen[c.KeyId] = true
	}
	return nil
}

// cutHostCert decodes raw as a grants document and returns it and its canonical bytes with `host_cert` left out, which is
// the form that `sign-host-certs` carries a grants document in.
func cutHostCert(raw []byte) (doc bundle.Grants, cut []byte, err error) {
	draft, err := bundle.ParseDraft(bundle.KindGrants, raw)
	if err != nil {
		return bundle.Grants{}, nil, err
	}
	doc, _ = draft.DraftGrants()
	without := doc
	without.HostCert = ""
	if _, cut, err = bundle.NewGrantsDraft(without); err != nil {
		return bundle.Grants{}, nil, err
	}
	return doc, cut, nil
}

// SignApproved signs the publish that a approved, with grants as its grants documents, in the `sign-publish` that follows
// [Gate.SignHostCerts]. It refuses the zero [Approval] with [ErrNoApproval] and unapproved grants with [ErrNotApproved]
// before anything runs. The records are signed after it, each on its own, and when 1 fails the follow-on's signatures come
// back with the error.
func (g *Gate) SignApproved(a Approval, grants [][]byte) (Signed, error) {
	if len(a.publish.Policy) == 0 {
		return Signed{}, ErrNoApproval
	}
	grants = cloneAll(grants)
	if err := a.holds(grants); err != nil {
		return Signed{}, err
	}
	p := a.publish
	p.Grants = grants
	return g.signPublish(signer.SignPublish, p)
}

// holds is nil when grants are the approval's grants documents in its order, each the shown bytes once `host_cert` is
// cut and carrying the certificate signed for its server. A helper that kept the record signs these with no prompt, so a
// mismatch is caught here as [ErrNotApproved].
func (a Approval) holds(grants [][]byte) error {
	if len(grants) != len(a.publish.Grants) {
		return fmt.Errorf("%w: %d sets of access rules, and the approval showed %d", ErrNotApproved, len(grants), len(a.publish.Grants))
	}
	for i, raw := range grants {
		doc, cut, err := cutHostCert(raw)
		if err != nil {
			return fmt.Errorf("%w: set of access rules %d: %w", ErrNotApproved, i, err)
		}
		if !bytes.Equal(cut, a.publish.Grants[i]) {
			return fmt.Errorf("%w: set of access rules %d, for %q, is not the one that was shown", ErrNotApproved, i, doc.Server)
		}
		var carried []byte
		if doc.HostCert != "" {
			cert, err := bundle.HostCert(doc.HostCert)
			if err != nil {
				return fmt.Errorf("%w: the host certificate of %q: %w", ErrNotApproved, doc.Server, err)
			}
			carried = cert.Marshal()
		}
		if !bytes.Equal(carried, a.certs[doc.Server]) {
			return fmt.Errorf("%w: the host certificate in the access rules of %q is not the one that was signed for it", ErrNotApproved, doc.Server)
		}
	}
	return nil
}

// signEach signs each of tbs on its own through a registration, for a helper with no batch, once the owner has said yes to
// [Gate.WithConfirm]'s question.
func (g *Gate) signEach(tbs [][]byte) ([]*ssh.Signature, error) {
	if err := g.confirmed(); err != nil {
		return nil, err
	}
	sigs := make([]*ssh.Signature, len(tbs))
	for i, b := range tbs {
		if err := g.RegisterCert(b); err != nil {
			return nil, err
		}
		var err error
		if sigs[i], err = g.Sign(rand.Reader, b); err != nil {
			return nil, err
		}
	}
	return sigs, nil
}
