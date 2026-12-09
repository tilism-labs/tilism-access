package publish

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/enrol"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/hostcert"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// The refusals of [Publisher.PublishEnrolment]. Each text that names the host does it through [canon.Quote], because the
// name is the caller's, and none holds key material.
var (
	// ErrNoHead is an account with no published policy, which a host key document can't ride with.
	ErrNoHead = errors.New("publish: this account has no published policy yet, so no host can be enrolled. Run tilism publish first")
	// ErrPairFirst is a signed change that waits, for the coordination service or for more admin keys. Sending it carries no
	// host key document, because its approval is gone, so the host's key document would go unsigned.
	ErrPairFirst = errors.New("publish: a signed policy waits, for the coordination service or for more of your admin keys, and a host can't be enrolled until it is accepted or cancelled. Run tilism publish first, which sends it when it needs no more keys and otherwise says what it waits for, or tilism change cancel to drop it")
	// ErrEnrolNeedsKeys is an enrolling publish that needs more admin keys than this device signs with, because the host's key
	// document rides in this run's approval alone.
	ErrEnrolNeedsKeys = errors.New("publish: this publish needs more of your admin keys than this device signs with, and a change that waits for the others can't carry the host's key document, so no host is enrolled by it")
	// ErrHeadMoved is a head that is not the one that a publish began from, such as the head that the host's anchor came from.
	// The text names no command, because the way out differs, so each caller wraps it with its own.
	ErrHeadMoved = errors.New("publish: the policy moved since this command began from it, so nothing was signed")
	// ErrRecordMoved is a record for the host that pins another key than the one found, in a run that neither a
	// --fingerprint nor a join's code vouches for, the only 2 that accept a changed key.
	ErrRecordMoved = errors.New("publish: this device holds a record for the host that pins another key")
	ErrNotInPolicy = errors.New("publish: policy.yaml names no host of that name")
	// ErrAnchorVersion is a first grants document for the host that is not the version that its anchor names, which the
	// host would refuse.
	ErrAnchorVersion = errors.New("publish: the host's first access rules would not be the version that its anchor names. Run host add again")
	// ErrAdminChange is a publish that changes the admin keys, their threshold, the break-glass keys or the recovery keys
	// and enrols a host at once. The anchor holds the head's, and the host refuses a first document that names others.
	ErrAdminChange = errors.New("publish: this publish changes the admin keys, their threshold, the break-glass keys or the recovery keys, which the host's anchor holds. Publish the key change first, then add the host")
	ErrNoChange    = errors.New("publish: policy.yaml is the published policy, so no publish carries the host's key document")
	// ErrEnrolmentDeclined is a publish that went out with no signature on the host's key document, because the helper
	// declined it. The policy and the record stand, and nothing was uploaded for the host.
	ErrEnrolmentDeclined = errors.New("publish: the helper signed the policy and declined the host's key document, so the coordination service holds none for the host. Run host add again")
)

// Enrolment is a host that `host add` has pinned and enrolled, as the publish that carries its key document needs it.
// ReplacesKey is that this run was given a --fingerprint that matched the key, or is a server join, the only 2 that accept a
// key other than the one that the store's record pins.
type Enrolment struct {
	Name        string
	Record      hosts.Host
	Head        string
	Version     uint64
	ReplacesKey bool
	CA          *CAMove
}

// Enrolled is what a publish that enrolled a host leaves for the report that `host add` waits for: the grants document
// hashes that the service took, the key document kept for the host, the new head and its verifier.
type Enrolled struct {
	Hashes   map[string]string
	Kept     *hosts.KeptKeyDoc
	Head     policydoc.Doc
	Verifier sigdoc.Verifier
}

type signedKeyDoc struct{ doc, sig []byte }

func signedKeyDocs(docs, sigs [][]byte) []signedKeyDoc {
	out := make([]signedKeyDoc, len(docs))
	for i, d := range docs {
		out[i] = signedKeyDoc{doc: d, sig: sigs[i]}
	}
	return out
}

type enrolling struct {
	Enrolment
	tenant string
	trust  enrol.KeptTrust
}

// EnrolVersion is the version that the grants document of server has in the next publish, which is the version that the host's
// anchor carries. A server whose chain this device can't follow is [ErrUnfollowed], and the caller holds the owner lock.
func (p Publisher) EnrolVersion(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, read coordinator.Signer, head policydoc.Doc, server string) (uint64, error) {
	heads, _, stuck, _, _, err := p.chainHeads(ctx, paths, service, s, read, head, []string{server})
	if err != nil {
		return 0, err
	}
	if note, ok := stuck[server]; ok {
		return 0, fmt.Errorf("%w: %s", ErrUnfollowed, note)
	}
	return policy.VersionAfter(heads, server), nil
}

// PublishEnrolment publishes the policy that names the host of e in 1 approval and keeps the host's key document once the coordination
// service holds it. The uploads go in the order the policy, the key document, the grants documents, because the service refuses a
// grants document for a host that holds none. An error after the service took the policy wraps [errPolicyOut], so that a caller that
// edits policy.yaml keeps the edit.
func (p Publisher) PublishEnrolment(ctx context.Context, e Enrolment) (Enrolled, error) {
	if err := checkLife(p.Life); err != nil {
		return Enrolled{}, err
	}
	var out Enrolled
	err := p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) (err error) {
		out, err = p.publishEnrolment(ctx, paths, s, e)
		return err
	})
	return out, err
}

func (p Publisher) publishEnrolment(ctx context.Context, paths localstate.Paths, s *keys.State, e Enrolment) (Enrolled, error) {
	service, err := s.Service()
	if err != nil {
		return Enrolled{}, err
	}
	if err := checkLaterWithNoPair(paths, *s, ErrNoHead, ErrPairFirst); err != nil {
		return Enrolled{}, err
	}
	store, err := hosts.Load(paths.Owner)
	if err != nil {
		return Enrolled{}, err
	}
	if err := checkRecord(store, e); err != nil {
		return Enrolled{}, err
	}
	pl, adopted, err := p.laterPlan(ctx, paths, service, s, &e, nil, nil)
	switch {
	case err != nil:
		return Enrolled{}, err
	case adopted:
		return Enrolled{}, ErrPairFirst
	}
	if err := p.saveRecord(paths, s, store, e); err != nil {
		return Enrolled{}, err
	}
	file := filepath.Join(paths.Owner, localstate.PendingPublishFile)
	pub, err := p.pair(ctx, paths, file, s, pl)
	switch {
	case errors.Is(err, errNothing):
		return Enrolled{}, ErrNoChange
	case err != nil:
		return Enrolled{}, err
	}
	object := pub.pair.GetPolicy().GetObject()
	doc, policyErr := p.sendPolicy(ctx, service, paths, s, file, pub, pl)
	// The head is this publish's policy only when its hash is the object's, since another device may have published. An
	// error from here on wraps [errPolicyOut] when that policy is out, which keeps policy.yaml as edited.
	policyOut := s.Head != nil && s.Head.Hash == policydoc.Hash(object)
	failed := func(err error) (Enrolled, error) {
		if policyOut {
			err = fmt.Errorf("%w: %w", errPolicyOut, err)
		}
		return Enrolled{}, err
	}
	switch {
	case len(pub.hostKeys) == 0:
		var grantsErr error
		if policyErr == nil {
			_, grantsErr = p.sendGrants(ctx, service, paths, s, doc, pub, pl.call)
		}
		return failed(errors.Join(ErrEnrolmentDeclined, policyErr, grantsErr))
	case policyErr != nil && !policyOut:
		return Enrolled{}, policyErr
	}
	// The host's key document goes before its grants documents, because the service refuses a grants document for a host that
	// holds none. Only the host's own document waits for it.
	kept, keepErr := p.keepKeyDoc(ctx, paths, service, s, pl, pub.hostKeys[0])
	if policyErr != nil {
		return failed(errors.Join(policyErr, keepErr))
	}
	if kept == nil {
		pub.grants = withoutServer(pub.grants, pl.enrolling.Name)
	}
	hashes, grantsErr := p.sendGrants(ctx, service, paths, s, doc, pub, pl.call)
	if err := errors.Join(keepErr, grantsErr); err != nil {
		return failed(err)
	}
	return Enrolled{Hashes: hashes, Kept: kept, Head: doc, Verifier: pl.enrolling.trust.Verifier}, nil
}

// withoutServer is grants without the document of server. The held copy of the document stays for the next publish
// ([Publisher.sendHeld]).
func withoutServer(grants []signedGrants, server string) []signedGrants {
	return slices.DeleteFunc(slices.Clone(grants), func(g signedGrants) bool { return g.server == server })
}

// checkLaterWithNoPair holds s to a policy after the first, or noHead, and no signed pair that waits, or pairWaits, because a
// waiting pair is sent without a new approval and so carries nothing that this publish would sign.
func checkLaterWithNoPair(paths localstate.Paths, s keys.State, noHead, pairWaits error) error {
	switch later, err := laterState(s); {
	case err != nil:
		return err
	case !later:
		return noHead
	}
	switch waits, err := localstate.PendingPublishExists(paths.Owner); {
	case err != nil:
		return err
	case waits:
		return pairWaits
	}
	return nil
}

// checkRecord holds the keys of e to the store: neither is held by another host, and a record for the host pins the same
// key unless [Enrolment.ReplacesKey]. It is asked again under the lock because another device or run may have changed the
// store since.
func checkRecord(store hosts.Hosts, e Enrolment) error {
	key, err := names.KeyLine(e.Record.Key)
	if err != nil {
		return fmt.Errorf("the host's key: %w", err)
	}
	reportKey, err := names.KeyLine(e.Record.ReportKey)
	if err != nil {
		return fmt.Errorf("the host's report key: %w", err)
	}
	for _, k := range []ssh.PublicKey{key, reportKey} {
		if err := store.CheckNotHeld(e.Name, k); err != nil {
			return err
		}
	}
	if old, held := store[e.Name]; held && !e.ReplacesKey && !old.PinsKey(key) {
		return fmt.Errorf("%w: host %s", ErrRecordMoved, canon.Quote([]byte(e.Name)))
	}
	return nil
}

// saveRecord saves e's record in store, keeping the key document of the record it replaces, whose floor holds the next
// document to a ts above it, and no certificate. Its delegate key is e's alone, never the old machine's.
func (p Publisher) saveRecord(paths localstate.Paths, s *keys.State, store hosts.Hosts, e Enrolment) error {
	r := e.Record
	store[e.Name] = hosts.Host{Key: r.Key, ReportKey: r.ReportKey, Pin: r.Pin, EnrolledAt: r.EnrolledAt, DelegateKey: r.DelegateKey, KeyDoc: store[e.Name].KeyDoc}
	if err := hosts.Save(paths.Owner, store); err != nil {
		return err
	}
	dropped := s.DropHostKeyDoc(e.Name)
	return p.saveKeyDocDrop(paths, *s, dropped)
}

// enrollingOf returns nil for an ordinary publish. It refuses a followed head whose hash is not that of the head the
// anchor of e came from, because the host verifies its first document under that head's keys.
func (p Publisher) enrollingOf(ctx context.Context, paths localstate.Paths, tenant string, e *Enrolment, head policydoc.Parsed) (*enrolling, error) {
	if e == nil {
		return nil, nil
	}
	if head.Hash() != e.Head {
		return nil, fmt.Errorf("%w: host %s. Run host add again", ErrHeadMoved, canon.Quote([]byte(e.Name)))
	}
	v, err := p.verifier(ctx, paths)
	if err != nil {
		return nil, err
	}
	return &enrolling{Enrolment: *e, tenant: tenant, trust: enrol.KeptTrust{Verifier: v, Head: head.Doc()}}, nil
}

// vet holds the compile c to the enrolment before the owner confirms it and before any key is opened. The host must be a server of the policy, its first
// grants document must have the anchor's version, and the admin keys, their threshold, the break-glass keys and the recovery keys must be head's. A
// skipped host whose chain this device can't follow is [ErrUnfollowed].
func (en *enrolling) vet(head policydoc.Doc, c compiled) error {
	at := canon.Quote([]byte(en.Name))
	if _, ok := c.doc.Hosts.Get(en.Name); !ok {
		return fmt.Errorf("%w: host %s", ErrNotInPolicy, at)
	}
	i := slices.IndexFunc(c.grants, func(g policy.HostGrants) bool { return g.Server == en.Name })
	switch note, stuck := c.stuck[en.Name]; {
	case i < 0 && stuck:
		return fmt.Errorf("%w: host %s: %s", ErrUnfollowed, at, note)
	case i < 0:
		return fmt.Errorf("%w: host %s gets no access rules in this publish", ErrAnchorVersion, at)
	case c.grants[i].Grants.Version != en.Version:
		return fmt.Errorf("%w: host %s would get version %d, and the anchor says %d", ErrAnchorVersion, at, c.grants[i].Grants.Version, en.Version)
	}
	if c.doc.AdminThreshold != head.AdminThreshold || !slices.EqualFunc(anchorIdentities(c.doc), anchorIdentities(head), slices.Equal[[]string]) {
		return fmt.Errorf("%w: host %s", ErrAdminChange, at)
	}
	// A change that waits for more keys is kept without the host key document, which rides in this approval alone, so the enrolment
	// would later be sent with no document for the host.
	if need := changes.Need(head, c.doc, len(c.grants)); need > 1 {
		return fmt.Errorf("%w: host %s needs %d of your admin keys", ErrEnrolNeedsKeys, at, need)
	}
	return nil
}

// anchorIdentities are the keys of d that a host's anchor holds its first grants document to: admin, break-glass and
// recovery keys, each as sorted encodings, so that order and labels do not change the anchor.
func anchorIdentities(d policydoc.Doc) [][]string {
	admin, breakGlass, recovery := enrol.AnchorKeys(d)
	out := make([][]string, 0, 3)
	for _, keys := range [][]ssh.PublicKey{admin, breakGlass, recovery} {
		set := make([]string, 0, len(keys))
		for _, k := range keys {
			set = append(set, string(k.Marshal()))
		}
		slices.Sort(set)
		out = append(out, set)
	}
	return out
}

// keyDoc is the host key document stamped with now and held to [enrol.WouldKeep] over the record that [saveRecord] saved. It
// uses the upload's tenant, so a document this check accepts is one the upload takes.
func (en *enrolling) keyDoc(ctx context.Context, store hosts.Hosts, now time.Time) ([]byte, error) {
	reportKey, err := names.KeyLine(en.Record.ReportKey)
	if err != nil {
		return nil, fmt.Errorf("the report key of host %s: %w", canon.Quote([]byte(en.Name)), err)
	}
	raw, err := hostcert.NewKeyDoc(en.tenant, en.Name, reportKey, now)
	if err != nil {
		return nil, err
	}
	if err := enrol.WouldKeep(ctx, en.trust, store[en.Name].KeyDoc, raw, now); err != nil {
		return nil, err
	}
	return raw, nil
}

// keepKeyDoc uploads k and keeps only the record that [enrol.UploadKeyDoc] returns. The kept document is non-nil whenever
// the service holds it, even alongside an error, so the caller still sends the host's grants document.
func (p Publisher) keepKeyDoc(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, pl plan, k signedKeyDoc) (*hosts.KeptKeyDoc, error) {
	en := pl.enrolling
	at := canon.Quote([]byte(en.Name))
	store, err := hosts.Load(paths.Owner)
	if err != nil {
		return nil, fmt.Errorf("the policy that names host %s is published, and its key document was not sent, so no access rules were sent for it. %s: %w", at, keyDocAdvice, err)
	}
	record := store[en.Name]
	kept, err := enrol.UploadKeyDoc(ctx, pl.call, service, en.tenant, en.trust, record.KeyDoc, k.doc, k.sig, p.Admin.Now())
	p.noteKeyDocAnswer(paths, s, en.Name, err)
	if err != nil {
		return nil, fmt.Errorf("the policy that names host %s is published, and its key document was not kept, so no access rules were sent for it. %s: %w", at, keyDocAdvice, err)
	}
	record.KeyDoc = kept
	store[en.Name] = record
	if err := hosts.Save(paths.Owner, store); err != nil {
		return kept, fmt.Errorf("the coordination service holds the key document of host %s, and this device could not record it. Run host add again to record it: %w", at, err)
	}
	return kept, nil
}

const keyDocAdvice = "Run host add again for the key document, and then tilism publish for its access rules"
