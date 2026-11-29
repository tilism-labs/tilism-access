package publish

import (
	"context"
	"fmt"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/client/enrol"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const askOperator = "No tilism command goes past that yet: ask the operator of the coordination service whether this server's chain is yours"

// servedReader decides which of the grants documents that the coordination service serves for the servers of 1 owner a
// publish may follow. It holds the 1 policy chain that every document is tied through.
type servedReader struct {
	verifier sigdoc.Verifier
	chain    *policyChain
	tenant   string
	grantsAt func(ctx context.Context, server, hash string) (entry *commonv1.Entry, ok bool, err error)
	steps    int
}

// maxRevertSteps is how many documents back from the served head each walk of [servedReader.chainBase] and
// [servedReader.delegatedHead] fetches. A bound below [bundle.MaxDelegatedRun] would refuse a run that hosts hold, and the
// constant below it stops the build when the cap rises past this bound.
const maxRevertSteps = 64

const _ uint = maxRevertSteps - bundle.MaxDelegatedRun

var (
	ownerKind     = sigdoc.Kind{Package: "publish", Namespace: bundle.NamespaceGrants, MaxBytes: commonv1.MaxGrantsObject}
	delegatedKind = sigdoc.Kind{Package: "publish", Namespace: bundle.NamespaceGrantsDelegated, MaxBytes: commonv1.MaxGrantsObject}
)

type link struct {
	hash   string
	grants bundle.Grants
	entry  *commonv1.Entry
}

// servedHead is a document that the service serves for a server, verified with the chain under it. head carries the root's
// signers, because the owner's keys vouch for what a delegate added only through the root.
type servedHead struct {
	head policy.Head
	tied uint64
	root link
	run  []link
}

func (h servedHead) runHashes() []string {
	hashes := make([]string, len(h.run))
	for i, l := range h.run {
		hashes[i] = l.hash
	}
	return hashes
}

func (h servedHead) entries() []signer.Entry {
	out := make([]signer.Entry, 0, 1+len(h.run))
	for _, l := range append([]link{h.root}, h.run...) {
		out = append(out, signer.Entry{Doc: l.entry.GetObject(), Sigs: l.entry.GetSigs()})
	}
	return out
}

// parent is the document that the top of the run follows, which is the root when the run has 1 document. A chain with no run
// returns the root, which is the head itself.
func (h servedHead) parent() link {
	if len(h.run) > 1 {
		return h.run[len(h.run)-2]
	}
	return h.root
}

func unchanged(msg []byte) ([]byte, error) { return msg, nil }

// signedByDelegate reports whether a signature of entry is in the namespace of delegated grants documents. A signature that
// does not parse is skipped, because the verification of the head refuses it.
func signedByDelegate(entry *commonv1.Entry) bool {
	return slices.ContainsFunc(entry.GetSigs(), func(sig []byte) bool {
		ns, err := sshsig.Namespace(sig)
		return err == nil && ns == bundle.NamespaceGrantsDelegated
	})
}

// head is the document in entry as a chain head that this device can follow. A delegated one is walked back to the owner
// document that it descends from, and every document of that run is verified.
func (r servedReader) head(ctx context.Context, server string, entry *commonv1.Entry) (servedHead, error) {
	if !signedByDelegate(entry) {
		served, _, err := r.ownerHead(ctx, server, entry)
		return served, err
	}
	return r.delegatedHead(ctx, server, entry)
}

// ownerHead accepts the owner document in entry when it is of its own server and tenant ([policy.Head.IsOf]) and signed by
// the threshold of the owner's policy that it ties to, which is not always the head. The document is decoded first, because
// the decode caps its size and refuses what is not canonical.
func (r servedReader) ownerHead(ctx context.Context, server string, entry *commonv1.Entry) (servedHead, sshsig.Verified, error) {
	raw := entry.GetObject()
	draft, err := bundle.ParseDraft(bundle.KindGrants, raw)
	if err != nil {
		return servedHead{}, sshsig.Verified{}, err
	}
	g, _ := draft.DraftGrants()
	h := policy.Head{Hash: bundle.RecordID(raw), Grants: g}
	if !h.IsOf(r.tenant, server) {
		return servedHead{}, sshsig.Verified{}, fmt.Errorf("it is not a document of server %q and tenant %q", server, r.tenant)
	}
	tied, err := r.chain.tying(ctx, g)
	if err != nil {
		return servedHead{}, sshsig.Verified{}, err
	}
	_, verified, err := sigdoc.Verify(ctx, r.verifier, policydoc.NamespaceKeys(tied), int(tied.AdminThreshold), ownerKind, raw, entry.GetSigs(), unchanged) //nolint:gosec // G115: the threshold is at most 15
	if err != nil {
		return servedHead{}, sshsig.Verified{}, err
	}
	h.Signers = verified.Keys()
	return servedHead{head: h, tied: tied.Version, root: link{hash: h.Hash, grants: g, entry: entry}}, verified, nil
}

// delegatedHead walks back from top by `previous` to the first document that no delegate signed, at most r.steps fetches,
// and refuses a chain that has none within the cap. Nothing in the run is trusted until [servedReader.verifiedRun] has
// checked it.
func (r servedReader) delegatedHead(ctx context.Context, server string, top *commonv1.Entry) (servedHead, error) {
	g, err := decodeGrants(top)
	if err != nil {
		return servedHead{}, err
	}
	run, previous := []*commonv1.Entry{top}, g.Previous
	for range r.steps {
		if previous == "" {
			return servedHead{}, fmt.Errorf("the chain that the service holds has no owner document below its delegated documents")
		}
		entry, g, err := r.documentAt(ctx, server, previous)
		if err != nil {
			return servedHead{}, err
		}
		if !signedByDelegate(entry) {
			return r.verifiedRun(ctx, server, entry, run)
		}
		run, previous = append(run, entry), g.Previous
	}
	return servedHead{}, fmt.Errorf("the owner document that the delegated documents follow is more than %d documents below the head, and this device reads no further back. "+
		"A host takes at most %d delegated documents above an owner document, so no host applies a run that reaches back further", r.steps, bundle.MaxDelegatedRun)
}

// verifiedRun verifies the chain that starts at root and goes through run, the delegated documents that follow it, newest
// first. Each is verified under the keys that its parent gives and held to the rules that a host applies to it.
func (r servedReader) verifiedRun(ctx context.Context, server string, root *commonv1.Entry, run []*commonv1.Entry) (servedHead, error) {
	served, verified, err := r.ownerHead(ctx, server, root)
	if err != nil {
		return servedHead{}, fmt.Errorf("the owner document that the delegated documents follow can't be followed: %w", err)
	}
	ownerDoc, err := bundle.Parse(verified)
	if err != nil {
		return servedHead{}, err
	}
	applied := ownerDoc.Current()
	served.run = make([]link, 0, len(run))
	for _, entry := range slices.Backward(run) {
		next, err := delegatedStep(ctx, r.verifier, applied, entry)
		if err != nil {
			return servedHead{}, fmt.Errorf("the delegated document that follows %s is refused: %w", applied.Head.Hash, err)
		}
		g, _ := next.Doc.Grants()
		served.run = append(served.run, link{hash: next.Head.Hash, grants: g, entry: entry})
		applied = next
	}
	top := served.run[len(served.run)-1]
	served.head = policy.Head{Hash: top.hash, Grants: top.grants, Signers: served.head.Signers, Delegated: true}
	return served, nil
}

// delegatedStep verifies entry under v as the delegated document after applied, signed by keys of a delegation of applied that
// has the `policy` kind. [bundle.CheckStep] applies every rule that a host applies, the cap on a run of delegated documents
// among them, except that the delegation has not lapsed, because a grants document carries no signing time.
func delegatedStep(ctx context.Context, v sigdoc.Verifier, applied bundle.Current, entry *commonv1.Entry) (bundle.Current, error) {
	was, _ := applied.Doc.Grants()
	signing, _ := bundle.NamespaceKeys(was, bundle.NamespaceGrantsDelegated)
	_, verified, err := sigdoc.Verify(ctx, v, signing, 1, delegatedKind, entry.GetObject(), entry.GetSigs(), unchanged) // the quorum is CheckStep's
	if err != nil {
		return bundle.Current{}, err
	}
	next, err := bundle.Parse(verified)
	if err != nil {
		return bundle.Current{}, err
	}
	step, err := bundle.CheckStep(applied, next, nil)
	if err != nil {
		return bundle.Current{}, err
	}
	return step.Applied(next), nil
}

// chainBase is the document that the next grants document of server follows: served, unless the host's report states a revert
// to an ancestor of served. The ancestor is found by walking back by `previous`, at most r.steps documents, each refused
// unless its bytes have the hash that the one above names.
func (r servedReader) chainBase(ctx context.Context, server string, served servedHead, report hostreport.AppliedReport) (base policy.Head, chain []signer.Entry, unconfirmed, err error) {
	head := served.head
	if report.Hash == head.Hash {
		return head, served.entries(), nil, nil
	}
	if report.Version >= head.Grants.Version {
		return policy.Head{}, nil, nil, fmt.Errorf("the host reports a document at version %d, and the service's head is version %d, so the service withholds the document that the host runs", report.Version, head.Grants.Version)
	}
	revert, reverted := enrol.Reverted(report)
	if !reverted {
		return served.belowWithChain(report)
	}
	path, next := []string{head.Hash}, head.Grants.Previous
	for range r.steps {
		if next == "" {
			return policy.Head{}, nil, nil, fmt.Errorf("the chain that the service holds has no document at or below version %d, which the host runs", revert.Version)
		}
		entry, g, err := r.documentAt(ctx, server, next)
		if err != nil {
			return policy.Head{}, nil, nil, err
		}
		if g.Version > revert.Version {
			path, next = append(path, next), g.Previous
			continue
		}
		if next != revert.Hash {
			return policy.Head{}, nil, nil, fmt.Errorf("the host runs a document at version %d that is not on the chain that the service holds", revert.Version)
		}
		if !revert.Undid(path) {
			return served.belowWithChain(report)
		}
		ancestor, err := r.head(ctx, server, entry)
		if err != nil {
			return policy.Head{}, nil, nil, fmt.Errorf("the document at version %d that the host runs can't be followed: %w", revert.Version, err)
		}
		base = ancestor.head
		base.Above = head.Grants.Version
		return base, ancestor.entries(), nil, nil
	}
	return policy.Head{}, nil, nil, fmt.Errorf("the document that the host runs is more than %d documents behind the head, and this device reads no further back", r.steps)
}

func (h servedHead) belowWithChain(report hostreport.AppliedReport) (base policy.Head, chain []signer.Entry, unconfirmed, err error) {
	base, unconfirmed, err = h.below(report)
	if err != nil {
		return policy.Head{}, nil, nil, err
	}
	return base, h.entries(), unconfirmed, nil
}

// below is the document that the next one follows for a host whose report names a document below the served head and not a
// reverted-to ancestor. A host whose `rejected` names a delegated document of the run gets nothing, tested first, because a
// replacement carries the same maps, which it would refuse the same way.
func (h servedHead) below(report hostreport.AppliedReport) (base policy.Head, unconfirmed, err error) {
	if len(h.run) == 0 {
		return h.head, nil, nil
	}
	parent, top := h.parent(), h.head.Grants
	switch {
	case slices.ContainsFunc(h.run, func(l link) bool { return l.hash == report.Rejected.Hash }):
		return policy.Head{}, nil, fmt.Errorf("the host runs version %d and refused the delegated document at version %d that the service holds above it, which a document that follows the head can't pass", report.Version, report.Rejected.Version)
	case report.Hash == parent.hash:
		return policy.Head{Hash: parent.hash, Grants: parent.grants, Signers: h.head.Signers, Carry: &top, Delegated: true}, nil, nil
	}
	return h.head, fmt.Errorf("the host runs version %d, more than 1 document below the delegated document that the service serves as version %d", report.Version, top.Version), nil
}

// documentAt is the document of server that has hash, refused unless its bytes have that hash. Nothing else is checked:
// the hash binds it to the verified head that named it, and the caller reads only its version and `previous`.
func (r servedReader) documentAt(ctx context.Context, server, hash string) (*commonv1.Entry, bundle.Grants, error) {
	entry, ok, err := r.grantsAt(ctx, server, hash)
	switch {
	case err != nil:
		return nil, bundle.Grants{}, fmt.Errorf("the grants document that the chain of %q follows could not be asked for: %w", server, err)
	case !ok:
		return nil, bundle.Grants{}, fmt.Errorf("the coordination service holds no grants document of %q that the chain follows", server)
	case bundle.RecordID(entry.GetObject()) != hash:
		return nil, bundle.Grants{}, fmt.Errorf("the coordination service serves another document of %q than the one that the chain names", server)
	}
	g, err := decodeGrants(entry)
	if err != nil {
		return nil, bundle.Grants{}, err
	}
	return entry, g, nil
}

// decodeGrants decodes the grants document in entry under the rules of the kind that the namespace of its signature gives,
// and checks nothing else of it.
func decodeGrants(entry *commonv1.Entry) (bundle.Grants, error) {
	kind := bundle.KindGrants
	if signedByDelegate(entry) {
		kind = bundle.KindGrantsDelegated
	}
	draft, err := bundle.ParseDraft(kind, entry.GetObject())
	if err != nil {
		return bundle.Grants{}, err
	}
	g, _ := draft.DraftGrants()
	return g, nil
}
