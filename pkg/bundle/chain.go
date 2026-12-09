package bundle

import (
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// maxOwnerStep is the most that an owner document may move the version of the applied document. A delegated document
// moves it by exactly 1, and [MaxDelegatedRun] caps the run that it is in.
const maxOwnerStep = 1000

// MaxDelegatedRun is the most that the version of a delegated document may be above that of the last owner document before
// it. It bounds the owner's tool's walk back through a served chain to its last owner document.
const MaxDelegatedRun = 64

// Head is what apply keeps of the grants document it runs, which is all that the chain check reads. [Parsed.Head] makes
// it.
type Head struct {
	// Hash is what the next document's `previous` must be.
	Hash string
	// Delegated says that a delegate signed the document, which an owner document may replace once.
	Delegated bool
	Tenant    string
	Server    string
	Version   uint64
	Previous  string
	// AdminKeys and Threshold are the keys that sign the next owner document, and how many of them must. A host raises
	// Threshold to the floor that it keeps, so it can be above the document's own.
	AdminKeys []ssh.PublicKey
	Threshold int
	// RecoveryKeys and AdminThreshold decide whether the next owner document is against the recovery keys
	// ([OwnerQuorum]). A Head that [Parsed.Head] did not make must set both, and [OwnerQuorum] refuses an AdminThreshold
	// of 0 as [ErrInvalid].
	RecoveryKeys   []ssh.PublicKey
	AdminThreshold int
}

// Hash is the hash that the next grants document's `previous` names: [RecordID] of the bytes that were signed. It
// panics on the zero Parsed and on an object that is not a grants document.
func (p Parsed) Hash() string {
	p.mustBeGrants()
	return RecordID(p.signer.Message())
}

func (p Parsed) mustBeGrants() {
	if k := p.Kind(); k != KindGrants && k != KindGrantsDelegated {
		panic("bundle: " + k.String() + " is not a grants document")
	}
}

// Head is the part of a grants document that the chain check reads. It panics on the zero Parsed and on an object that is
// not a grants document.
func (p Parsed) Head() Head {
	p.mustBeGrants()
	g := *p.grants
	h := Head{
		Hash: p.Hash(), Delegated: p.kind == KindGrantsDelegated, Tenant: g.Tenant, Server: g.Server,
		Version: g.Version, Previous: g.Previous, Threshold: max(1, int(g.AdminThreshold)), //nolint:gosec // at most 15
		AdminThreshold: int(g.AdminThreshold), //nolint:gosec // at most 15
	}
	h.AdminKeys, h.RecoveryKeys = keysOf(g.AdminKeys), keysOf(g.RecoveryKeys)
	return h
}

// keysOf is the keys of lines. A line that is not 1 key is left out, as Parse has refused such a line in a key list.
func keysOf(lines List[string]) []ssh.PublicKey {
	var keys []ssh.PublicKey
	for _, line := range lines.All() {
		if k, err := names.KeyLine(line); err == nil {
			keys = append(keys, k)
		}
	}
	return keys
}

// Anchor is the enrolment anchor that a host verifies its first fetched head against. The first document must name its
// admin keys, threshold, break-glass keys and recovery keys, so that a coordinator cannot enrol a host at an older
// document that names keys the owner has since removed.
type Anchor struct {
	tenant, server       string
	keys                 []ssh.PublicKey
	threshold            int
	breakGlass, recovery []ssh.PublicKey
	floor                uint64
	// quorum is how many of keys must sign the first document: threshold, or more after [Anchor.WithQuorum].
	quorum int
}

// NewAnchor refuses an anchor that could not have been enrolled: a tenant that is no tenant ID, a server that is no server
// name, admin keys and a threshold that [CheckSigners] refuses, or more break-glass or recovery keys than a grants
// document holds, which is an [ErrLimit]. floor is the version of the head that the host enrolled at, and 0 for no floor.
func NewAnchor(tenant, server string, adminKeys []ssh.PublicKey, threshold int, breakGlass, recovery []ssh.PublicKey, floor uint64) (Anchor, error) {
	if !names.ValidTenant(tenant) || !ValidServer(server) {
		return Anchor{}, refuse(ErrName, "tenant %s or server %s", quote([]byte(tenant)), quote([]byte(server)))
	}
	if err := CheckSigners(adminKeys, threshold); err != nil {
		return Anchor{}, err
	}
	if len(breakGlass) > MaxBreakGlass || len(recovery) > MaxRecoveryKeys {
		return Anchor{}, refuse(ErrLimit, "%d break-glass keys and %d recovery keys, and an anchor holds at most %d and %d", len(breakGlass), len(recovery), MaxBreakGlass, MaxRecoveryKeys)
	}
	return Anchor{tenant: tenant, server: server, keys: slices.Clone(adminKeys), threshold: threshold, breakGlass: slices.Clone(breakGlass),
		recovery: slices.Clone(recovery), floor: floor, quorum: threshold}, nil
}

// WithQuorum is a with the number of its admin keys' signatures that the first document needs raised to quorum, for a host
// that keeps a threshold floor from documents it applied before it enrolled again. The admin_threshold that the first
// document must name stays the anchor's threshold, and a quorum below it changes nothing.
func (a Anchor) WithQuorum(quorum int) Anchor {
	a.quorum = max(a.quorum, quorum)
	return a
}

// CheckSigners refuses keys and a threshold that no quorum could be made of. More than [MaxAdminKeys] keys are an
// [ErrLimit], checked first, and a threshold below 1, above the number of keys or above [MaxThreshold] is an
// [ErrInvalid]. A nil key, a certificate, a refused key type, or 2 keys of 1 [sshsig.SecretID] are an [ErrKey], since 1
// secret would count twice toward the threshold.
func CheckSigners(keys []ssh.PublicKey, threshold int) error {
	if len(keys) > MaxAdminKeys {
		return refuse(ErrLimit, "%d signing keys, over the %d that a set may hold", len(keys), MaxAdminKeys)
	}
	if threshold < 1 || threshold > len(keys) || threshold > MaxThreshold {
		return refuse(ErrInvalid, "threshold %d for %d keys (want 1 to the number of keys, and at most %d)", threshold, len(keys), MaxThreshold)
	}
	secrets := make(map[string]bool, len(keys))
	for _, k := range keys {
		if k == nil {
			return refuse(ErrKey, "a nil key among the signing keys")
		}
		if _, isCert := k.(*ssh.Certificate); isCert {
			return refuse(ErrKey, "a certificate among the signing keys, and a signing key is a key")
		}
		if err := names.KeyType(k); err != nil {
			return err
		}
		id := sshsig.SecretID(k)
		if secrets[id] {
			return refuse(ErrKey, "2 signing keys of 1 secret, a key and its FIDO twin or a repeat")
		}
		secrets[id] = true
	}
	return nil
}

// AdminQuorum refuses with [ErrQuorum] unless at least threshold distinct keys of signers are admin keys. It checks no
// signature itself, so signers MUST be keys whose signatures were verified, as [Parsed.Keys] gives them.
func AdminQuorum(signers, admin []ssh.PublicKey, threshold int) error {
	keys := map[string]bool{}
	for _, k := range admin {
		keys[blob(k)] = true
	}
	if n := countKeys(keys, signers); n < max(1, threshold) {
		return refuse(ErrQuorum, "%d signatures from the admin keys, and admin_threshold is %d", n, max(1, threshold))
	}
	return nil
}

// OwnerQuorum refuses with [ErrQuorum] an owner document next whose signers fall short of head's Threshold of its admin keys ([AdminQuorum]) or of
// [RecoveryQuorum], whose refusal is a [*RecoveryError]. Anything but a parsed owner grants document, or a head with no AdminThreshold, is refused as
// [ErrInvalid].
func OwnerQuorum(head Head, next Parsed) error {
	switch {
	case next.Kind() != KindGrants:
		return refuse(ErrInvalid, "%v is not an owner grants document", next.Kind())
	case head.AdminThreshold < 1:
		return refuse(ErrInvalid, "the head holds no admin_threshold, and was not made by Parsed.Head")
	}
	to, _ := next.Grants()
	if err := AdminQuorum(next.Keys(), head.AdminKeys, head.Threshold); err != nil {
		return err
	}
	if RecoveryQuorum(next.Keys(), head.RecoveryKeys, keysOf(to.RecoveryKeys), head.AdminThreshold, int(to.AdminThreshold)) { //nolint:gosec // at most 15
		return nil
	}
	if len(head.RecoveryKeys) == 0 {
		return &RecoveryError{Designation: true, detail: "the document designates a recovery key, and the applied document has none that could sign it"}
	}
	return &RecoveryError{detail: "no recovery key of the applied document signed, and a change against the recovery keys needs one"}
}

// RecoveryError is the [ErrQuorum] refusal of the recovery count by [OwnerQuorum], so that the owner's tool can tell
// which key has to sign without reading the message. Designation says that the document designates a recovery key after
// an applied document with none, which no signature cures.
type RecoveryError struct {
	Designation bool
	detail      string
}

func (e *RecoveryError) Error() string { return ErrQuorum.Error() + ": " + e.detail }
func (e *RecoveryError) Unwrap() error { return ErrQuorum }

// RecoveryQuorum reports whether signers hold a change of recovery keys from was to next, compared by encoding, or of
// threshold from wasThreshold to nextThreshold: such a change needs a key of was among signers, so an empty was admits
// none. It checks no signature, so signers MUST be keys whose signatures were verified.
func RecoveryQuorum(signers, was, next []ssh.PublicKey, wasThreshold, nextThreshold int) bool {
	if wasThreshold == nextThreshold && slices.Equal(encodings(was), encodings(next)) {
		return true
	}
	if len(was) == 0 {
		return len(next) == 0
	}
	recovery := make(map[string]bool, len(was))
	for _, k := range was {
		recovery[sshsig.SecretID(k)] = true
	}
	return slices.ContainsFunc(signers, func(s ssh.PublicKey) bool { return recovery[sshsig.SecretID(s)] })
}

func encodings(keys []ssh.PublicKey) []string {
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, blob(k))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// CheckFirst holds the first grants document that a host applies to the anchor: other keys or threshold are an [ErrScope],
// and a version below the anchor's or an expired document is an [ErrStale]. The admin quorum is the last refusal, so that
// [ErrQuorum] means every other rule passed, and the coordinator stores a document with that error as a candidate.
func CheckFirst(a Anchor, next Parsed, now time.Time) error {
	if next.Kind() != KindGrants {
		return refuse(ErrInvalid, "the first document is %v, and only an owner's can be", next.Kind())
	}
	g, _ := next.Grants()
	switch {
	case a.threshold < 1:
		return refuse(ErrInvalid, "the anchor holds no admin key or threshold, and was not made by NewAnchor")
	case g.Tenant != a.tenant || g.Server != a.server:
		return refuse(ErrScope, "the document is for server %s of tenant %s", quote([]byte(g.Server)), quote([]byte(g.Tenant)))
	case g.AdminThreshold != uint64(a.threshold) || !slices.Equal(encodings(keysOf(g.AdminKeys)), encodings(a.keys)):
		return refuse(ErrScope, "the document names other admin keys or another admin_threshold than the anchor")
	case !slices.Equal(encodings(keysOf(g.BreakGlass)), encodings(a.breakGlass)):
		return refuse(ErrScope, "the document names other break-glass keys than the anchor")
	case !slices.Equal(encodings(keysOf(g.RecoveryKeys)), encodings(a.recovery)):
		return refuse(ErrScope, "the document names other recovery keys than the anchor")
	case g.Version < a.floor:
		return refuse(ErrStale, "version %d, and the anchor was made at %d", g.Version, a.floor)
	case g.Expires <= now.Unix():
		return refuse(ErrStale, "it expired at %d, at or before the host's time mark %d", g.Expires, now.Unix())
	}
	return AdminQuorum(next.Keys(), a.keys, a.quorum)
}

// Step is what a grants document that passed [CheckNext], or [CheckStep], asks apply to do besides apply it.
type Step struct {
	// Replaces is the hash of the delegated document that the owner document replaces, which apply records so that it
	// never applies that document again. It is "" for a document that follows the applied one.
	Replaces string
	// OwnerVersion is the version of the last owner document at or before the document, which apply keeps for
	// [MaxDelegatedRun]: the document's own version for an owner document, and the applied document's [Current.OwnerVersion]
	// for a delegated one.
	OwnerVersion uint64
}

// Applied is next, the document that passed the check that made s, as the document that the host runs, with the owner
// version that s keeps.
func (s Step) Applied(next Parsed) Current {
	c := next.Current()
	c.OwnerVersion = s.OwnerVersion
	return c
}

// Current is the grants document that the host runs, as [CheckNext] reads it. A delegated next document is compared
// with the document itself and an owner's is not, so apply can keep only the [Head] for an owner document.
type Current struct {
	Head Head
	// Doc is the applied document. It is needed when the next document is delegated, and is checked against Head.
	Doc *Parsed
	// OwnerVersion is the version of the last owner document at or before Head, read only when Head is delegated. A
	// delegated next document refuses with [ErrInvalid] a delegated Head whose OwnerVersion is 0 or at or above its
	// Version, so that a caller that forgot it cannot pass.
	OwnerVersion uint64
}

// Current is p as the document that the host runs. For a delegated p the caller sets [Current.OwnerVersion], or makes
// the value with [Step.Applied].
func (p Parsed) Current() Current { return Current{Head: p.Head(), Doc: &p} }

// lastOwnerVersion refuses a delegated Head whose OwnerVersion no document could have: 0, or at or above the Head's own
// Version, since a delegated document is at least 1 above the owner document before it.
func (c Current) lastOwnerVersion() (uint64, error) {
	switch {
	case !c.Head.Delegated:
		return c.Head.Version, nil
	case c.OwnerVersion == 0 || c.OwnerVersion >= c.Head.Version:
		return 0, refuse(ErrInvalid, "the owner version %d of a delegated head at version %d", c.OwnerVersion, c.Head.Version)
	}
	return c.OwnerVersion, nil
}

// check refuses a Current whose Doc is no grants document, on which [Parsed.Hash] panics. Every exported function that
// takes a Current runs it first, before anything reads Doc, and a nil Doc passes.
func (c Current) check() error {
	if c.Doc != nil && c.Doc.grants == nil {
		return refuse(ErrInvalid, "the applied document is not a grants document")
	}
	return nil
}

func (c Current) appliedGrants() (Grants, error) {
	if err := c.check(); err != nil {
		return Grants{}, err
	}
	if c.Doc == nil {
		return Grants{}, refuse(ErrInvalid, "a delegated document is checked against the applied document, and none was given")
	}
	if c.Doc.Hash() != c.Head.Hash {
		return Grants{}, refuse(ErrInvalid, "the applied document is not the one that the head describes")
	}
	g, _ := c.Doc.Grants()
	return g, nil
}

// CheckNext holds next to [CheckStep] and to the delegation that signed a delegated document not having lapsed by now, apply's time
// high-water mark, and decides whether a document applies. For an owner document the admin quorum is the last refusal, so that
// [ErrQuorum] means every other rule passed and the coordinator stores the document as a candidate.
func CheckNext(applied Current, next Parsed, replaced []string, now time.Time) (Step, error) {
	step, by, err := checkStep(applied, next, replaced)
	if err != nil || by.id == "" {
		return step, err
	}
	if err := checkLive(by.id, by.delegation, now); err != nil {
		return Step{}, err
	}
	return step, nil
}

// CheckStep holds next to every rule of [CheckNext] that does not read the time, so it leaves out that the delegation
// has not lapsed. It proves that next is a lawful successor of applied, as a walk back through long-applied documents
// needs, but not that next is valid now, so a caller that decides whether to apply or trust a document must use
// [CheckNext].
func CheckStep(applied Current, next Parsed, replaced []string) (Step, error) {
	step, _, err := checkStep(applied, next, replaced)
	return step, err
}

// stepSigner is the delegation of the applied document that signed a delegated document. The zero value, with no id, is
// for an owner document.
type stepSigner struct {
	id         string
	delegation Delegation
}

// checkStep is [CheckStep], and also returns the delegation that signed next, so that [CheckNext] can hold it to the
// time without looking it up again.
func checkStep(applied Current, next Parsed, replaced []string) (Step, stepSigner, error) {
	if err := applied.check(); err != nil {
		return Step{}, stepSigner{}, err
	}
	step, err := checkChain(applied, next, replaced)
	if err != nil || next.Kind() != KindGrantsDelegated {
		return step, stepSigner{}, err
	}
	was, err := applied.appliedGrants()
	if err != nil {
		return Step{}, stepSigner{}, err
	}
	to, _ := next.Grants()
	id, err := signingDelegation(was, next.Keys())
	if err != nil {
		return Step{}, stepSigner{}, err
	}
	if err := checkDelegatedStep(was, to, id); err != nil {
		return Step{}, stepSigner{}, err
	}
	d, _ := was.Delegations.Get(id)
	return step, stepSigner{id, d}, nil
}

// checkChain refuses a document at or below the applied version with [ErrStale], a different `previous` at a higher
// version with [ErrChain], which apply defers, and a step out of range or a delegated run past [MaxDelegatedRun] with
// [ErrStep]. A replaced hash is [ErrReplaced] whatever else holds, so that no sync brings back a replaced document.
func checkChain(applied Current, next Parsed, replaced []string) (Step, error) {
	if k := next.Kind(); k != KindGrants && k != KindGrantsDelegated {
		return Step{}, refuse(ErrInvalid, "%v is not a grants document", k)
	}
	head := applied.Head
	owner := next.Kind() == KindGrants
	to, _ := next.Grants()
	step := Step{OwnerVersion: to.Version}
	if to.Tenant != head.Tenant || to.Server != head.Server {
		return Step{}, refuse(ErrScope, "the document is for server %s of tenant %s", quote([]byte(to.Server)), quote([]byte(to.Tenant)))
	}
	if slices.Contains(replaced, next.Hash()) {
		return Step{}, refuse(ErrReplaced, "an owner document took its place")
	}
	if owner && head.Delegated && to.Previous == head.Previous && to.Version == head.Version {
		step.Replaces = head.Hash
	} else {
		maxStep := uint64(1)
		if owner {
			maxStep = maxOwnerStep
		}
		switch {
		case to.Version <= head.Version:
			return Step{}, refuse(ErrStale, "version %d, and %d is applied", to.Version, head.Version)
		case to.Previous != head.Hash:
			return Step{}, refuse(ErrChain, "previous is %s", quote([]byte(to.Previous)))
		case to.Version-head.Version > maxStep:
			return Step{}, refuse(ErrStep, "version %d after %d, and the most is %d", to.Version, head.Version, maxStep)
		}
		if !owner {
			ownerVersion, err := applied.lastOwnerVersion()
			if err != nil {
				return Step{}, err
			}
			if to.Version-ownerVersion > MaxDelegatedRun {
				return Step{}, refuse(ErrStep, "version %d is %d above the last owner document's %d, and a run of delegated documents may reach %d",
					to.Version, to.Version-ownerVersion, ownerVersion, MaxDelegatedRun)
			}
			step.OwnerVersion = ownerVersion
		}
	}
	if owner {
		if err := OwnerQuorum(head, next); err != nil {
			return Step{}, err
		}
	}
	return step, nil
}
