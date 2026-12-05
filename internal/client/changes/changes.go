// Package changes is the 1 change that this device keeps while it waits to be sent: a policy, its key list and the grants document
// of each server, each with the signatures that it has so far. A file that this package does not understand is refused, so that it
// is never sent or half read.
package changes

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const (
	// MaxBytes is the most that a change file holds. The reader refuses a larger file before it reads past the cap, and the
	// writer refuses a change that would encode to more ([Encode]), so a file that was written can always be read, and
	// cancelled.
	MaxBytes int64 = 256 << 20
	// MaxGrants is the most grants entries that a file holds, which is the most servers that a policy has.
	MaxGrants = 4096
	idDigits  = 32
	idPrefix  = "c-"
	// entryRoom is what 1 document of a change takes beyond its object: the armored signatures that its entry may carry, a
	// host certificate, and the names of the JSON keys around them.
	entryRoom = 16 << 10
)

type Grants struct {
	Server  string
	Request *ownerv1.PublishGrantsRequest
}

// Document is the grants document of g as the file claims it, with no signature read. It refuses a document that is for
// another server than the one that g is labelled with, because the floor of a server's chain is kept under the label.
func (g Grants) Document() (bundle.Grants, error) {
	return grantsOf(g.Server, g.Request.GetGrants().GetObject())
}

func grantsOf(server string, object []byte) (bundle.Grants, error) {
	draft, err := bundle.ParseDraft(bundle.KindGrants, object)
	if err != nil {
		return bundle.Grants{}, err
	}
	doc, _ := draft.DraftGrants()
	if doc.Server != server {
		return bundle.Grants{}, fmt.Errorf("the change labels a set of access rules for server %s that are the access rules of server %s", server, canon.Quote([]byte(doc.Server)))
	}
	return doc, nil
}

// Record is an owner record that this device signed to sign again what the owner keeps of a dropped key's records, as
// the entry that PostRecords sends.
type Record struct {
	Entry *commonv1.Entry
}

// Change is the signed policy and key list, as the request that sends them, and the signed grants document of each server
// that the policy names and that this device could follow.
type Change struct {
	Pair   *ownerv1.PublishPolicyRequest
	Grants []Grants
	// Records are the owner records that were signed with the pair, in the order that they were packed. They are kept with
	// the pair so that a retry posts the records that were signed and signs no others.
	Records []Record
	Refused Refusal
	// OwnerChange is the ID of the owner change that `tilism approve o-…` built the pair for, and "" for a pair that any other
	// command kept. A rerun of the same ID sends the pair first, as its own, and every other run reads it as another change.
	OwnerChange string
	// Revoke is the name of the agent whose revocation the pair owes, and "" for a pair that owes none. No publish sends a
	// pair that owes a revocation: only a rerun of OwnerChange does, which posts the revocation first.
	Revoke string
	// RevokeKey is the key line that the owner approved the removal of, and "" exactly when Revoke is. It is kept so that
	// the revocation names that key and never a key that another device gave the same name after the approval.
	RevokeKey string
}

func (c *Change) ClearRevoke() { c.Revoke, c.RevokeKey = "", "" }

// Refusal is what became of the coordination service's refusal of a kept pair, in the words that `tilism status --json` gives
// the app.
type Refusal string

const (
	NotRefused Refusal = ""
	// RefusedFinal is a refusal that the service gives again for the same bytes, so no rerun can publish the pair.
	RefusedFinal Refusal = "final"
	// RefusedRetrying is a refusal that another service, or a later one, may not give, so the next publish sends the pair again.
	RefusedRetrying Refusal = "retrying"
)

func (r Refusal) valid() bool { return r == NotRefused || r == RefusedFinal || r == RefusedRetrying }

// ErrForeign is a change with a signature by a key other than the ones that [Classify] was asked about, which another
// device signed.
var ErrForeign = errors.New("changes: a signature is by another key")

// ID is the ID of the change whose policy has the canonical bytes policy: `c-` and the first 32 lower-case hex digits of the
// policy's hash. It is the 1 maker of the ID, and [ParseID] its 1 reader.
func ID(policy []byte) string {
	return idPrefix + digits(policy)
}

func digits(policy []byte) string {
	_, hex, _ := strings.Cut(policydoc.Hash(policy), ":")
	return hex[:idDigits]
}

// ParseID reads a change's ID as the owner types it, `c-` and 32 lower-case hex digits, and returns the digits. Any other
// text is refused.
func ParseID(arg string) (string, error) {
	id, ok := strings.CutPrefix(arg, idPrefix)
	if !ok || !names.ValidHex16(id) {
		return "", fmt.Errorf("a change's ID is c- and 32 lower-case hex digits, and %q is not one", arg)
	}
	return id, nil
}

func (c Change) ID() string { return ID(c.policy()) }

// HasID is whether id, the 32 digits that [ParseID] returns, is c's. The IDs are compared as digits, and never as the text
// that the owner typed.
func (c Change) HasID(id string) bool { return digits(c.policy()) == id }

func (c Change) Hash() string { return policydoc.Hash(c.policy()) }

// Doc is the policy of c as a document. It reads no signature, so it says only what the file claims.
func (c Change) Doc() (policydoc.Doc, error) {
	draft, err := policydoc.ParseDraft(c.policy())
	if err != nil {
		return policydoc.Doc{}, err
	}
	return draft.DraftDoc(), nil
}

func (c Change) policy() []byte { return c.Pair.GetPolicy().GetObject() }

// Need is how many distinct admin keys of head must sign the change to doc that has grants documents: the most of what doc
// needs ([policydoc.Need]) and what its grants documents need, which is head's threshold once it is 2 or more. It is the 1
// owner of how many keys a publish needs.
func Need(head, doc policydoc.Doc, grants int) int {
	need := policydoc.Need(head, doc)
	if grants > 0 {
		need = max(need, int(head.AdminThreshold)) //nolint:gosec // G115: the threshold is at most 15
	}
	return need
}

// Missing is how many more admin keys of head the change to doc needs, when signers are the keys that signed every
// document of it. Keys are counted by [sshsig.SecretID], so a key and its FIDO twin are 1, and a signer that is no admin
// key of head counts for nothing.
func Missing(head, doc policydoc.Doc, grants int, signers []ssh.PublicKey) int {
	signed := head.AdminKeys.Len() - len(Unsigned(head, signers))
	return max(0, Need(head, doc, grants)-signed)
}

// Lacking is what the change to doc still needs before it is sent: missing is [Missing] of signers, and once that is 0,
// short is what policy, the keys that signed its policy, still fail ([policydoc.Shortfall]), a recovery key of the head
// or the policy's own threshold. Both are zero for a change that has every signature that it needs.
func Lacking(head, doc policydoc.Doc, grants int, signers, policy []ssh.PublicKey) (missing int, short error) {
	if missing := Missing(head, doc, grants, signers); missing > 0 {
		return missing, nil
	}
	return 0, policydoc.Shortfall(head, doc, policy)
}

// Awaits is the owner's words for the key that the change from head to doc still needs when [Lacking] gives short, as a
// predicate that follows "Change c-... (version N)", and "" when short is nil. Any other error is its own text.
func Awaits(head, doc policydoc.Doc, short error) string {
	var s *policydoc.ShortError
	switch {
	case short == nil:
		return ""
	case !errors.As(short, &s):
	case s.Count == 2 && len(head.RecoveryKeys()) == 0:
		return "designates a recovery key, which only your first policy or a recovery key's signature can do, and your policy has no recovery key, so no key can sign it and it can only be dropped"
	case s.Count == 2:
		return fmt.Sprintf("needs your recovery key %s to sign it as well, because it changes your recovery keys, your admin threshold or your console", strings.Join(recoveryLabels(head), " or "))
	case s.Count == 3:
		return fmt.Sprintf("needs %d of the admin keys that it names to sign it, so a key that it adds signs it as well", doc.AdminThreshold)
	}
	return "waits, because " + short.Error()
}

func recoveryLabels(head policydoc.Doc) []string {
	recovery := head.RecoveryKeys()
	var out []string
	for _, k := range head.AdminKeys.All() {
		if slices.Contains(recovery, k.Key) {
			out = append(out, k.Label)
		}
	}
	return out
}

func Unsigned(head policydoc.Doc, signers []ssh.PublicKey) []string {
	return labels(head, signers, false)
}

func Signed(head policydoc.Doc, signers []ssh.PublicKey) []string { return labels(head, signers, true) }

// labels are the labels of head's admin keys whose secret is among signers when among is true, and the ones whose secret is not
// when it is false. A key line that is no key is never among the signers.
func labels(head policydoc.Doc, signers []ssh.PublicKey, among bool) []string {
	signed := make(map[string]bool, len(signers))
	for _, k := range signers {
		signed[sshsig.SecretID(k)] = true
	}
	var out []string
	for _, k := range head.AdminKeys.All() {
		has := false
		if key, err := names.KeyLine(k.Key); err == nil {
			has = signed[sshsig.SecretID(key)]
		}
		if has == among {
			out = append(out, k.Label)
		}
	}
	return out
}

// Fits refuses a change that would encode to more than limit bytes, from the sizes of the objects that it will carry, before
// anything is signed. Each object is held as base64 with [entryRoom], so a change that passes encodes within limit once it
// carries its signatures.
func Fits(limit int64, objects ...int) error {
	var total int64
	for _, n := range objects {
		total += int64(commonv1.Base64Len(n)) + entryRoom
	}
	if total > limit {
		return fmt.Errorf("the change would take about %d bytes to keep, over the %d that a change file holds: %w", total, limit, localstate.ErrTooLarge)
	}
	return nil
}

// Classify holds c, whose policy is doc, to what every change that this device made is: each document has 1 signature by 1 of
// trusted, the key list may have 1 by each, and the policy 1 more by 1 of recovery. A signature by any other key wraps
// [ErrForeign], and any other fault, including no signature, is malformed.
func Classify(c Change, doc policydoc.Doc, trusted, recovery []ssh.PublicKey) (signers []ssh.PublicKey, err error) {
	wantList, err := policydoc.EncodeKeyList(policydoc.NewKeyList(doc, policydoc.Hash(c.policy())))
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(wantList, c.Pair.GetKeylist().GetObject()) {
		return nil, errors.New("its key list is not the key list of its policy")
	}
	documents := []document{
		{policydoc.Namespace, policydoc.Namespace, c.Pair.GetPolicy(), 1, recovery},
		{policydoc.KeyListNamespace, policydoc.KeyListNamespace, c.Pair.GetKeylist(), max(1, len(trusted)), nil},
	}
	for _, g := range c.Grants {
		documents = append(documents, document{"set of access rules for " + g.Server, bundle.NamespaceGrants, g.Request.GetGrants(), 1, nil})
	}
	for i, d := range documents {
		by, err := d.classify(trusted)
		if err != nil {
			return nil, err
		}
		if i == 0 {
			signers = by
		}
	}
	return signers, nil
}

// RecoveryKeys are the recovery keys of head, parsed, which [Classify] lets sign a policy that follows head. A line that is
// no key signs nothing, so it is left out.
func RecoveryKeys(head policydoc.Doc) []ssh.PublicKey {
	var out []ssh.PublicKey
	for _, line := range head.RecoveryKeys() {
		if pub, err := names.KeyLine(line); err == nil {
			out = append(out, pub)
		}
	}
	return out
}

// SignedByAny holds that at least 1 signature of c's policy is by a key of trusted, and says nothing of the other documents of
// c.
func SignedByAny(c Change, trusted []ssh.PublicKey) error {
	var first error
	for _, sig := range c.Pair.GetPolicy().GetSigs() {
		_, err := sshsig.Verify(trusted, policydoc.Namespace, c.policy(), sig)
		if err == nil {
			return nil
		}
		first = cmp.Or(first, err)
	}
	if first == nil {
		return errors.New("its policy has no signature")
	}
	return fmt.Errorf("no signature of its policy is by a key that signed the head: %w", first)
}

type document struct {
	name, namespace string
	entry           *commonv1.Entry
	most            int
	extra           []ssh.PublicKey
}

// classify is [Classify] for 1 document, and the keys that signed it: no signature, more than d.most by trusted keys, more
// than 1 by d.extra, none by trusted, or 2 by 1 key is malformed, and each signature must be by a key of trusted or d.extra.
// A signature by another key is [ErrForeign] even beside others, so that a document that 2 devices signed is not taken for a
// malformed one.
func (d document) classify(trusted []ssh.PublicKey) ([]ssh.PublicKey, error) {
	sigs := d.entry.GetSigs()
	if len(sigs) == 0 {
		return nil, fmt.Errorf("its %s has 0 signatures, and a published policy has 1", d.name)
	}
	signed := make(map[string]bool, len(sigs))
	by := make([]ssh.PublicKey, 0, len(sigs))
	extras := 0
	for _, sig := range sigs {
		key, err := sshsig.Verify(trusted, d.namespace, d.entry.GetObject(), sig)
		if errors.Is(err, sshsig.ErrUntrustedKey) && len(d.extra) > 0 {
			if extraKey, extraErr := sshsig.Verify(d.extra, d.namespace, d.entry.GetObject(), sig); extraErr == nil {
				key, err = extraKey, nil
				extras++
			}
		}
		if err != nil {
			reason := fmt.Errorf("its signature in %s is not by the key that signs for this device now: %w", d.name, err)
			if errors.Is(err, sshsig.ErrUntrustedKey) {
				return nil, fmt.Errorf("%w: %w", ErrForeign, reason)
			}
			return nil, reason
		}
		signed[sshsig.SecretID(key)] = true
		by = append(by, key)
	}
	own := len(sigs) - extras
	if own == 0 || own > d.most || extras > 1 || len(signed) != len(sigs) {
		return nil, fmt.Errorf("its %s has %d signatures by %d keys, and a published policy has 1 for each key, at most %d of this device's and %d of a recovery key", d.name, len(sigs), len(signed), d.most, min(1, len(d.extra)))
	}
	return by, nil
}
