package publish

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/recovery"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// RecoverySigning is 1 policy that a recovery key of the head that the run follows signs on this device. In the app's form
// (JSON) its policy is signed only when ConfirmMove is the hash that the `confirm-move` stop of the run before it printed
// ([ConfirmMoveStop]).
type RecoverySigning struct {
	Policy      []byte
	Key         keys.RecoveryChoice
	JSON        bool
	ConfirmMove string
}

// RecoverySignature is the armored signature of a [RecoverySigning]'s policy, by the recovery key that Label names in the
// head.
type RecoverySignature struct {
	Label string
	Sig   []byte
}

// ErrConfirmMove is the `confirm-move` stop of the app's form: the owner has not approved the keys that the recovery key's
// signature keeps ([ConfirmMoveStop]).
var ErrConfirmMove = errors.New("the owner has not approved the keys that the recovery key's signature keeps, so nothing was signed")

var errRecoverySignDeclined = errors.New("not confirmed, so your recovery key signed nothing")

// ConfirmMoveStop is [ErrConfirmMove] with what the app shows the owner before it runs again with `--confirm-move=HASH`: the
// keys that a recovery today would not keep, Hash over the policy and those keys, and ChainReached, the lowest version the
// chain reached when no base was found, else 0.
type ConfirmMoveStop struct {
	Err          error
	Hash         string
	Keys         []recovery.Key
	ChainReached uint64
}

func (s ConfirmMoveStop) Error() string { return s.Err.Error() }

func (s ConfirmMoveStop) Unwrap() error { return s.Err }

// SignByRecoveryKey is the 1 way that a recovery key signs on a device outside `tilism init --recover`. Because a signature
// makes the policy the base of later recoveries, the owner is first shown each key that a recovery today would not keep, and
// the key signs only on a yes or, in the app's form, on a ConfirmMove that is still the policy's hash.
func (p Publisher) SignByRecoveryKey(ctx context.Context, paths localstate.Paths, s keys.State, head *policydoc.Parsed, r RecoverySigning) (RecoverySignature, error) {
	var headDoc *policydoc.Doc
	if head != nil {
		d := head.Doc()
		headDoc = &d
	}
	k, err := keys.ChooseRecoveryKey(s, headDoc, policydoc.Namespace, r.Key)
	if err != nil {
		return RecoverySignature{}, err
	}
	if head == nil {
		return RecoverySignature{}, keys.ErrRecoveryNoHead
	}
	if err := p.approveRecoverySignature(ctx, paths, s, *head, k.Label(), r); err != nil {
		return RecoverySignature{}, err
	}
	signer, err := p.Admin.OpenRecoverySigner(ctx, k)
	if err != nil {
		return RecoverySignature{}, err
	}
	sig, err := signer.Sign(policydoc.Namespace, r.Policy)
	if err != nil {
		return RecoverySignature{}, err
	}
	return RecoverySignature{Label: signer.Label(), Sig: sig}, nil
}

// approveRecoverySignature is the owner's yes to label's signature of r's policy over head: the keys that the signature keeps
// and the base sentence, then the terminal's y/N, or in the app's form the hash check of r.ConfirmMove.
func (p Publisher) approveRecoverySignature(ctx context.Context, paths localstate.Paths, s keys.State, head policydoc.Parsed, label string, r RecoverySigning) error {
	notKept, base, err := p.notKeptByRecoverySignature(ctx, paths, s, head, r.Policy)
	if err != nil {
		return err
	}
	if r.JSON {
		return confirmedMove(r.Policy, notKept, base, r.ConfirmMove)
	}
	say(p.Admin.Err, "%s", recoveryApproval(notKept, base))
	yes, err := p.Admin.Confirm(bufio.NewReader(p.Admin.In), "Sign with your recovery key "+canon.Quote([]byte(label))+"?")
	switch {
	case err != nil:
		return err
	case !yes:
		return errRecoverySignDeclined
	}
	return nil
}

// notKeptByRecoverySignature lists the keys of raw that a recovery today would not keep, with the base that it rests on.
// Every failure is an error, never an empty list, because an empty list would tell the owner that the signature keeps
// nothing new.
func (p Publisher) notKeptByRecoverySignature(ctx context.Context, paths localstate.Paths, s keys.State, head policydoc.Parsed, raw []byte) ([]recovery.Key, recovery.Base, error) {
	draft, err := policydoc.ParseDraft(raw)
	if err != nil {
		return nil, recovery.Base{}, fmt.Errorf("the policy that the recovery key is to sign: %w", err)
	}
	r, err := p.revocationOn(ctx, paths, &s, head, false)
	if err != nil {
		return nil, recovery.Base{}, err
	}
	held, err := r.signingKey()
	if err != nil {
		return nil, recovery.Base{}, err
	}
	lists, err := coordinator.ListKeyLists(ctx, r.service, s.Tenant, r.read.Read)
	if err != nil {
		return nil, recovery.Base{}, fmt.Errorf("the key lists could not be read, so your recovery key signed nothing: %w", err)
	}
	fetch := fetcher(r.service, s.Tenant, r.read.Read)
	walked, err := recovery.WalkChain(ctx, r.verifier, fetch, nil, lists, held, s.Tenant, &head, p.Admin.Now())
	if err != nil {
		return nil, recovery.Base{}, fmt.Errorf("the keys that your recovery key's signature keeps could not be found, so it signed nothing: %w", err)
	}
	base, err := recovery.FindBase(ctx, r.verifier, fetch, walked.Links, nil)
	if err != nil {
		return nil, recovery.Base{}, fmt.Errorf("the base of your policy chain could not be found, so your recovery key signed nothing: %w", err)
	}
	own := recovery.Device{Admin: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(held))), Read: s.ReadKey, Seal: s.SealKey}
	return recovery.NotKept(draft.DraftDoc(), walked.History, base, own), base, nil
}

// recoveryApproval is what the owner reads before a recovery key signs a policy: that the signature makes the policy a base,
// and the keys that it keeps, 1 to a line.
func recoveryApproval(notKept []recovery.Key, base recovery.Base) string {
	var b strings.Builder
	b.WriteString("Your recovery key's signature makes this policy the base of later recoveries, on each device that follows it, and on a device that did not only when the policy's other signatures would not pass without it. ")
	switch {
	case base.Version == 0:
		fmt.Fprintf(&b, "The coordination service served the chain back to version %d only, so no base was found, and a recovery today keeps only this device's keys. This signature keeps these keys:\n", base.Reached)
	case len(notKept) == 0:
		b.WriteString("A recovery today already keeps every key of this policy.\n")
	default:
		b.WriteString("A recovery keeps only the keys that its base lists, so this signature keeps these keys, which a recovery today would not keep:\n")
	}
	for _, k := range notKept {
		fmt.Fprintf(&b, "  %s\n", k)
	}
	return b.String()
}

// confirmedMove is nil when confirm is the hash of policy and notKept, and otherwise the `confirm-move` stop with a
// fresh hash, so that no yes signs a policy or keeps a key that the owner did not see.
func confirmedMove(policy []byte, notKept []recovery.Key, base recovery.Base, confirm string) error {
	hash, err := confirmMoveHash(policy, notKept)
	if err != nil {
		return err
	}
	if confirm == hash {
		return nil
	}
	reached := base.Reached
	if base.Version != 0 {
		reached = 0
	}
	return ConfirmMoveStop{
		Err:  fmt.Errorf("%w. Show the owner the keys that it keeps, and run again with --confirm-move=%s on the owner's yes", ErrConfirmMove, hash),
		Hash: hash, Keys: notKept, ChainReached: reached,
	}
}

// confirmMoveHash hashes policy with no `expires` and each key of notKept, each field prefixed by its length so that no 2 lists
// hash alike. The expiry is left out because each run sets it from its own clock, so the rerun after the owner's yes must hash
// the same move.
func confirmMoveHash(policy []byte, notKept []recovery.Key) (string, error) {
	draft, err := policydoc.ParseDraft(policy)
	if err != nil {
		return "", fmt.Errorf("the policy that the recovery key is to sign: %w", err)
	}
	doc := draft.DraftDoc()
	doc.Expires = 0
	timeless, err := canon.Encode(&doc)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	writeField(h, timeless)
	for _, k := range notKept {
		writeField(h, []byte(k.Kind))
		writeField(h, []byte(k.Line))
		writeField(h, []byte(k.Name))
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

func writeField(h hash.Hash, b []byte) {
	_ = binary.Write(h, binary.BigEndian, uint64(len(b)))
	_, _ = h.Write(b)
}
