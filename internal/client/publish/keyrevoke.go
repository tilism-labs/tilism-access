package publish

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/client/recovery"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// AfterRecordError is the error of a step of a revoke command that ran after its record was posted, so that the command
// says that the record is posted and never that nothing was done.
type AfterRecordError struct{ Err error }

func (e AfterRecordError) Error() string { return e.Err.Error() }
func (e AfterRecordError) Unwrap() error { return e.Err }

func AfterRecord(err error) bool {
	var a AfterRecordError
	return errors.As(err, &a)
}

// ErrMarkNotSaved is wrapped by the error of a key revoke whose record is posted and whose mark could not be saved. Nothing
// is marked then, so a publish would still hold the key; the step that goes on is `tilism key revoke` again.
var ErrMarkNotSaved = errors.New("the owner state could not be saved")

// ErrHeadHoldsKey is wrapped by the error of a key revoke whose publish returned nil while the head still holds the key.
// The step that goes on is `tilism publish`, because the revoke again would ask the owner again, cost a touch and post a
// second record.
var ErrHeadHoldsKey = errors.New("the head still holds the key")

// errRevokeNotConfirmed is the owner's no to the key revoke's own confirmation, before anything is signed, posted or saved.
// `init --recover` tells it from the other ends of a revoke, because it is the only one that the owner chose.
var errRevokeNotConfirmed = errors.New("not confirmed, so nothing was revoked")

const readsUntilHead = "The lost device's read key keeps reading every document and posting agent records until the head holds the policy without it.\n"

// RevokeKey drops the admin key called label and its device's read key from the policy, with the keys the owner chooses in the
// review. Every refusal comes before anything is signed, posted or saved, and every error after the post is an [AfterRecord]
// one. It is done only when the stored head lacks the key, else the error wraps [ErrHeadHoldsKey].
func (p Publisher) RevokeKey(ctx context.Context, label string) error {
	if err := p.needTerminal("key revoke shows you what it drops and asks you to confirm it", "tilism key revoke "+canon.ShellWord(label)); err != nil {
		return err
	}
	// The question here and the publish's own share 1 reader, so that the buffer of the first does not swallow the answer to
	// the second when the input is not a terminal.
	p.Admin.In = bufio.NewReader(p.Admin.In)
	var earlier bool
	var revoked dropped
	var owner localstate.Paths
	err := p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		owner = paths
		if !s.Published || s.Head == nil {
			return errors.New("this account has no published policy yet, so there is no admin key to revoke. Run tilism publish first")
		}
		r, err := p.openRevocation(ctx, paths, s, "")
		if err != nil {
			return err
		}
		if revoked, err = r.revokeKey(ctx, label); err != nil {
			return err
		}
		// An error of this lookup leaves the answer unknown, which is read as a pair that waits, the cautious one.
		var existsErr error
		if earlier, existsErr = localstate.PendingPublishExists(paths.Owner); existsErr != nil {
			earlier = true
		}
		return nil
	})
	if err != nil {
		return err
	}
	err = p.publishWithout(ctx, owner, revoked.agents)
	if err == nil {
		return p.doneIfHeadLacks(ctx, revoked.key, label)
	}
	switch {
	case earlier:
		say(p.Admin.Out, "%sA policy that you signed before the key was revoked is kept and still holds the key. The next step is %s, and then tilism publish again for the policy without the key.\n", readsUntilHead, SavedPairNext)
	case errors.Is(err, ErrChangeWaits):
		say(p.Admin.Out, "%s", readsUntilHead)
	default:
		say(p.Admin.Out, "%sThe key stays marked and never signs again on this device, so tilism publish goes on from here.\n", readsUntilHead)
	}
	return AfterRecordError{Err: err}
}

// doneIfHeadLacks is done only when the head that this device stored lacks the admin key revoked. A head that holds it is
// [ErrHeadHoldsKey] and an unreadable head is an error too; both are [AfterRecord] ones and the key stays marked.
func (p Publisher) doneIfHeadLacks(ctx context.Context, revoked, label string) error {
	quoted := canon.Quote([]byte(label))
	var head policydoc.Parsed
	err := p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) (err error) {
		head, err = p.StateHead(ctx, paths, *s)
		return err
	})
	if err != nil {
		say(p.Admin.Out, "%s", readsUntilHead)
		return AfterRecordError{Err: fmt.Errorf("the publish ended, but the head could not be read to see that it lacks the key %s: %w", quoted, err)}
	}
	for _, k := range head.Doc().AdminKeys.All() {
		if names.SameKey(k.Key, revoked) {
			say(p.Admin.Out, "%s", readsUntilHead)
			return AfterRecordError{Err: fmt.Errorf("%w: the head is version %d, a policy that was signed before the key was revoked, so the policy without the key %s is not published", ErrHeadHoldsKey, head.Doc().Version, quoted)}
		}
	}
	say(p.Admin.Out, "Published the policy without the key %s and the read key of its device. Hosts stop trusting the key when they apply it, and tilism status shows the hosts that have.\n", quoted)
	return nil
}

// revokeKey signs, posts and writes nothing before the owner's yes, and a refusal or a failed post leaves the owner state
// as it was. An error after the post is an [AfterRecord] one.
func (r revocation) revokeKey(ctx context.Context, label string) (dropped, error) {
	doc := r.head.Doc()
	key, err := r.keyToRevoke(label)
	if err != nil {
		return dropped{}, err
	}
	reads := r.readKeysOf(label)
	// The marks are in memory first, so that the record is not signed by a key that it revokes and the threshold shown is
	// the one of the keys that stay. They are saved only after the post.
	if err := r.s.MarkRemoving(append([]string{key.Key}, reads...)...); err != nil {
		return dropped{}, err
	}
	chosen, err := r.reviewLost(ctx, key.Key, reads)
	if err != nil {
		return dropped{}, err
	}
	drop := dropped{key: key.Key}
	targets := []bundle.Target{{Key: key.Key}}
	for _, k := range chosen {
		if k.Kind == recovery.Agent {
			drop.agents = append(drop.agents, k)
		} else if err := r.s.MarkRemoving(k.Line); err != nil {
			return dropped{}, err
		}
		if k.Kind != recovery.Read {
			targets = append(targets, bundle.Target{Key: k.Line})
		}
	}
	// The review's drops are marked now, so the keys that stay are asked again: a drop of the last recovery key left would
	// leave a policy that no key can sign.
	if err := signableWithout(doc, *r.s, key.Key, canon.Quote([]byte(label)), true); err != nil {
		return dropped{}, err
	}
	otherKey, err := r.agentsOfAnotherKey(drop.agents)
	if err != nil {
		return dropped{}, err
	}
	require := nextThreshold(*r.s, doc)
	if err := r.confirmDrop(label, len(reads), chosen, otherKey, doc.AdminThreshold, cmp.Or(require, doc.AdminThreshold)); err != nil {
		return dropped{}, err
	}
	now := r.p.Admin.Now()
	rev := bundle.Revocation{Tenant: doc.Tenant, Role: "owner", Scope: "tenant", TS: uint64(now.Unix()), Add: bundle.NewList(targets...)} //nolint:gosec // G115: the clock is after 1970
	rec, err := r.signed(ctx, bundle.KindRevokeOwner, bundle.NamespaceRevokeOwner, rev, r.signAsOwner(ctx, nil))
	if err != nil {
		return dropped{}, err
	}
	if err := r.post(ctx, rec); err != nil {
		// The key is not marked and nothing is published, but the record is held, so the error says that the next publish
		// posts it with every key that the review chose.
		var unsent *notSent
		if errors.As(err, &unsent) {
			err = fmt.Errorf("the record could not be sent to the coordination service, so nothing is revoked yet and the key is not marked. "+
				"The record stays held on this device, and the next tilism publish posts it and tilism host push sends it to your servers. "+
				"Once it is posted, the held record revokes every key that you chose in the review, and answering no to one of them on the next run does not take that back. "+
				"Run the command again once the service is back: %w", unsent.err)
		}
		return dropped{}, err
	}
	quoted := canon.Quote([]byte(label))
	say(r.p.Admin.Out, "Posted the revocation of the key %s to the coordination service. Hosts apply it once the policy without the key reaches them.\n", quoted)
	r.s.Require = require
	if err := keys.Saved(r.p.Admin.Err, keys.Save(r.owner, *r.s)); err != nil {
		return dropped{}, AfterRecordError{Err: fmt.Errorf("%w, so the key %s is not marked and the policy without it was not published: %w", ErrMarkNotSaved, quoted, err)}
	}
	return drop, nil
}

type dropped struct {
	key    string
	agents []recovery.Key
}

// agentsOfAnotherKey is the agents that policy.yaml holds under their name with another key than the head's, which stay in
// the file as the owner's own. The file is read before anything is signed, and a file that can't be read refuses the revoke.
func (r revocation) agentsOfAnotherKey(agents []recovery.Key) ([]recovery.Key, error) {
	if len(agents) == 0 {
		return nil, nil
	}
	file := filepath.Join(r.owner, policy.FileName)
	data, err := policy.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("%s could not be read, so nothing was revoked: %w", file, err)
	}
	_, other, err := splitAgents(data, agents)
	return other, err
}

// splitAgents splits agents by policy.yaml: take are the names whose entry has the revoked key, the only ones that
// [policy.RemoveAgent] may take out, and other are those whose name has another key.
func splitAgents(data []byte, agents []recovery.Key) (take []string, other []recovery.Key, err error) {
	f, found := policy.Decode(data)
	if len(found) > 0 {
		return nil, nil, fmt.Errorf("policy.yaml does not read: %s", found[0].Message)
	}
	for _, k := range agents {
		held, ok := f.Agents.Get(k.Name)
		switch {
		case !ok:
		case names.SameKey(held.Key, k.Line):
			take = append(take, k.Name)
		default:
			other = append(other, k)
		}
	}
	return take, other, nil
}

func (r revocation) confirmDrop(label string, reads int, chosen, otherKey []recovery.Key, from, to uint64) error {
	out := r.p.Admin.Out
	say(out, "This revokes the admin key %s and publishes a policy without it.\n", canon.Quote([]byte(label)))
	if reads > 0 {
		say(out, "It also drops the read key of that device, which stops reading once the policy without it is the head.\n")
	}
	for _, k := range chosen {
		if slices.Contains(otherKey, k) {
			say(out, "It also revokes the %s. policy.yaml has an agent of that name with another key, so that agent stays, and the next publish keeps it.\n", k)
			continue
		}
		say(out, "It also drops the %s.\n", k)
	}
	if from == to {
		say(out, "The admin threshold stays at %d.\n", to)
	} else {
		say(out, "The admin threshold goes from %d to %d, because a policy may not need every one of its keys.\n", from, to)
	}
	yes, err := r.p.Admin.Confirm(bufio.NewReader(r.p.Admin.In), "Revoke this key and publish the policy without it?")
	switch {
	case err != nil:
		return err
	case !yes:
		return errRevokeNotConfirmed
	}
	return nil
}

// keyToRevoke is the head's admin key that label names, or a refusal: a label that is no admin key of the head, the head's
// only admin key not already being revoked, a head needing more admin keys to sign than would be left, or the last recovery
// key that stays, whose removal only a recovery key signs. Keys that a revoke in flight marks do not count as left. The head's
// labels decide.
func (r revocation) keyToRevoke(label string) (policydoc.AdminKey, error) {
	doc := r.head.Doc()
	quoted := canon.Quote([]byte(label))
	var found policydoc.AdminKey
	for _, k := range doc.AdminKeys.All() {
		if k.Label == label {
			found = k
		}
	}
	left := adminsStaying(doc, *r.s, found.Key)
	switch {
	case found.Key == "":
		return policydoc.AdminKey{}, fmt.Errorf("the head policy has no admin key called %s, so nothing was revoked. An agent is revoked with tilism agent revoke, and a key that waits for your next publish is in no policy yet", quoted)
	case left == 0:
		return policydoc.AdminKey{}, fmt.Errorf("%s is the only admin key of the policy that is not being revoked, so nothing was revoked: a policy needs 1 admin key", quoted)
	case doc.AdminThreshold > uint64(left): //nolint:gosec // G115: left is a count of at most 16 keys
		return policydoc.AdminKey{}, fmt.Errorf("a change of your keys needs %d of your admin keys, and %d would be left without %s and the keys that are being revoked already, so nothing was revoked. A lost key can't sign its own removal, and no command can repair that", doc.AdminThreshold, left, quoted)
	}
	if err := signableWithout(doc, *r.s, found.Key, quoted, false); err != nil {
		return policydoc.AdminKey{}, err
	}
	return found, nil
}

// signableWithout refuses the revoke of skip when the admin keys of head that stay could not sign the policy without it
// even if all signed: a revoke of the last recovery key that stays, which only a recovery key can sign.
// [revocation.keyToRevoke] asks it before the review and [revocation.revokeKey] again after the drops are marked, since a
// drop can take the last one. reviewed marks the second, so only that refusal tells the owner to keep a recovery key that
// the review offers to drop.
func signableWithout(head policydoc.Doc, s keys.State, skip, quoted string, reviewed bool) error {
	next := head
	next.AdminKeys = policydoc.NewList(stayingAdmins(head, s, skip)...)
	err := policydoc.Shortfall(head, next, policydoc.NamespaceKeys(next))
	var short *policydoc.ShortError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &short) && short.Count == 2:
		keep := ""
		if reviewed {
			keep = " Keep a recovery key that the review offers to drop."
		}
		return fmt.Errorf("a change of your recovery keys needs a recovery key of your policy to sign it, and none would be left without %s and the other keys that are being revoked, so nothing was revoked.%s A lost recovery key can't sign its own removal, and an owner who loses every recovery key sets up a new account", quoted, keep)
	}
	return fmt.Errorf("the admin keys that would be left without %s could not sign the policy without it, so nothing was revoked: %w", quoted, err)
}

func stayingAdmins(doc policydoc.Doc, s keys.State, skip string) []policydoc.AdminKey {
	var left []policydoc.AdminKey
	for _, k := range doc.AdminKeys.All() {
		if k.Key != skip && !s.IsRemoving(k.Key) {
			left = append(left, k)
		}
	}
	return left
}

func adminsStaying(doc policydoc.Doc, s keys.State, skip string) int {
	return len(stayingAdmins(doc, s, skip))
}

// reviewLost returns the keys that only the lost key's versions added and that the owner chose to drop, and changes nothing, so
// an error is a refusal before anything is done. A service that gives no key list signed by the key signing here may be
// withholding it, so the revoke is refused rather than the review skipped.
func (r revocation) reviewLost(ctx context.Context, lost string, reads []string) ([]recovery.Key, error) {
	held, err := r.signingKey()
	if err != nil {
		return nil, err
	}
	lists, err := coordinator.ListKeyLists(ctx, r.service, r.s.Tenant, r.read.Read)
	if err != nil {
		return nil, fmt.Errorf("the key lists could not be read, so nothing was revoked: %w", err)
	}
	history, _, err := recovery.Walk(ctx, r.verifier, fetcher(r.service, r.s.Tenant, r.read.Read), lists, held, r.s.Tenant, &r.head, r.p.Admin.Now())
	switch {
	case errors.Is(err, recovery.ErrNoKeyList):
		return nil, fmt.Errorf("the coordination service gave no key list that the key %s signed, and every admin key signs its list when the first policy is published, so the service may be withholding it. What the lost key changed can't be reviewed without it, so nothing was revoked", canon.Quote([]byte(r.s.SignerLabel())))
	case err != nil:
		return nil, fmt.Errorf("what the lost key changed could not be reviewed, so nothing was revoked: %w", err)
	}
	limits := recovery.Limits{Spare: append([]string{r.s.ReadKey}, reads...), AdminRoom: adminsStaying(r.head.Doc(), *r.s, "") - int(r.head.Doc().AdminThreshold)} //nolint:gosec // G115: a threshold is at most 15
	return recovery.Review(r.p.Admin.Out, r.askDefaultYes, lost, history, limits)
}

// signingKey is the public key of the key that signs for this device, which the marks in memory keep from being the key that
// is revoked ([keys.State.SignerLabel]).
func (r revocation) signingKey() (ssh.PublicKey, error) {
	label := r.s.SignerLabel()
	for _, k := range r.s.Keys {
		if label != "" && k.Label == label {
			return names.KeyLine(k.Pub)
		}
	}
	return nil, errors.New("no admin key of this device can sign, so nothing was revoked")
}

// askDefaultYes reads 1 answer where only y, yes, n, no, an empty answer and the end of input count, the empty ones as yes.
// Any other answer is a refusal, because nothing has been done yet and a guess would drop a key.
func (r revocation) askDefaultYes(question string) (bool, error) {
	say(r.p.Admin.Err, "%s [Y/n] ", question)
	line, err := bufio.NewReader(r.p.Admin.In).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	switch answer := strings.ToLower(strings.TrimSpace(line)); answer {
	case "", "y", "yes":
		return true, nil
	case "n", "no":
		return false, nil
	default:
		return false, fmt.Errorf("%s is not an answer: say y, n or nothing, so nothing was revoked", canon.Quote([]byte(answer)))
	}
}

// publishWithout restores policy.yaml when the publish does not happen, and takes out only the agents that the file holds with
// the revoked key, since the owner's own agent of that name was never asked about.
func (p Publisher) publishWithout(ctx context.Context, paths localstate.Paths, agents []recovery.Key) error {
	if len(agents) == 0 {
		return p.Publish(ctx)
	}
	remove := func(file []byte) ([]byte, error) {
		take, _, err := splitAgents(file, agents)
		if err != nil {
			return nil, err
		}
		for _, name := range take {
			if file, err = policy.RemoveAgent(file, name); err != nil {
				return nil, err
			}
		}
		return file, nil
	}
	words := editWords{lead: "the key is revoked", kept: "is left without the agents", change: "Their removal", restored: func([]byte) string {
		return ". The record revokes the agents' keys, and they stay in the file until tilism agent revoke takes each of them out"
	}}
	return p.withPolicyEdit(ctx, paths, remove, p.Publish, words)
}

// readKeysOf are the lines of the head's read keys that go with the admin key called label: the read key of its device, unless
// it is this device's own, whose device moves to another key instead ([policy.NextSources]).
func (r revocation) readKeysOf(label string) []string {
	return deviceReadKeys(r.head.Doc(), label, r.s.ReadKey)
}

// deviceReadKeys are the lines of the read keys of doc whose device is label, except the key line own. It is the 1 owner of
// which read keys go with a device, for a key revoke and for a recovery.
func deviceReadKeys(doc policydoc.Doc, label, own string) []string {
	var lines []string
	for _, k := range doc.ReadKeys.All() {
		if k.Device == label && !names.SameKey(k.Key, own) {
			lines = append(lines, k.Key)
		}
	}
	return lines
}

// nextThreshold is the value for [keys.State.Require] once the admin keys that s marks have left the policy. A threshold
// that would equal the number of keys left, with 2 or more, is lowered by 1, because a removal is never refused for it
// ([keys.CheckAllKeys]).
func nextThreshold(s keys.State, head policydoc.Doc) uint64 {
	left := 0
	for _, k := range s.Keys {
		if k.Staged {
			left++
		}
	}
	for _, k := range head.AdminKeys.All() {
		if !s.IsRemoving(k.Key) {
			left++
		}
	}
	asked := cmp.Or(s.Require, head.AdminThreshold)
	target := min(asked, uint64(left))               //nolint:gosec // G115: left is at most the 16 keys of a policy
	if keys.CheckAllKeys(int(target), left) != nil { //nolint:gosec // G115: a threshold is at most 15
		target--
	}
	if target == asked {
		return s.Require
	}
	return target
}
