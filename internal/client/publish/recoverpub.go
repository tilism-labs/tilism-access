package publish

import (
	"context"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

var (
	// errAppRecoverNoRecoveryCall is a helper that answers `unknown command` to `sign-recovery-publish`. The app's form never
	// signs the pair each on its own, because a helper shows the owner nothing of a document that it signs alone, so the run
	// stops before it publishes.
	errAppRecoverNoRecoveryCall = errors.New("the helper can't take a recovery, because it answers unknown command to sign-recovery-publish, so nothing was recorded or published and the recovery is not finished. Update the app, and recover again")
	// errAppRecoverPublished is the end of [Publisher.recoverPublish] on a record that holds a recovery publish already, which it
	// never signs again. The run is not reported as done before a follow after it.
	errAppRecoverPublished = errors.New("the recovery publish that adds this device's keys is recorded, and the recovery is not finished until a run follows the head after it. Run the same command again")
	// errAppRecoverNoVerdict wraps a send of the recovery publish that got no verdict, such as a timeout. The coordination
	// service may hold the pair all the same and only the chain says whether it does, so the run follows the head again before it
	// signs anything else.
	errAppRecoverNoVerdict = errors.New("the coordination service gave no verdict on the recovery publish, so the recovery is not finished")
)

const (
	publishHeld    = "The recovery record keeps the signed recovery publish"
	publishAgain   = "running the same command again follows the head and goes on from it"
	publishFinal   = "The recovery record lets go of the refused recovery publish, because its signed bytes can't change, and keeps the drops"
	publishResign  = "Running the same command again builds a new recovery publish for your approval in the app"
	publishKept    = publishHeld + ", and this Tilism Access does not send it again with a new token, so recover with a Tilism Access that does"
	publishNotSent = "the coordination service may hold it all the same. " + publishHeld + ", and " + publishAgain
)

// deviceSigner signs the recovery publish for the device that recovers, the app's signer helper or the terminal's new key.
type deviceSigner interface {
	// follow is the signer's answer to an empty `follow`. known is false only when the signer answers
	// [signer.ErrFollowUnsupported], and every other answer is known, `policy none` included, because a helper that forgot
	// its baseline keeps one.
	follow(ctx context.Context) (held signer.Held, known bool, err error)
	// ownKeys is the keys that the recovery publish adds for the device, or renews on head. Their seal is [gate.SealPub]'s for
	// the device that head gives the read key, and empty for the terminal's key.
	ownKeys(ctx context.Context, head policydoc.Doc) (deviceKeys, error)
	// signRecoveryPair has the signer sign the recovery publish's policy and key list, with recoverySigs as the recovery key's
	// signatures over the policy. eachAlone is true when the signer signed them each on its own and not by
	// `sign-recovery-publish`.
	signRecoveryPair(ctx context.Context, policy, keyList []byte, recoverySigs [][]byte) (signed gate.Signed, eachAlone bool, err error)
	// followFrom brings the signer from held to chain's head by sending the chain's documents from held's version up, which the
	// signer verifies and signs nothing for. A refusal of the signer or an error of chain's reads is returned as it is.
	followFrom(ctx context.Context, chain signer.Chain, held signer.Held) error
}

type deviceKeys struct {
	Admin, Read keys.Key
	Seal        string
}

// appDevice is the deviceSigner of the app's recovery, the app's signer helper with the read key of s. It opens the gate over
// the helper once for the run ([keys.Admin.AppKeyGate]).
func (p Publisher) appDevice(ctx context.Context, s keys.State) (deviceSigner, error) {
	g, err := p.Admin.AppKeyGate(ctx, s)
	if err != nil {
		return nil, err
	}
	app, _ := s.PinnedAppKey()
	return appSigner{g: g, admin: app, read: keys.Key{Label: app.Label, Pub: s.ReadKey}}, nil
}

type appSigner struct {
	g           keys.AppGate
	admin, read keys.Key
}

func (a appSigner) follow(context.Context) (signer.Held, bool, error) {
	held, err := a.g.Held()
	switch {
	case errors.Is(err, signer.ErrFollowUnsupported):
		return signer.Held{}, false, nil
	case err != nil:
		return signer.Held{}, false, err
	}
	return held, true, nil
}

// ownKeys is the app's key and the read key, with the helper's seal key, which is none for a helper that answers `unknown
// command` to `seal-pub`. Any other failure stops before anything is signed, because the helper's approval would refuse a
// read key without its seal key.
func (a appSigner) ownKeys(_ context.Context, head policydoc.Doc) (deviceKeys, error) {
	seal, err := a.g.SealKey(head)
	if err != nil {
		return deviceKeys{}, fmt.Errorf("the helper did not give its seal key, so nothing was signed: %w", err)
	}
	return deviceKeys{Admin: a.admin, Read: a.read, Seal: seal}, nil
}

// signRecoveryPair signs the pair through `sign-recovery-publish` and never each on its own.
func (a appSigner) signRecoveryPair(_ context.Context, policy, keyList []byte, recoverySigs [][]byte) (gate.Signed, bool, error) {
	signed, err := a.g.SignRecoveryPublish(policy, keyList, recoverySigs)
	if errors.Is(err, gate.ErrNoRecoveryCall) {
		return gate.Signed{}, false, fmt.Errorf("%w: %w", errAppRecoverNoRecoveryCall, err)
	}
	return signed, false, err
}

func (a appSigner) followFrom(_ context.Context, chain signer.Chain, held signer.Held) error {
	return a.g.FollowFrom(chain, held)
}

// recoverPublish builds the recovery publish with only the device's keys added and holds it to the head before dev is asked. A
// record that holds a recovery publish, or a run that sent one already, gets nothing signed, because each `sign-recovery-publish`
// is 1 approval and the owner meets at most 1 in a run. A send that was not refused ends with [publishSent], and the engine
// follows the head before it signs anything else.
func (p Publisher) recoverPublish(ctx context.Context, run appRecoverRun, c appChoice, s *keys.State, dev deviceSigner, sent *resends) error {
	switch {
	case s.Recovery != nil && s.Recovery.Publish != nil:
		return errAppRecoverPublished
	case sent.recoveryStop != nil:
		return sent.recoveryStop
	}
	own, err := dev.ownKeys(ctx, c.head.Doc())
	if err != nil {
		return err
	}
	if s.SealKeyBySigner() {
		// A signer's seal key is its last answer, recorded before each publish that writes it, which is what a renewal writes
		// over the head's.
		s.SealKey = own.Seal
	}
	service, err := s.Service()
	if err != nil {
		return err
	}
	over, err := p.recoveryOverHead(ctx, run, service, s, c.head, deviceNamed(own.Admin.Label, own.Admin.Pub, own.Admin.Kind, own.Read.Pub, own.Seal))
	if err != nil {
		return err
	}
	if err := checkServerAccounts(p.Admin.Err, c.head.Doc(), over); err != nil {
		return err
	}
	keyList, err := policydoc.EncodeKeyList(policydoc.NewKeyList(over.out.Doc, policydoc.Hash(over.out.Raw)))
	if err != nil {
		return err
	}
	rs, err := p.signRecoveryKey(ctx, run, gate.Publish{Policy: over.out.Raw, KeyList: keyList, Grants: rawOf(over.out.Grants)})
	if err != nil {
		return err
	}
	pair := &ownerv1.PublishPolicyRequest{
		Policy:  &commonv1.Entry{Object: over.out.Raw, Sigs: [][]byte{rs.Policy}},
		Keylist: &commonv1.Entry{Object: keyList, Sigs: [][]byte{rs.KeyList}},
	}
	if _, err := p.chained(ctx, run.paths, pair, c.head); err != nil {
		return fmt.Errorf("the recovery publish does not follow the head, so the helper was asked nothing: %w", err)
	}
	signed, eachAlone, err := dev.signRecoveryPair(ctx, over.out.Raw, keyList, [][]byte{rs.Policy})
	switch {
	case errors.Is(err, errAppRecoverNoRecoveryCall):
		return err
	case err != nil:
		return fmt.Errorf("the helper did not sign the recovery publish, so nothing was recorded: %w", err)
	}
	pair.Policy.Sigs = append(pair.Policy.Sigs, signed.Policy)
	pair.Keylist.Sigs = append(pair.Keylist.Sigs, signed.KeyList)
	requests := make([]*ownerv1.PublishGrantsRequest, len(over.out.Grants))
	for i, g := range signedGrantsOf(over.out.Grants, rs.Grants) {
		requests[i] = g.req
	}
	if err := keys.Saved(p.Admin.Err, s.SaveRecoveryPublish(run.paths.Owner, pair, requests, eachAlone)); err != nil {
		return err
	}
	if err := p.sendRecoveryPublish(ctx, run, s, *s.Recovery.Publish, sent); err != nil && !errors.Is(err, errAppRecoverNoVerdict) {
		return err
	}
	return &publishSent{stop: sent.recoveryStop}
}

// recoveryOverHead is head with those of d's admin key and read key that it lacks added, because adding a held key again would
// list it twice and be refused on every rerun. A head holding both is renewed at the next version, so that a helper that lost
// its baseline takes its first one from it.
func (p Publisher) recoveryOverHead(ctx context.Context, run appRecoverRun, service *svc.Service, s *keys.State, head policydoc.Parsed, d policy.Device) (overCompiled, error) {
	admin, read := holdsKeysOf(head.Doc(), d)
	switch {
	case admin.Key == "":
		return p.deviceOverHead(ctx, run.paths, service, s, run.tokens.Read, head, d)
	case !read:
		// A read key's device is the label of an admin key, and the policy keeps the head's label of a key that it holds, which
		// the state's no longer is after a head relabelled the key.
		d.Read.Device = admin.Label
		return p.readKeyOverHead(ctx, run.paths, service, s, run.tokens.Read, head, d)
	}
	return p.sealOverHead(ctx, run.paths, service, s, run.tokens.Read, head)
}

// holdsKeysOf matches d's admin key and read key in head by the key alone ([names.SameKey]). A head that holds them under another
// seal key, label or kind holds the device all the same, and a publish that added them would list a key twice.
func holdsKeysOf(head policydoc.Doc, d policy.Device) (admin policydoc.AdminKey, read bool) {
	for _, k := range head.AdminKeys.All() {
		if names.SameKey(k.Key, d.Admin.Key) {
			admin = k
		}
	}
	for _, r := range head.ReadKeys.All() {
		read = read || names.SameKey(r.Key, d.Read.Key)
	}
	return admin, read
}

// readKeyOverHead is [Publisher.deviceOverHead] for a head that holds d's admin key already: the publish adds d's read key, with
// its seal key, and nothing else.
func (p Publisher) readKeyOverHead(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, read coordinator.Signer, followed policydoc.Parsed, d policy.Device) (overCompiled, error) {
	head := followed.Doc()
	only := d.AddedTo(head)
	only.AdminKeys = head.AdminKeys
	src := policy.DeviceSources(*s, head, followed.Hash(), p.Admin.Now(), p.Life, d)
	src.AdminKeys = only.AdminKeys
	return p.overHeadAlone(ctx, paths, service, s, read, followed, src, only, "the device's read key")
}

// signRecoveryKey has the recovery key sign doc, the recovery publish's policy, key list and grants documents, under 1 opening
// of FILE. The gate is dropped when it returns, so the key is held for this signing alone.
func (p Publisher) signRecoveryKey(ctx context.Context, run appRecoverRun, doc gate.Publish) (gate.Signed, error) {
	g, err := p.Admin.AppRecoveryGate(ctx, run.key)
	if err != nil {
		return gate.Signed{}, err
	}
	signed, err := g.SignPublish(doc)
	if err != nil {
		return gate.Signed{}, fmt.Errorf("the recovery key could not sign the recovery publish, so nothing was signed or recorded: %w", err)
	}
	return signed, nil
}

// sendRecoveryPublish sends the recorded recovery publish at most once in a run, marking it in sent before the send so that a failed send still counts. A refusal lets go of the record's
// recovery publish and is returned. A call that failed, such as a timeout, is no verdict and is wrapped in [errAppRecoverNoVerdict], because only the chain says whether the coordinator
// holds the pair.
func (p Publisher) sendRecoveryPublish(ctx context.Context, run appRecoverRun, s *keys.State, rec keys.RecordedPublish, sent *resends) error {
	if sent.publishHashes[rec.Hash] {
		return nil
	}
	sent.sentRecovery(rec.Hash)
	service, err := s.Service()
	if err != nil {
		return err
	}
	head, err := p.StateHead(ctx, run.paths, *s)
	if err != nil {
		return err
	}
	pub, err := recordedPair(run.paths.Owner, rec.Hash, rec.KeyList, rec.Grants, run.backup)
	if err != nil {
		return err
	}
	pl := plan{
		name: nameLater, call: run.tokens.Call, read: run.tokens.Read, head: head, tokenRefused: publishKept,
		keptInRecord:  &recordWords{notSent: publishNotSent, kept: publishHeld, again: publishAgain, final: publishFinal},
		resign:        func(string) string { return publishResign },
		refusalsFinal: true,
	}
	quiet := p
	quiet.Admin.Out = io.Discard
	_, err = quiet.sendPolicy(ctx, service, run.paths, s, "", pub, pl)
	var final *refusedForGood
	var failed *uploadFailed
	switch {
	case errors.As(err, &final):
		s.LetGoPublish()
		if serr := keys.Saved(p.Admin.Err, keys.Save(run.paths.Owner, *s)); serr != nil {
			return fmt.Errorf("%w. The recovery record could not let go of it: %w", err, serr)
		}
		return err
	case errors.As(err, &failed):
		answer := fmt.Errorf("%w: %w", errAppRecoverNoVerdict, err)
		sent.unverdicted(rec.Hash, answer)
		return answer
	}
	return err
}

// recordedPair is the publication of a publish that the recovery record in dir holds, with every recorded signature and
// nothing else, so that a send of it builds and signs nothing.
func recordedPair(dir, hash, keyList string, grants []keys.RecordedGrants, own ssh.PublicKey) (publication, error) {
	policyEntry, err := keys.RecoveryEntry(dir, hash, keys.PolicyEntry)
	if err != nil {
		return publication{}, err
	}
	keyListEntry, err := keys.RecoveryEntry(dir, keyList, keys.KeyListEntry)
	if err != nil {
		return publication{}, err
	}
	signed, err := recordedGrants(dir, grants)
	if err != nil {
		return publication{}, err
	}
	pair := &ownerv1.PublishPolicyRequest{Policy: policyEntry, Keylist: keyListEntry}
	return publication{pair: pair, grants: signed, own: own, keepsBaseline: func() bool { return false }, resend: dropsGrants}, nil
}

func recordedGrants(dir string, recorded []keys.RecordedGrants) ([]signedGrants, error) {
	grants := make([]signedGrants, len(recorded))
	for i, g := range recorded {
		e, err := keys.RecoveryEntry(dir, g.Hash, keys.GrantsEntry)
		if err != nil {
			return nil, err
		}
		draft, err := bundle.ParseDraft(bundle.KindGrants, e.GetObject())
		if err != nil {
			return nil, fmt.Errorf("the recorded access rules of %s: %w", g.Server, err)
		}
		doc, _ := draft.DraftGrants()
		grants[i] = signedGrants{server: g.Server, version: doc.Version, hash: g.Hash, req: &ownerv1.PublishGrantsRequest{Grants: e}}
	}
	return grants, nil
}
