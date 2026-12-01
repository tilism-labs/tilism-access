package publish

import (
	"context"

	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/signer"
)

// deviceSigner signs the recovery publish for the device that recovers, the app's signer helper or the terminal's new key.
type deviceSigner interface {
	// follow is the signer's answer to an empty `follow`. known is false only when the signer answers
	// [signer.ErrFollowUnsupported], and every other answer is known, `policy none` included, because a helper that forgot
	// its baseline keeps one.
	follow(ctx context.Context) (held signer.Held, known bool, err error)
	// ownKeys is the keys that the recovery publish adds for the device, with the seal of [gate.SealPub], empty for the
	// terminal's key.
	ownKeys(ctx context.Context) (deviceKeys, error)
	// signRecoveryPair has the signer sign the recovery publish's policy and key list, with recoverySigs as the recovery key's
	// signatures over the policy. eachAlone is true when the signer signed them each on its own and not by
	// `sign-recovery-publish`.
	signRecoveryPair(ctx context.Context, policy, keyList []byte, recoverySigs [][]byte) (signed gate.Signed, eachAlone bool, err error)
}

type deviceKeys struct {
	Admin, Read keys.Key
	Seal        string
}

// appDevice is the deviceSigner of the app's recovery, the app's signer helper. It gives [unbuiltDevice] and not
// [errAppRecoverNotBuilt], because [Publisher.recoverEngine] reads the signer's `follow` before the drops' steps and an error
// here would end them.
func (p Publisher) appDevice(ctx context.Context, s keys.State) (deviceSigner, error) {
	return unbuiltDevice{}, nil
}

type unbuiltDevice struct{}

func (unbuiltDevice) follow(context.Context) (signer.Held, bool, error) {
	return signer.Held{}, false, nil
}

func (unbuiltDevice) ownKeys(context.Context) (deviceKeys, error) {
	return deviceKeys{}, errAppRecoverNotBuilt
}

func (unbuiltDevice) signRecoveryPair(context.Context, []byte, []byte, [][]byte) (gate.Signed, bool, error) {
	return gate.Signed{}, false, errAppRecoverNotBuilt
}

// recoverPublish builds the recovery publish from the head with only the device's keys added, has dev sign it, records it and
// publishes it. It ends with [errAppRecoverNotBuilt], because this build takes the recovery as far as the drops.
func (p Publisher) recoverPublish(ctx context.Context, run appRecoverRun, c appChoice, s *keys.State, dev deviceSigner, sent *resends) error {
	return errAppRecoverNotBuilt
}

// sendRecoveryPublish sends the recovery publish that rec records again, at most once in 1 run. It sends no grants document,
// because [Publisher.afterFollow] is the only sender of recorded grants documents, so a refused document is never sent twice
// in 1 run.
//
//nolint:unused // the seam of the resend that no caller takes yet, kept so that its signature is the one that the callers build on
func (p Publisher) sendRecoveryPublish(ctx context.Context, run appRecoverRun, s *keys.State, rec keys.RecordedPublish, sent *resends) error {
	return errAppRecoverNotBuilt
}
