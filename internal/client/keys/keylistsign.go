package keys

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"slices"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// signsKeyList is whether this device can have k sign the first key list: every admin key but another device's, whose signer is
// on that device.
func (k Key) signsKeyList() bool { return !k.otherDevices() }

// KeyListSigners are the public keys of the admin keys of s that sign the key list of the first publish from this device, in the
// order of s.Keys. A key that another device holds is left out, because a first publish can't ask that device.
func (s State) KeyListSigners() ([]ssh.PublicKey, error) {
	var out []ssh.PublicKey
	for _, k := range s.Keys {
		if !k.signsKeyList() {
			continue
		}
		pub, err := names.KeyLine(k.Pub)
		if err != nil {
			return nil, fmt.Errorf("the public key recorded for %s: %w", k.Label, err)
		}
		out = append(out, pub)
	}
	return out, nil
}

// SignKeyList has each admin key of s that [State.KeyListSigners] names, other than the keys in except, sign list and returns the armored signatures in the order
// of s.Keys. list must name the key that signs it. A key that can't sign ends the call with its error, and the signatures of the keys before it are returned
// beside the error.
func (a Admin) SignKeyList(ctx context.Context, s State, list []byte, except ...ssh.PublicKey) ([][]byte, error) {
	kl, err := policydoc.DecodeKeyList(list)
	if err != nil {
		return nil, fmt.Errorf("the key list to sign is not one: %w", err)
	}
	skip := make(map[string]bool, len(except))
	for _, pk := range except {
		skip[sshsig.SecretID(pk)] = true
	}
	recovery := slices.DeleteFunc(slices.Clone(s.Keys), func(k Key) bool { return k.Kind != kindRecovery })
	var sigs [][]byte
	for _, k := range s.Keys {
		switch {
		case !k.signsKeyList():
			a.say(a.Err, "%s is another device's key, and signs a key list of its own at its next publish.\n", k.Label)
			continue
		case skip[secretID(k.Pub)]:
			continue
		}
		name := k.Label
		if i := slices.IndexFunc(recovery, func(r Key) bool { return r.Label == k.Label }); i >= 0 {
			name = recoveryKeyName(i+1, len(recovery))
		}
		sig, err := a.signKeyList(ctx, k, name, kl, list)
		if err != nil {
			return sigs, err
		}
		sigs = append(sigs, sig)
	}
	return sigs, nil
}

func recoveryKeyName(n, count int) string { return fmt.Sprintf("recovery key %d of %d", n, count) }

// passphraseTries is how many answers a passphrase gets each time that its key is opened by a form that asks again, so that
// a program that answers for the person ([signer.ReadPassphrase] runs SSH_ASKPASS) and keeps answering wrong is not run for
// ever.
const passphraseTries = 3

var ErrPassphraseWrong = fmt.Errorf("the passphrase was wrong %d times", passphraseTries)

func (a Admin) signKeyList(ctx context.Context, k Key, name string, kl policydoc.KeyList, list []byte) ([]byte, error) {
	if err := listNames(kl, k); err != nil {
		return nil, err
	}
	a.say(a.Err, "%s\n", k.Signer.Asking("the list of your keys with "+k.Label+", which lets it recover your account"))
	g, pub, err := a.openKeyListSigner(ctx, k, name)
	if err != nil {
		return nil, a.keyListRefusal(k, err)
	}
	armored, err := signKeyListBy(g, pub, k, list)
	if err != nil {
		return nil, a.keyListRefusal(k, err)
	}
	return armored, nil
}

// SignKeyListBy has g, the gate over the signer of k that the caller opened and pinned to k, sign list, a key list that names
// k, on its own, and returns the armored signature. It refuses a list that does not name k and a signature that does not
// verify under the key recorded for k.
func SignKeyListBy(g *gate.Gate, k Key, list []byte) ([]byte, error) {
	kl, err := policydoc.DecodeKeyList(list)
	if err != nil {
		return nil, fmt.Errorf("the key list to sign is not one: %w", err)
	}
	if err := listNames(kl, k); err != nil {
		return nil, err
	}
	pub, err := names.KeyLine(k.Pub)
	if err != nil {
		return nil, fmt.Errorf("the public key recorded for %s: %w", k.Label, err)
	}
	return signKeyListBy(g, pub, k, list)
}

func listNames(kl policydoc.KeyList, k Key) error {
	for _, ak := range kl.AdminKeys.All() {
		if secretID(ak.Key) == secretID(k.Pub) {
			return nil
		}
	}
	return fmt.Errorf("the key list does not name %s, so that key does not sign it", k.Label)
}

// signKeyListBy returns the signature of list by the signer behind g, verified under pub before it is returned.
func signKeyListBy(g *gate.Gate, pub ssh.PublicKey, k Key, list []byte) ([]byte, error) {
	return signVerified(g, pub, k.Label, policydoc.KeyListNamespace, list)
}

// signVerified is the armored signature of msg in namespace by the signer behind g, verified under pub before it is
// returned, so that a signer that answers with another key's signature signs nothing that is kept.
func signVerified(g *gate.Gate, pub ssh.PublicKey, label, namespace string, msg []byte) ([]byte, error) {
	if err := g.Register(namespace, msg); err != nil {
		return nil, err
	}
	armored, err := sshsig.Sign(g, namespace, msg)
	if err != nil {
		return nil, err
	}
	if _, err := sshsig.Verify([]ssh.PublicKey{pub}, namespace, msg, armored); err != nil {
		return nil, fmt.Errorf("the signature does not verify under the key recorded for %s: %w", label, err)
	}
	return armored, nil
}

// openKeyListSigner opens k to sign the first key list, or for the recovery signer. [signKeyListBy] verifies the signature
// under the key recorded for k, and [RecoverySigner.Sign] under the head's line of it, so a gate of another key signs
// nothing that is kept.
func (a Admin) openKeyListSigner(ctx context.Context, k Key, name string) (*gate.Gate, ssh.PublicKey, error) {
	switch {
	case k.Kind == kindRecovery && a.callRecovery != nil:
		pub, err := names.KeyLine(k.Pub)
		if err != nil {
			return nil, nil, fmt.Errorf("the public key recorded for %s: %w", k.Label, err)
		}
		return a.callRecovery, pub, nil
	case k.Kind != kindRecovery || k.Signer.Kind != signer.KindFile:
		return a.open(ctx, k)
	}
	return a.openRecoveryFile(ctx, k, recoveryPrompt{name: name, retry: "That passphrase does not open " + name + "."})
}

type recoveryPrompt struct{ name, retry string }

// openRecoveryFile opens k, a recovery key file that state.json or a recovery records. Each try opens the file again, so it is
// held to the key recorded for it each time.
func (a Admin) openRecoveryFile(ctx context.Context, k Key, p recoveryPrompt) (*gate.Gate, ssh.PublicKey, error) {
	var pub ssh.PublicKey
	g, err := a.askRecoveryPassphrase(ctx, k.Signer.Path, p, func(ask signer.Ask) (*gate.Gate, error) {
		g, recorded, err := a.openAsking(ctx, k, ask)
		pub = recorded
		return g, err
	})
	return g, pub, err
}

func (a Admin) askRecoveryPassphrase(ctx context.Context, path string, p recoveryPrompt, open func(signer.Ask) (*gate.Gate, error)) (*gate.Gate, error) {
	var g *gate.Gate
	err := a.retryPassphrase(ctx, fmt.Sprintf("Enter passphrase for %s (%s): ", p.name, path), p.retry, func(ask signer.Ask) error {
		var err error
		g, err = open(ask)
		return err
	})
	if err != nil {
		return nil, err
	}
	return g, nil
}

// retryPassphrase asks a passphrase again after a wrong answer, an error that wraps [x509.IncorrectPasswordError], and the
// last wrong one is [ErrPassphraseWrong]. Any other error ends the tries, so an askpass program that fails, as one does when
// the person cancels, is asked once.
func (a Admin) retryPassphrase(ctx context.Context, prompt, retry string, open func(signer.Ask) error) error {
	reason := ""
	// An empty answer is a wrong passphrase for a file that has one, and the parser would refuse it with an error of its own,
	// which would end the tries at the first press of Enter.
	ask := func(ctx context.Context, _ string) ([]byte, error) {
		pass, err := a.askPassphrase(ctx, reason+prompt)
		if err == nil && len(pass) == 0 {
			return nil, x509.IncorrectPasswordError
		}
		return pass, err
	}
	for range passphraseTries {
		err := open(ask)
		if !errors.Is(err, x509.IncorrectPasswordError) {
			return err
		}
		reason = retry + "\n"
	}
	return ErrPassphraseWrong
}

// keyListRefusal is the error for a key that did not sign the first key list. A recovery key whose file is gone or whose
// passphrase was wrong is a [KeyListKeyGone], because the owner may never get the file or the passphrase back.
func (a Admin) keyListRefusal(k Key, err error) error {
	const kept = "Nothing was published, and the signatures made so far are kept with the pair, so that a rerun of tilism publish asks only the keys that have not signed."
	switch {
	case k.Kind == kindRecovery && errors.Is(err, fs.ErrNotExist):
		return keyListKeyGone{fmt.Errorf("%s did not sign the key list: its key file %s is not there. %s Put the file back for this publish, and move it offline again afterwards: %w", k.Label, k.Signer.Path, kept, err)}
	case errors.Is(err, ErrPassphraseWrong):
		return keyListKeyGone{fmt.Errorf("%s did not sign the key list: %w for its key file %s. %s Find the passphrase that you saved for it, and run tilism publish again", k.Label, err, k.Signer.Path, kept)}
	}
	return fmt.Errorf("%s did not sign the key list. %s Plug it in or fix what the error says, and run tilism publish again: %w", k.Label, kept, err)
}

type keyListKeyGone struct{ error }

func (e keyListKeyGone) Unwrap() error { return e.error }

// KeyListKeyGone is whether err, from [Admin.SignKeyList], is a recovery key whose file is not there or whose passphrase was
// wrong.
func KeyListKeyGone(err error) bool {
	var gone keyListKeyGone
	return errors.As(err, &gone)
}
