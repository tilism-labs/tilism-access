package keys

import (
	"context"
	"errors"
	"io"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func headHolding(ks ...Key) *policydoc.Doc {
	admin := make([]policydoc.AdminKey, len(ks))
	for i, k := range ks {
		admin[i] = policydoc.AdminKey{Key: k.Pub, Label: k.Label, Kind: k.Kind}
	}
	return &policydoc.Doc{Version: 2, AdminThreshold: 1, AdminKeys: policydoc.NewList(admin...)}
}

type signerAs struct {
	ssh.Signer
	pub    ssh.PublicKey
	opened bool
}

func (s *signerAs) PublicKey() ssh.PublicKey {
	if !s.opened {
		s.opened = true
		return s.pub
	}
	return s.Signer.PublicKey()
}

func TestTheRecoverySignerSignsOnlyItsNamespaceWithARecoveryKeyOfTheHead(t *testing.T) {
	const wrong = "not the passphrase"
	policy := []byte("a policy that moves the console")
	tests := []struct {
		name     string
		anchored bool
		staged   bool
		label    string
		openFor  string
		signIn   string
		lies     bool
		file     bool
		typed    []string
		want     error
		loads    int
	}{
		{name: "a policy signed by the recovery key", openFor: policydoc.Namespace, signIn: policydoc.Namespace, loads: 1},
		{name: "a policy signed by the recovery key file after 1 passphrase", file: true, typed: []string{appRecoveryPassphrase},
			openFor: policydoc.Namespace, signIn: policydoc.Namespace, loads: 1},
		{name: "a grants document", openFor: bundle.NamespaceGrants, signIn: bundle.NamespaceGrants, want: errRecoveryNamespace},
		{name: "a policy signer asked to sign a key list", openFor: policydoc.Namespace, signIn: policydoc.KeyListNamespace,
			want: errRecoveryNamespace, loads: 1},
		{name: "an anchor-only state's policy", anchored: true, openFor: policydoc.Namespace, signIn: policydoc.Namespace,
			want: ErrRecoveryNoHead},
		{name: "a staged recovery key named by its label", staged: true, label: recoveryLabels[0], openFor: policydoc.Namespace,
			signIn: policydoc.Namespace, want: ErrNotHeadRecoveryKey},
		{name: "a security key that signs with another key", lies: true, openFor: policydoc.Namespace, signIn: policydoc.Namespace,
			want: sshsig.ErrUntrustedKey, loads: 1},
		{name: "3 wrong passphrases", file: true, typed: []string{wrong, wrong, wrong, appRecoveryPassphrase},
			openFor: policydoc.Namespace, signIn: policydoc.Namespace, want: ErrRecoveryPassphraseWrong, loads: 3},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, "", presence)
			recovery := recoveryKeysOf(w)
			if tc.file {
				w.admin.load = gate.LoadAsking
				recovery = w.fastRecoveryKeys(t)
			} else {
				putKeyFile(t, recovery[0])
			}
			if tc.lies {
				inner := w.admin.load
				w.admin.load = func(ctx context.Context, c signer.Config, ask signer.Ask) (*gate.Gate, error) {
					if c.Path == recovery[0].Signer.Path {
						return gate.New(&signerAs{Signer: w.recovery2, pub: w.recovery.PublicKey()}), nil
					}
					return inner(ctx, c, ask)
				}
			}
			head := headHolding(skKey(w), recovery[0], recovery[1])
			if tc.anchored {
				head = nil
			}
			if tc.staged {
				head = headHolding(skKey(w), recovery[1])
				recovery[0].Staged = true
			}
			s := State{Keys: append([]Key{skKey(w)}, recovery...), Published: !tc.anchored}
			w.typed = tc.typed
			loads := w.countLoads()

			sig, err := chooseOpenAndSign(t.Context(), w.admin, s, head, tc.openFor, RecoveryChoice{Label: tc.label}, tc.signIn, policy)
			if !errors.Is(err, tc.want) || *loads != tc.loads {
				t.Fatalf("the recovery signer = %v with %d signers loaded, want %v with %d", err, *loads, tc.want, tc.loads)
			}
			if tc.want != nil {
				if sig != nil {
					t.Errorf("a refused signing returned a signature")
				}
				return
			}
			if _, err := sshsig.Verify([]ssh.PublicKey{pubOf(t, recovery[0])}, tc.signIn, policy, sig); err != nil {
				t.Errorf("the signature does not verify under the head's line of %s: %v", recovery[0].Label, err)
			}
		})
	}
}

func chooseOpenAndSign(ctx context.Context, a Admin, s State, head *policydoc.Doc, openFor string, c RecoveryChoice, signIn string, doc []byte) ([]byte, error) {
	k, err := ChooseRecoveryKey(s, head, openFor, c)
	if err != nil {
		return nil, err
	}
	a.Err = io.Discard
	r, err := a.OpenRecoverySigner(ctx, k)
	if err != nil {
		return nil, err
	}
	return r.Sign(signIn, doc)
}
