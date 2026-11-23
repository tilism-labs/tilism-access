package changes

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// Verified is a change that every signature of verified under a head: Doc is its policy, Signers the keys that signed every
// one of its documents, each once, and Policy the keys that signed the policy ([Lacking]).
type Verified struct {
	Doc     policydoc.Doc
	Signers []ssh.PublicKey
	Policy  []ssh.PublicKey
}

// Verify decides whether this device may keep a change that it did not build, and how many keys have signed it. Every signature
// of every document must be by a distinct admin key of head, or, on the policy and its key list, of the policy's own admin keys,
// and the change must follow head. Nothing the file says is used before the signatures it rests on are checked.
func Verify(ctx context.Context, v sigdoc.Verifier, head policydoc.Parsed, c Change, now time.Time) (Verified, error) {
	trusted := policydoc.NamespaceKeys(head.Doc())
	policy := c.Pair.GetPolicy()
	n, err := signatures("policy", policy)
	if err != nil {
		return Verified{}, err
	}
	parsed, err := policydoc.Admit(ctx, v, trusted, n, policydoc.Signed{Doc: policy.GetObject(), Sigs: policy.GetSigs()})
	if err != nil {
		return Verified{}, fmt.Errorf("its policy: %w", err)
	}
	if bytes.Equal(parsed.Bytes(), head.Bytes()) {
		return Verified{}, errors.New("its policy is the head policy, which is published already")
	}
	if err := policydoc.Check(head, parsed, now); err != nil && !errors.Is(err, policydoc.ErrQuorum) {
		return Verified{}, fmt.Errorf("its policy does not follow the head: %w", err)
	}
	doc := parsed.Doc()
	wantList, err := policydoc.EncodeKeyList(policydoc.NewKeyList(doc, parsed.Hash()))
	if err != nil {
		return Verified{}, err
	}
	if !bytes.Equal(wantList, c.Pair.GetKeylist().GetObject()) {
		return Verified{}, errors.New("its key list is not the key list of its policy")
	}
	listSigned, err := verifyEntry(ctx, v, policydoc.MaySign(trusted, doc), policydoc.KeyListNamespace, policydoc.MaxKeyList, "key list", c.Pair.GetKeylist())
	if err != nil {
		return Verified{}, err
	}
	signers := intersect(parsed.Keys(), listSigned.Keys())
	for _, g := range c.Grants {
		name := "grants document of " + g.Server
		grantsSigned, err := verifyEntry(ctx, v, trusted, bundle.NamespaceGrants, commonv1.MaxGrantsObject, name, g.Request.GetGrants())
		if err != nil {
			return Verified{}, err
		}
		grants, err := grantsOf(g.Server, grantsSigned.Message())
		if err != nil {
			return Verified{}, err
		}
		if err := signer.CheckBundleTie(doc, grants); err != nil {
			return Verified{}, fmt.Errorf("its %s is not of its policy: %w", name, err)
		}
		signers = intersect(signers, grantsSigned.Keys())
	}
	return Verified{Doc: doc, Signers: signers, Policy: parsed.Keys()}, nil
}

// verifyEntry requires every signature of entry to be by a distinct key of trusted in namespace: the verifier is asked for as
// many as there are, so one that it ignores falls short. A document with no signature is refused before the verifier is
// called.
func verifyEntry(ctx context.Context, v sigdoc.Verifier, trusted []ssh.PublicKey, namespace string, maxBytes int, name string, entry *commonv1.Entry) (sshsig.Verified, error) {
	n, err := signatures(name, entry)
	if err != nil {
		return sshsig.Verified{}, err
	}
	kind := sigdoc.Kind{Package: "changes", Namespace: namespace, MaxBytes: maxBytes}
	_, signed, err := sigdoc.Verify(ctx, v, trusted, n, kind, entry.GetObject(), entry.GetSigs(), func(msg []byte) ([]byte, error) { return msg, nil })
	if err != nil {
		return sshsig.Verified{}, fmt.Errorf("its %s: %w", name, err)
	}
	return signed, nil
}

// signatures is how many signatures entry carries, and it refuses one that carries none.
func signatures(name string, entry *commonv1.Entry) (int, error) {
	n := len(entry.GetSigs())
	if n < 1 {
		return 0, fmt.Errorf("its %s has no signature, and a change has at least 1 on each document", name)
	}
	return n, nil
}

func intersect(a, b []ssh.PublicKey) []ssh.PublicKey {
	in := make(map[string]bool, len(b))
	for _, k := range b {
		in[sshsig.SecretID(k)] = true
	}
	var out []ssh.PublicKey
	for _, k := range a {
		if in[sshsig.SecretID(k)] {
			out = append(out, k)
		}
	}
	return out
}
