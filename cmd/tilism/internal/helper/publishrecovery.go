package helper

import (
	"errors"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func (b batch) readSigned(in []byte, limit, n int) (*publishReq, [][]byte, error) {
	parts, err := b.split(in, limit, n+1)
	switch {
	case err != nil:
		return nil, nil, err
	case len(parts) < 4:
		return nil, nil, b.framing("there are fewer than the 4 chunks of the policy and its key list")
	case len(parts) > n:
		return nil, nil, b.framing("a chunk comes after the chunk of the policy's signatures")
	}
	sigs, ok := [][]byte(nil), false
	if len(parts) == n {
		sigs, ok = signatureList(parts[n-1], sshsig.MaxSignatures-1)
	}
	if !ok {
		return nil, nil, b.framing("the chunk of the policy's signatures does not hold 1 to 15 signatures of 1 to 16,384 bytes each")
	}
	r, err := b.readPublish(parts[:4])
	return r, sigs, err
}

// verifiedList holds sigs over msg in ns to trusted as a list, need of them, by both checks, and returns the trusted
// lines whose signatures passed. A need of 0 takes a list that no trusted key signed as no signer.
func (c *call) verifiedList(trusted []string, ns string, msg []byte, sigs [][]byte, need int) ([]string, error) {
	keys := make([]ssh.PublicKey, len(trusted))
	for i, l := range trusted {
		keys[i] = parsedKey(l)
	}
	if _, err := sshsig.CheckAll(keys, ns, msg, sigs, max(need, 1)); need == 0 && errors.Is(err, sshsig.ErrQuorum) {
		return nil, nil
	} else if err != nil {
		return nil, refuse(toSignAnswer, "the signatures in %s are refused: %v", ns, err)
	}
	var signers []string
	for _, s := range sigs {
		k, _ := sshsig.Signer(s)
		for _, l := range trusted {
			if k == nil || !sameSecret(l, k) {
				continue
			}
			if !c.secondGood(s, msg, ns, l) {
				return nil, refuse(toSignAnswer, "the second check does not accept the signature of %s", fp(l))
			}
			signers = append(signers, l)
			break
		}
	}
	return signers, nil
}

// replaceable refuses a recovery unless this device holds no anchor and no baseline but an unmatched
// recovery baseline, which a new one replaces.
func (c *call) replaceable() error {
	o := c.Origin
	switch {
	case c.Anchor != nil:
		return refuse(toSignAnswer, "this device holds an anchor")
	case c.Policy == nil:
		return nil
	case o == nil || o.Matched || o.Kind != "recovery":
		return refuse(toSignAnswer, "this device holds a baseline that only follow or sign-publish moves")
	}
	return nil
}

// recoveredPair checks what a recovery holds the pair to: above version 1, a threshold of 1, and this
// call's key an admin key that is not a recovery key. It returns that admin key.
func (c *call) recoveredPair(r *publishReq) (*pair, policydoc.AdminKey, error) {
	if err := c.requireSigners(false); err != nil {
		return nil, policydoc.AdminKey{}, err
	}
	if err := c.replaceable(); err != nil {
		return nil, policydoc.AdminKey{}, err
	}
	pr, err := readPair(r)
	if err != nil {
		return nil, policydoc.AdminKey{}, err
	}
	d := pr.doc
	switch {
	case d.Version <= 1:
		return nil, policydoc.AdminKey{}, refuse(toSignAnswer, "the policy is version 1, which sign-first-publish signs")
	case d.AdminThreshold != 1:
		return nil, policydoc.AdminKey{}, refuse(toSignAnswer, "the policy's admin threshold is %d, not 1", d.AdminThreshold)
	}
	if err := c.holdNotRecovery(d); err != nil {
		return nil, policydoc.AdminKey{}, err
	}
	for _, a := range d.AdminKeys.All() {
		if names.LineIsKey(a.Key, c.key) {
			_, err := c.chainPosition(nil, d)
			return pr, a, err
		}
	}
	return nil, policydoc.AdminKey{}, refuse(toSignAnswer, "this device's key is not an admin key of the policy")
}

func (c *call) signRecoveryPublish() (*decoded, error) {
	b := recoveryBatch
	r, sigs, err := b.readSigned(c.Stdin, recoveryLimit, 5)
	if err != nil {
		return nil, err
	}
	d, err := c.recoveryPublish(r, sigs)
	return d, reanswer(err, b.answer)
}

func (c *call) recoveryPublish(r *publishReq, sigs [][]byte) (*decoded, error) {
	pr, own, err := c.recoveredPair(r)
	if err != nil {
		return nil, err
	}
	d := pr.doc
	signers, err := c.verifiedList(d.RecoveryKeys(), policydoc.Namespace, r.policy.message, sigs, 1)
	if err != nil {
		return nil, err
	}
	if err := c.holdSeal(d, nil); err != nil {
		return nil, err
	}
	pr.p = policyChange(nil, d)
	version := strconv.FormatUint(d.Version, 10)
	open := append(keyListing(d, func(a policydoc.AdminKey) string {
		if slices.Contains(signers, a.Key) {
			return "signed this policy"
		}
		return "did not sign it"
	}), "Check that "+accountName(d.Tenant)+" is the account that you are recovering, because a recovery policy of "+
		"another account can name your labels.", "This device can't tell whether this policy changes the account's "+
		"recovery keys, so check them against your own record of them, such as each recovery key file's .pub.")
	s := shownPublish{pr: pr, rest: &rest{}}
	rows := append([]detail{{"what changed", s.whatChanged(false)}, {"what this applies", "This recovers your account " +
		"onto this device under the label " + escape(own.Label) + " of this device's key, with version " + version +
		" of the policy."}}, s.details()...)
	lines, _ := order(nil, pr.p.lines)
	return signedPublish(r, pr, description{Reason: "recover the account onto this device with policy version " + version,
		Kind: "Recovery", Headlines: lines, Change: strings.Join(open, " "), Details: rows}, nil), nil
}
