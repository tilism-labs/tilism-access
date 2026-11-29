package main

import (
	"slices"

	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/testvectors"
)

const (
	callRecovery   = "sign-recovery-publish"
	answerRecovery = "refusing to sign the recovery publish"
)

func (c *carryKit) recoveryPolicy(threshold uint64) policydoc.Doc {
	head := c.recoveryDoc(1, "", c.adminKey("phone"), c.recoveryKey())
	raw, err := policydoc.Encode(&head)
	c.keep(err)
	next := c.recoveryDoc(2, policydoc.Hash(raw), c.adminKey("laptop"), c.adminKey("phone"), c.recoveryKey())
	next.AdminThreshold = threshold
	next.ReadKeys = policydoc.NewList(policydoc.ReadKey{Key: c.read, Device: "laptop"})
	return next
}

func (c *carryKit) recoveryDoc(version uint64, previous string, admins ...policydoc.AdminKey) policydoc.Doc {
	return policydoc.Doc{
		Tenant: signerTenant, Version: version, Previous: previous, Expires: signerExpires,
		AdminKeys: policydoc.NewList(admins...), AdminThreshold: 1,
		Hosts: ents(policydoc.Entry[policydoc.Host]{Name: signerServer}),
	}
}

func (c *carryKit) recoveryKey() policydoc.AdminKey {
	return policydoc.AdminKey{Key: c.line("recovery"), Label: "recovery", Kind: policydoc.KindRecovery}
}

// helperRecoveryKey is the helper's key under its label "laptop" as an admin key of kind recovery, which every call that
// gives the helper a first baseline refuses.
func (c *carryKit) helperRecoveryKey() policydoc.AdminKey {
	k := c.adminKey("laptop")
	k.Kind = policydoc.KindRecovery
	return k
}

func (c *carryKit) signaturesRow(id, call string, policy, keyList signer.Document, signers ...string) signerRow {
	stdin := slices.Concat(signer.Publish{Policy: policy, KeyList: keyList}.Stdin(), c.signaturesChunk(policy, signers...))
	return accepted(id, []string{call}, stdin, nil)
}

func (c *carryKit) signaturesChunk(policy signer.Document, signers ...string) []byte {
	var sigs [][]byte
	for _, name := range signers {
		sig, err := sshsig.Sign(c.signer(name), policydoc.Namespace, policy.Msg)
		c.keep(err)
		sigs = append(sigs, sig)
	}
	return frame(frame(sigs...))
}

// refusedAs is r refused by the helper alone with answer, since Go makes none of the recovery or move publish checks
// before the helper runs, so the refusal has no reason.
func refusedAs(r signerRow, answer string) signerRow {
	r.want, r.answer = testvectors.Refuse, answer
	return r
}

func (c *carryKit) recoveryRows() []signerRow {
	refuse := func(r signerRow) signerRow { return refusedAs(r, answerRecovery) }
	// shaped is a refusal that Go's helper also gives, as the matching sign-publish row does, so the corpus names its reason.
	shaped := func(r signerRow) signerRow { r.reason = reasonShape; return r }
	row := func(id string, d policydoc.Doc, signers ...string) signerRow {
		policy, keyList := c.pair(d)
		return c.signaturesRow(id, callRecovery, policy, keyList, signers...)
	}
	next := c.recoveryPolicy(1)
	first := next
	first.Version, first.Previous = 1, ""
	notAdmin := next
	notAdmin.AdminKeys = policydoc.NewList(
		policydoc.AdminKey{Key: c.line("laptop"), Label: "laptop", Kind: "software"}, c.adminKey("phone"), c.recoveryKey())
	helperRecovery := next
	helperRecovery.AdminKeys = policydoc.NewList(c.helperRecoveryKey(), c.adminKey("phone"), c.recoveryKey())
	policy, _ := c.pair(next)
	droppedRead := next
	droppedRead.ReadKeys = policydoc.List[policydoc.ReadKey]{}
	return []signerRow{
		row("sign-recovery-publish-accept-recovery-key-signs", next, "recovery"),
		refuse(row("sign-recovery-publish-refuse-no-recovery-key-signer", next, "phone")),
		refuse(row("sign-recovery-publish-refuse-admin-threshold-2", c.recoveryPolicy(2), "recovery")),
		shaped(refuse(row("sign-recovery-publish-refuse-version-1", first, "recovery"))),
		refuse(row("sign-recovery-publish-refuse-helper-key-not-admin", notAdmin, "recovery")),
		refuse(row("sign-recovery-publish-refuse-helper-key-recovery", helperRecovery, "recovery")),
		shaped(refuse(c.signaturesRow("sign-recovery-publish-refuse-key-list-not-the-policys", callRecovery, policy, c.keyList(droppedRead, policy.Msg), "recovery"))),
	}
}
