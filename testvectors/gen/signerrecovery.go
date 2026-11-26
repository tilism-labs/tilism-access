package main

import (
	"slices"

	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/testvectors"
)

const answerRecovery = "refusing to sign the recovery publish"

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

func (c *carryKit) recoveryRow(id string, policy, keyList signer.Document, signers ...string) signerRow {
	var sigs [][]byte
	for _, name := range signers {
		sig, err := sshsig.Sign(c.signer(name), policydoc.Namespace, policy.Msg)
		c.keep(err)
		sigs = append(sigs, sig)
	}
	stdin := slices.Concat(signer.Publish{Policy: policy, KeyList: keyList}.Stdin(), frame(frame(sigs...)))
	return accepted(id, []string{"sign-recovery-publish"}, stdin, nil)
}

func (c *carryKit) recoveryRows() []signerRow {
	refuse := func(r signerRow) signerRow {
		r.want, r.answer = testvectors.Refuse, answerRecovery
		return r
	}
	row := func(id string, d policydoc.Doc, signers ...string) signerRow {
		policy, keyList := c.pair(d)
		return c.recoveryRow(id, policy, keyList, signers...)
	}
	next := c.recoveryPolicy(1)
	first := next
	first.Version, first.Previous = 1, ""
	notAdmin := next
	notAdmin.AdminKeys = policydoc.NewList(
		policydoc.AdminKey{Key: c.line("laptop"), Label: "laptop", Kind: "software"}, c.adminKey("phone"), c.recoveryKey())
	policy, _ := c.pair(next)
	droppedRead := next
	droppedRead.ReadKeys = policydoc.List[policydoc.ReadKey]{}
	return []signerRow{
		row("sign-recovery-publish-accept-recovery-key-signs", next, "recovery"),
		refuse(row("sign-recovery-publish-refuse-no-recovery-key-signer", next, "phone")),
		refuse(row("sign-recovery-publish-refuse-admin-threshold-2", c.recoveryPolicy(2), "recovery")),
		refuse(row("sign-recovery-publish-refuse-version-1", first, "recovery")),
		refuse(row("sign-recovery-publish-refuse-helper-key-not-admin", notAdmin, "recovery")),
		refuse(c.recoveryRow("sign-recovery-publish-refuse-key-list-not-the-policys", policy, c.keyList(droppedRead, policy.Msg), "recovery")),
	}
}
