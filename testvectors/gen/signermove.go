package main

import (
	"slices"

	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const (
	callMove   = "sign-move-publish"
	answerMove = "refusing to sign the move publish"
)

func (c *carryKit) moveHead(others ...policydoc.AdminKey) policydoc.Doc {
	head := c.recoveryDoc(1, "", slices.Concat([]policydoc.AdminKey{c.adminKey("old"), c.recoveryKey()}, others)...)
	head.ReadKeys = policydoc.NewList(policydoc.ReadKey{Key: c.read, Device: "old"})
	return head
}

func (c *carryKit) encodeHead(head policydoc.Doc) []byte {
	raw, err := policydoc.Encode(&head)
	c.keep(err)
	return raw
}

func (c *carryKit) movePolicy(head policydoc.Doc) policydoc.Doc {
	return c.moveOnto(head, c.adminKey("laptop"))
}

func (c *carryKit) moveOnto(head policydoc.Doc, added policydoc.AdminKey) policydoc.Doc {
	next := head
	next.Version, next.Previous = head.Version+1, policydoc.Hash(c.encodeHead(head))
	var admins []policydoc.AdminKey
	for _, k := range head.AdminKeys.All() {
		admins = append(admins, k)
	}
	next.AdminKeys = policydoc.NewList(append(admins, added)...)
	var reads []policydoc.ReadKey
	for _, k := range head.ReadKeys.All() {
		if k.Device == "old" {
			k.Device = added.Label
		}
		reads = append(reads, k)
	}
	next.ReadKeys = policydoc.NewList(reads...)
	return next
}

func (c *carryKit) moveRow(id string, policy, keyList signer.Document, head []byte, signers ...string) signerRow {
	stdin := slices.Concat(signer.Publish{Policy: policy, KeyList: keyList}.Stdin(), frame(head), c.signaturesChunk(policy, signers...))
	return accepted(id, []string{callMove}, stdin, nil)
}

func (c *carryKit) moveRows() []signerRow {
	refuse := func(r signerRow) signerRow { return refusedAs(r, answerMove) }
	row := func(id string, d policydoc.Doc, head policydoc.Doc, signers ...string) signerRow {
		policy, keyList := c.pair(d)
		return c.moveRow(id, policy, keyList, c.encodeHead(head), signers...)
	}
	head := c.moveHead()
	next := c.movePolicy(head)

	atTwo := c.moveHead()
	atTwo.AdminThreshold = 2
	first := next
	first.Version, first.Previous = 1, ""
	wrongLaptop := policydoc.AdminKey{Key: c.line("laptop"), Label: "laptop", Kind: "software"}
	policy, _ := c.pair(next)
	droppedRead := next
	droppedRead.ReadKeys = policydoc.List[policydoc.ReadKey]{}
	helperMac := c.adminKey("laptop")
	helperMac.Label = "mac"
	inHead := c.moveHead(helperMac)
	otherHead := c.moveHead(c.adminKey("phone"))
	notPrevious := c.movePolicy(otherHead)
	notPrevious.Previous = next.Previous
	tenantHead := c.moveHead()
	tenantHead.Tenant = otherTenant
	ofTenant := c.movePolicy(tenantHead)
	ofTenant.Tenant = signerTenant
	sameVersion := c.moveHead()
	sameVersion.Version, sameVersion.Previous = 2, policydoc.Hash(c.encodeHead(otherHead))
	atSameVersion := c.movePolicy(sameVersion)
	atSameVersion.Version = sameVersion.Version
	dropsOld := c.recoveryDoc(2, next.Previous, c.adminKey("laptop"), c.recoveryKey())
	dropsOld.ReadKeys = policydoc.NewList(policydoc.ReadKey{Key: c.read, Device: "laptop"})
	return []signerRow{
		row("sign-move-publish-accept-old-key-signs", next, head, "old"),
		refuse(row("sign-move-publish-refuse-admin-threshold-2", c.movePolicy(atTwo), atTwo, "old")),
		refuse(row("sign-move-publish-refuse-version-1", first, head, "old")),
		refuse(row("sign-move-publish-refuse-helper-key-not-admin", c.moveOnto(head, wrongLaptop), head, "old")),
		refuse(row("sign-move-publish-refuse-helper-key-recovery", c.moveOnto(head, c.helperRecoveryKey()), head, "old")),
		refuse(c.moveRow("sign-move-publish-refuse-key-list-not-the-policys", policy, c.keyList(droppedRead, policy.Msg), c.encodeHead(head), "old")),
		refuse(row("sign-move-publish-refuse-helper-key-in-head", c.moveOnto(inHead, wrongLaptop), inHead, "old")),
		refuse(row("sign-move-publish-refuse-policy-not-head-plus-helper-key", dropsOld, head, "old")),
		refuse(row("sign-move-publish-refuse-signer-not-old", next, head, "recovery")),
		refuse(row("sign-move-publish-refuse-head-not-previous", notPrevious, otherHead, "old")),
		refuse(row("sign-move-publish-refuse-head-other-tenant", ofTenant, tenantHead, "old")),
		refuse(row("sign-move-publish-refuse-head-not-version-below", atSameVersion, sameVersion, "old")),
	}
}
