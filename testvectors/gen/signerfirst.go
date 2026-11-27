package main

import (
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/testvectors"
)

const (
	callFirst = "sign-first-publish"
)

func (k *signerKit) heldRows(first signer.Publish, v1 policydoc.Doc) []signerRow {
	held := func(r signerRow, tenants ...string) signerRow {
		r.held = tenants
		return r
	}
	refuseFirst := func(id string, stdin []byte) signerRow {
		return refused(id, []string{callFirst}, stdin, nil, "", answerFirst)
	}
	// previous is the grants document that the first publish compiles for the server, with a previous and no other
	// change, as one that follows the document of an existing account.
	previous := k.grants(v1)
	previous.Previous = policydoc.Hash(k.bundle(k.grants(v1)).Msg)
	withPrevious := variant(first, func(p *signer.Publish) {
		p.Bundles = []signer.Document{k.bundle(previous)}
		p.HostKeys = []signer.Document{k.hostKey(signerTenant)}
	})
	return []signerRow{
		held(refuseFirst("sign-first-publish-refuse-held-tenant-anchor-lapsed", first.Stdin()), signerTenant),
		held(refuseFirst("sign-first-publish-refuse-held-tenant-forgot-recovery", first.Stdin()), otherTenant, signerTenant),
		held(accepted("sign-first-publish-accept-own-version-1-forgot", []string{callFirst}, first.Stdin(), nil), otherTenant),
		refuseFirst("sign-first-publish-refuse-bundle-has-previous", withPrevious.Stdin()),
		held(refused("sign-message-refuse-held-tenant-version-1", []string{"sign", "--message-stdin"},
			signer.MessageStdin(first.Policy.Data, first.Policy.Msg), nil, "", testvectors.AnswerOther), signerTenant),
	}
}
