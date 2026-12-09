package main

import (
	"fmt"
	"slices"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const (
	callRecord          = "sign-record"
	answerRecordFraming = "bad sign-record framing"
	answerRecord        = "refusing to sign this record"
	// maxNamedRecords is the most named records that a helper must accept.
	maxNamedRecords = 256
	// recordStdinLimit is the most stdin that the helper reads a request from: the preimage chunk, the record chunk and
	// 256 named chunks, each at the 64 KiB cap of a record with its 4-byte length. A request past this is past what any
	// helper must read.
	recordStdinLimit = (4 + 114) + (4 + 64<<10) + maxNamedRecords*(4+64<<10)
)

func (c *carryKit) agentRecord(tenant, scope, key string) []byte {
	_, raw, err := bundle.NewRevocationDraft(bundle.KindRevokeAgent, bundle.Revocation{
		Tenant: tenant, Role: "agent", Scope: scope, TS: carryRecordTS, Add: bundle.NewList(bundle.Target{Key: c.line(key)}),
	})
	c.keep(err)
	return raw
}

func (c *carryKit) ownerRecord(scope string, add []bundle.Target, named ...[]byte) []byte {
	ids := make([]string, len(named))
	for i, n := range named {
		ids[i] = bundle.RecordID(n)
	}
	_, raw, err := bundle.NewRevocationDraft(bundle.KindRevokeOwner, ownerPair(scope, add, ids))
	c.keep(err)
	return raw
}

func (c *carryKit) encodeHead(head policydoc.Doc) []byte {
	raw, err := policydoc.Encode(&head)
	c.keep(err)
	return raw
}

func recordRow(id string, baseline, preimage, record []byte, named ...[]byte) signerRow {
	stdin := frame(slices.Concat([][]byte{preimage, record}, named)...)
	return accepted(id, []string{callRecord}, stdin, baseline)
}

func (c *carryKit) recordRows() []signerRow {
	baseline := c.encodeHead(c.policy(1, "", []string{"laptop", "phone"}, 1, "narrowing-old", carryServers))
	owner := func(record []byte) []byte { return sshsig.Preimage(bundle.NamespaceRevokeOwner, record) }
	row := func(id string, record []byte, named ...[]byte) signerRow {
		return recordRow(id, baseline, owner(record), record, named...)
	}
	// Go's check before the helper runs refuses every framing row and every row whose named records are not those of
	// the retire, and it reads no named record, so the rows of what a named record says are the helper's alone.
	framing := func(r signerRow) signerRow {
		r = refusedAs(r, answerRecordFraming)
		r.reason = reasonShape
		return r
	}
	shape := func(r signerRow) signerRow {
		r = refusedAs(r, answerRecord)
		r.reason = reasonShape
		return r
	}
	refuse := func(r signerRow) signerRow { return refusedAs(r, answerRecord) }

	a := c.agentRecord(signerTenant, "tenant", "record-stolen-a")
	b := c.agentRecord(signerTenant, "tenant", "record-stolen-b")
	retiresA, retiresAB := c.ownerRecord("tenant", nil, a), c.ownerRecord("tenant", nil, a, b)

	// over is 1 named chunk that takes the request 1 byte past the limit, so that it also holds more than the 16,777,216
	// bytes of named records that Go sends.
	over := make([]byte, recordStdinLimit+1-len(frame(owner(retiresA), retiresA))-4)
	// many are 257 agent records, 1 more than a request may name, and the first 256 are the row at the limit.
	many := make([][]byte, maxNamedRecords+1)
	for i := range many {
		many[i] = c.agentRecord(signerTenant, "tenant", fmt.Sprintf("record-stolen-%d", i))
	}
	atLimit := many[:maxNamedRecords]

	ofOtherTenant := c.agentRecord(otherTenant, "tenant", "record-stolen-other-tenant")
	addBeside := c.ownerRecord("tenant", []bundle.Target{{Key: c.line("record-stolen-added")}}, a)

	scoped := func(id, scope, targetScope string) signerRow {
		target := c.agentRecord(signerTenant, targetScope, "record-stolen-scoped")
		return row(id, c.ownerRecord(scope, nil, target), target)
	}

	return []signerRow{
		framing(row("sign-record-refuse-request-over-size-limit", retiresA, over)),
		framing(row("sign-record-refuse-259-chunks", c.ownerRecord("tenant", nil, many...), many...)),
		framing(recordRow("sign-record-refuse-preimage-of-another-message", baseline, owner(retiresAB), retiresA, a)),
		framing(recordRow("sign-record-refuse-preimage-namespace", baseline,
			sshsig.Preimage(bundle.NamespaceRevokeAgent, retiresA), retiresA, a)),

		refuse(row("sign-record-refuse-add-beside-retire", addBeside, a)),
		refuse(row("sign-record-refuse-retire-names-other-tenant-record", c.ownerRecord("tenant", nil, ofOtherTenant), ofOtherTenant)),
		refuse(row("sign-record-refuse-retire-names-record-that-retires", c.ownerRecord("tenant", nil, retiresA), retiresA)),
		shape(row("sign-record-refuse-named-record-missing", retiresAB, a)),
		shape(row("sign-record-refuse-named-record-extra", retiresA, a, b)),
		shape(row("sign-record-refuse-named-records-out-of-order", retiresAB, b, a)),
		shape(row("sign-record-refuse-named-record-wrong-hash", retiresA, b)),

		scoped("sign-record-accept-tenant-record-ends-tenant-target-everywhere", "tenant", "tenant"),
		scoped("sign-record-accept-tenant-record-ends-server-target-on-its-server", "tenant", "server:db1"),
		scoped("sign-record-accept-server-record-ends-tenant-target-on-its-server", "server:web1", "tenant"),
		scoped("sign-record-accept-server-record-ends-same-server-target", "server:web1", "server:web1"),
		scoped("sign-record-accept-server-record-ends-other-server-target-nowhere", "server:web1", "server:db1"),

		row("sign-record-accept-256-named-records", c.ownerRecord("tenant", nil, atLimit...), atLimit...),
	}
}
