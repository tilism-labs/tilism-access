package publish

import (
	"strings"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

type capRecord struct {
	kind    bundle.Kind
	signers int
	adds    bool
}

// readCapRecord reads the facts of entry from its own bytes. The kind is the one that the first signature's namespace
// selects, as the coordination service reads it.
func readCapRecord(entry *commonv1.Entry) capRecord {
	sigs := entry.GetSigs()
	rec := capRecord{signers: len(sigs)}
	if len(sigs) == 0 {
		return rec
	}
	namespace, err := sshsig.Namespace(sigs[0])
	if err != nil {
		return rec
	}
	var kind bundle.Kind
	switch namespace {
	case bundle.NamespaceRevokeOwner:
		kind = bundle.KindRevokeOwner
	case bundle.NamespaceRevokeAgent:
		kind = bundle.KindRevokeAgent
	default:
		return rec
	}
	draft, err := bundle.ParseDraft(kind, entry.GetObject())
	if err != nil {
		return rec
	}
	rev, _ := draft.DraftRevocation()
	rec.kind, rec.adds = kind, rev.Add.Len() > 0
	return rec
}

// capLimits names the limits that may be full when the coordination service refuses entry with Cap, and what frees them. No
// number is named, because the caps are the coordinator's to change.
func capLimits(entry *commonv1.Entry, adminThreshold uint64) string {
	rec := readCapRecord(entry)
	meets := adminThreshold > 0 && uint64(rec.signers) >= adminThreshold //nolint:gosec // G115: a count of signatures is not negative
	var full []string
	switch {
	case rec.kind == bundle.KindRevokeAgent:
		full = append(full, "the room for agent records")
	case rec.kind != bundle.KindRevokeOwner:
		full = append(full, "the room for this record's role")
	case adminThreshold == 0:
		full = append(full, "the room for owner records, which is the one for records that meet admin_threshold or the one for records that don't")
	case meets:
		full = append(full, "the room for owner records that meet admin_threshold")
	default:
		full = append(full, "the room for owner records that don't meet admin_threshold")
	}
	// The coordinator gives a share only to the agent and delegated roles, and counts a record that 2 or more keys signed in no
	// key's share.
	if rec.kind != bundle.KindRevokeOwner && rec.signers == 1 {
		full = append(full, "the share of that room for the key that signed the record")
	}
	outsideTotal := rec.kind == bundle.KindRevokeAgent || (rec.kind == bundle.KindRevokeOwner && (meets || !rec.adds))
	if !outsideTotal {
		full = append(full, "the total of records on the server")
	}
	return "Tilism Access can't see which limit is full. On a server that the record is for, " + joinAnd(full) +
		" may be full, and each is freed by a record that counts there and is spent, or that an owner's retire ends."
}

// capWords is [capLimits] for entry when v is a refusal with Cap, and "" for any other verdict.
func (v recordVerdict) capWords(entry *commonv1.Entry, adminThreshold uint64) string {
	if !v.refused || v.refusal != ownerv1.Refusal_REFUSAL_CAP {
		return ""
	}
	return capLimits(entry, adminThreshold)
}

func joinAnd(items []string) string {
	last := len(items) - 1
	if last == 0 {
		return items[0]
	}
	return strings.Join(items[:last], ", ") + " and " + items[last]
}
