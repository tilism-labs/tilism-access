package signer

import (
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// The errors of [SignRecord], which a caller tells apart with [errors.Is]. A helper's own words are in each error, and
// the record's bytes are in none of them.
var (
	// ErrRecordUnsupported is a signer that cannot show the owner what a retire ends, and nothing was signed or shown.
	// The caller then signs the record with `sign --message-stdin` and describes it itself.
	ErrRecordUnsupported = errors.New("signer: the signer does not sign a record through sign-record")
	// ErrRecordFraming is a helper that answered `bad sign-record framing`, before any prompt, so nothing was signed. The
	// caller stops and signs nothing on its own.
	ErrRecordFraming = errors.New("signer: the helper could not read this record")
	// ErrRecordRefused is a helper that answered `refusing to sign this record`. Nothing was signed, and the caller
	// stops and shows the reason.
	ErrRecordRefused = errors.New("signer: the helper refused to sign this record")
	// ErrUnconfirmedBaseline is a helper that holds a recovery or move baseline that no follow has matched to the
	// chain. Nothing was signed, and the caller calls `follow` with no entries and tries again.
	ErrUnconfirmedBaseline = errors.New("signer: the helper holds a baseline that the chain has not confirmed")
)

const (
	recordCmd     = "sign-record"
	recordFraming = "bad sign-record framing"
	recordRefused = "refusing to sign this record"
	unconfirmed   = "refusing to sign: unconfirmed baseline"
	// maxNamedRecords and maxNamedBytes are the most that `sign-record` takes of the records that a retire names, the
	// helper's floor. bundle.PackRetires groups by the same two numbers.
	maxNamedRecords = 256
	maxNamedBytes   = 16_777_216
)

// SignRecord has the helper sign the owner revocation record under 1 approval; named are the records its `retire` names,
// once each in the order of first naming, at most 256 records and 16,777,216 bytes, or [ErrShape]. None of
// [ErrRecordUnsupported], [ErrRecordFraming], [ErrRecordRefused] and [ErrUnconfirmedBaseline] is a reason to sign the record
// on its own.
func SignRecord(s ssh.Signer, record Document, named [][]byte) (*ssh.Signature, error) {
	if err := checkRecord(record, named); err != nil {
		return nil, err
	}
	e, err := execOf(s, ErrRecordUnsupported, "signs a record")
	if err != nil {
		return nil, err
	}
	out, err := e.output(frameChunks(recordChunks(record, named)), recordCmd)
	switch helperAnswer(err, unknownCommand, recordFraming, recordRefused, unconfirmed) {
	case unknownCommand:
		return nil, fmt.Errorf("%w: %w", ErrRecordUnsupported, err)
	case recordFraming:
		return nil, fmt.Errorf("%w: %w", ErrRecordFraming, err)
	case recordRefused:
		return nil, fmt.Errorf("%w: %w", ErrRecordRefused, err)
	case unconfirmed:
		return nil, fmt.Errorf("%w: %w", ErrUnconfirmedBaseline, err)
	}
	if err != nil {
		return nil, err
	}
	sigs, err := parseSignatures(out, 1)
	if err != nil {
		return nil, err
	}
	return sigs[0], nil
}

func recordChunks(record Document, named [][]byte) [][]byte {
	return append([][]byte{record.Data, record.Msg}, named...)
}

// checkRecord is every refusal of [SignRecord] that comes before a helper is reached.
func checkRecord(record Document, named [][]byte) error {
	if err := checkDocument("the record", record, bundle.NamespaceRevokeOwner); err != nil {
		return err
	}
	draft, err := bundle.ParseDraft(bundle.KindRevokeOwner, record.Msg)
	if err != nil {
		return fmt.Errorf("%w: the record: %w", ErrShape, err)
	}
	rev, _ := draft.DraftRevocation()
	if len(named) > maxNamedRecords {
		return fmt.Errorf("%w: %d named records, and a helper takes %d", ErrShape, len(named), maxNamedRecords)
	}
	total := 0
	for _, n := range named {
		total += len(n)
	}
	if total > maxNamedBytes {
		return fmt.Errorf("%w: %d bytes of named records, and a helper takes %d", ErrShape, total, maxNamedBytes)
	}
	want := firstNamings(rev.Retire)
	if len(want) != len(named) {
		return fmt.Errorf("%w: the record retires %d records, and %d are named", ErrShape, len(want), len(named))
	}
	for i, id := range want {
		if bundle.RecordID(named[i]) != id {
			return fmt.Errorf("%w: named record %d is not the record that the retire names at its place", ErrShape, i)
		}
	}
	return nil
}

// NamedRecords are the documents of entries that the retires of the owner record msg name, each once in the order of first
// naming, as [SignRecord] takes them. A retire whose record is missing names nothing, so [SignRecord] refuses with
// [ErrShape] and a record is never signed past a target that its request left out.
func NamedRecords(msg []byte, entries []Entry) [][]byte {
	draft, err := bundle.ParseDraft(bundle.KindRevokeOwner, msg)
	if err != nil {
		return nil
	}
	rev, _ := draft.DraftRevocation()
	byID := make(map[string][]byte, len(entries))
	for _, e := range entries {
		byID[bundle.RecordID(e.Doc)] = e.Doc
	}
	var named [][]byte
	for _, id := range firstNamings(rev.Retire) {
		if doc, ok := byID[id]; ok {
			named = append(named, doc)
		}
	}
	return named
}

// firstNamings is the IDs of retire, each once, in the order that it first names them, which is the order of the named
// records in the request.
func firstNamings(retire bundle.List[string]) []string {
	var ids []string
	seen := map[string]bool{}
	for _, id := range retire.All() {
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	return ids
}
