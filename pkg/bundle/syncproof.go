package bundle

import (
	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
)

// SyncProof is the document that the coordinator signs in the namespace tlmaccess-sync to tell a host that nothing is
// newer than its head. The decoder holds each field to its grammar only, and the comparisons with the host's state,
// such as Aud and Nonce, are apply's.
type SyncProof struct {
	// Aud is written as pkg/readauth's Audience writes it. It is compared byte for byte with the host's own, so this
	// package neither parses it nor imports readauth.
	Aud         string `bundle:"aud"`
	HeadHash    string `bundle:"head_hash"`
	HeadVersion uint64 `bundle:"head_version"`
	Host        string `bundle:"host"`
	Nonce       string `bundle:"nonce"`
	Records     string `bundle:"records"`
	TS          uint64 `bundle:"ts"`
}

func decodeSyncProof(raw []byte) (*SyncProof, int, error) {
	p := new(SyncProof)
	charged, err := canon.Decode(raw, limitsFor(KindSync), p)
	if err == nil {
		err = validateSyncProof(p)
	}
	if err != nil {
		return nil, charged, err
	}
	return p, charged, nil
}

// validateSyncProof holds a decoded proof to every rule of the format that reads the proof alone. The decoder's cap on
// a string is what holds Aud to 224 bytes.
func validateSyncProof(p *SyncProof) error {
	switch {
	case p.Aud == "":
		return refuse(ErrInvalid, "aud is empty")
	case !names.ValidPreviousHash(p.HeadHash):
		return refuse(ErrInvalid, "head_hash %s is not sha256: and 64 hex digits", quote([]byte(p.HeadHash)))
	case p.HeadVersion == 0:
		return refuse(ErrInvalid, "head_version is 0")
	case !ValidServer(p.Host):
		return refuse(ErrName, "host %s", quote([]byte(p.Host)))
	case !names.ValidHex32(p.Nonce):
		return refuse(ErrInvalid, "nonce %s is not 64 hex digits", quote([]byte(p.Nonce)))
	case !names.ValidPreviousHash(p.Records):
		return refuse(ErrInvalid, "records %s is not sha256: and 64 hex digits", quote([]byte(p.Records)))
	}
	return nil
}

// NewSyncProofDraft returns the canonical bytes of p, which the coordinator signs in [NamespaceSync], and the draft that
// [ParseDraft] reads from them. It holds p to the rules of [Parse], so a proof that it returns is one that Parse accepts
// once it is signed.
func NewSyncProofDraft(p SyncProof) (Draft, []byte, error) { return newDraft(KindSync, &p) }

// SyncProof is the sync proof, and false for another kind. It panics on the zero Parsed.
func (p Parsed) SyncProof() (SyncProof, bool) {
	_ = p.signer.Namespace()
	if p.syncProof == nil {
		return SyncProof{}, false
	}
	return *p.syncProof, true
}
