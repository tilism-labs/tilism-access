package agentdoc

import (
	"bytes"
	"context"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// NamespaceJoinRequest is the SSHSIG namespace of a join request, in which the request's own key signs it.
const NamespaceJoinRequest = "tlmaccess-join-request"

const MaxJoinRequest = 2048

const joinRequestValues = 12

var joinRequestDoc = docKind(NamespaceJoinRequest, MaxJoinRequest)

// JoinRequest is what a new owner device that joins by sign-in sends with CreateJoinRequest. Its signature shows only
// that the sender holds Key, so nothing in it is trusted until the codes match, and nothing may rely on Kind, the
// device's own report.
type JoinRequest struct {
	// Commit is the commitment over the new device's N, with Key and Head as its extra.
	Commit string `bundle:"commit"`
	// Head is the hash of the policy head that the new device holds, in the sha256:<hex> spelling.
	Head string `bundle:"head"`
	// Key is the key line of the new device's admin key, which signs the request.
	Key string `bundle:"key"`
	// Kind is how the new device says that it holds Key, 1 of [policydoc.AdminKinds] other than [policydoc.KindRecovery].
	Kind  string `bundle:"kind"`
	Label string `bundle:"label"`
	// ReadKey is the key line of the new device's read key, ssh-ed25519 or ecdsa-sha2-nistp256 with no comment.
	ReadKey string `bundle:"read_key"`
	// RequestID is the 16 random bytes that name the run, as 32 lower-case hex digits.
	RequestID string `bundle:"request_id"`
	SealKey   string `bundle:"seal_key"`
	Tenant    string `bundle:"tenant"`
	TS        uint64 `bundle:"ts"`
	Version   uint64 `bundle:"version"`
}

// DecodeJoinRequest decodes raw as a join request and holds each field to its rule. It reads bytes that nobody has
// checked, so a reader of another device's request calls [VerifyJoinRequest] instead.
func DecodeJoinRequest(raw []byte) (JoinRequest, error) {
	return canon.DecodeChecked(raw, limits(MaxJoinRequest, names.MaxKeyLine, joinRequestValues), JoinRequest.validate)
}

func (r JoinRequest) validate() error {
	if err := validateIDs(r.Tenant, "request_id", r.RequestID); err != nil {
		return err
	}
	switch {
	case !names.ValidAccount(r.Label):
		return refuse(bundle.ErrName, "label %s", quote(r.Label))
	case !names.ValidHex32(r.Commit):
		return invalid("commit %s is not 64 lower-case hex digits", quote(r.Commit))
	case r.Version == 0:
		return invalid("version 0, and a head's version is from 1")
	}
	if _, err := policydoc.ParseHash(r.Head); err != nil {
		return invalid("the head: %v", err)
	}
	if err := checkDeviceKeys(r.Kind, r.Key, r.ReadKey); err != nil {
		return err
	}
	_, err := names.SealKey(r.SealKey)
	return err
}

// PublicKey parses the admin key, which signs the request. It fails only for a request that [DecodeJoinRequest] did not
// produce, and the error wraps [bundle.ErrKey].
func (r JoinRequest) PublicKey() (ssh.PublicKey, error) { return names.KeyLine(r.Key) }

// CheckReveal holds nonce, the new device's reveal N, to the request's commit. A nonce that is not [NonceSize] bytes, or
// that misses the commit, is [ErrCommit].
func (r JoinRequest) CheckReveal(nonce []byte) error {
	if len(nonce) != NonceSize {
		return refuse(ErrCommit, "the reveal is %d bytes, and a nonce is %d", len(nonce), NonceSize)
	}
	key, err := r.PublicKey()
	if err != nil {
		return err
	}
	extra, err := JoinCommitExtra(key, r.Head)
	if err != nil {
		return err
	}
	got, err := Commitment(FlowDeviceSignin, r.Tenant, r.RequestID, nonce, extra)
	if err != nil {
		return err
	}
	if got != r.Commit {
		return refuse(ErrCommit, "the reveal does not meet the join request's commitment")
	}
	return nil
}

// VerifyJoinRequest checks payload's size, then its fields by [DecodeJoinRequest], then sig by the request's own key in
// [NamespaceJoinRequest], and last that its tenant is tenant, refusing another with [bundle.ErrScope]. No field is
// trusted before the signature: the request returned is decoded from the bytes that the signature covers.
func VerifyJoinRequest(ctx context.Context, v sigdoc.Verifier, payload, sig []byte, tenant string) (JoinRequest, error) {
	// The caller keeps payload, so the copy is the 1 set of bytes that the key is read from and the signature covers.
	raw := bytes.Clone(payload)
	unverified, err := DecodeJoinRequest(raw)
	if err != nil {
		return JoinRequest{}, err
	}
	key, err := unverified.PublicKey()
	if err != nil {
		return JoinRequest{}, err
	}
	r, _, err := sigdoc.Verify(ctx, v, []ssh.PublicKey{key}, 1, joinRequestDoc, raw, [][]byte{sig}, DecodeJoinRequest)
	if err != nil {
		return JoinRequest{}, err
	}
	if r.Tenant != tenant {
		return JoinRequest{}, refuse(bundle.ErrScope, "the join request is for tenant %s", quote(r.Tenant))
	}
	return r, nil
}
