package join

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const signinJoinName = "sign-in join record"

// The ends of a sign-in join that its record keeps, in the words of the stops that print them. No rerun changes an end.
const (
	SigninEndSecondAnswer = "second-answer"
	SigninEndRunEnded     = "run-ended"
	SigninEndJoined       = "joined"
	SigninEndOffChain     = "off-chain"
	SigninEndRefused      = "refused"
)

var signinEnds = []string{"", SigninEndSecondAnswer, SigninEndRunEnded, SigninEndJoined, SigninEndOffChain, SigninEndRefused}

// maxSigninJoinFile caps the read and the write of the sign-in join's record: the request, its signature and the key list's
// in base64, and 4 KiB for the other fields.
var maxSigninJoinFile = base64.StdEncoding.EncodedLen(agentdoc.MaxJoinRequest) + 2*base64.StdEncoding.EncodedLen(commonv1.MaxSigBytes) + 4<<10

// SigninJoinRecord is what `init --join-signin --finish --confirm-tenant T --json` keeps of the new device's join request, so
// that a later run reads its answer, reveals N once and computes its code from the run's own view. N is this device's secret
// until it reveals it, and the later fields are written in the order of the steps, each empty until its step.
type SigninJoinRecord struct {
	V               int    `json:"v"`
	Tenant          string `json:"tenant"`
	URL             string `json:"url"`
	Pin             string `json:"pin"`
	RequestID       string `json:"request_id"`
	Label           string `json:"label"`
	TS              uint64 `json:"ts"`
	HeadHash        string `json:"head_hash"`
	Request         []byte `json:"request"`
	Sig             []byte `json:"sig"`
	N               []byte `json:"n"`
	E               []byte `json:"e"`
	Revealed        bool   `json:"revealed"`
	SignerReadsNone bool   `json:"signer_reads_none"`
	Matched         bool   `json:"matched"`
	KeyListSig      []byte `json:"keylist_sig"`
	Ended           string `json:"end"`
}

// View is the run's own view of the record's request, from the bytes that this device signed and the E that it took, so that
// no field that the coordination service serves enters a code.
func (r SigninJoinRecord) View() (SigninView, error) {
	req, err := agentdoc.DecodeJoinRequest(r.Request)
	if err != nil {
		return SigninView{}, err
	}
	key, err := names.KeyLine(req.Key)
	switch {
	case err != nil:
		return SigninView{}, err
	case r.E == nil:
		return SigninView{}, errors.New("join: the sign-in join holds no answer yet, so it has no code")
	}
	return SigninView{Tenant: r.Tenant, RequestID: r.RequestID, Key: key, N: r.N, E: r.E, Head: r.HeadHash}, nil
}

// Anchor is the head that the record's request committed to, with the tenant. It is the coordination service's word until
// the owner's confirmation matches, so only a run whose record is Matched follows from it.
func (r SigninJoinRecord) Anchor() (Anchor, error) {
	req, err := agentdoc.DecodeJoinRequest(r.Request)
	if err != nil {
		return Anchor{}, err
	}
	return Anchor{Version: req.Version, Hash: req.Head, Tenant: r.Tenant}, nil
}

// NewSigninJoin draws N and a request_id from rnd and makes the join request of the device that holds k. The request is read
// back with [agentdoc.DecodeJoinRequest], so that bytes that the coordination service would refuse are never signed; the
// caller adds the signature.
func NewSigninJoin(k DeviceKeys, label, tenant string, version uint64, head string, now time.Time, rnd io.Reader) (SigninJoinRecord, error) {
	if k.Key == nil || k.ReadKey == nil {
		return SigninJoinRecord{}, errors.New("the join request needs the device's admin key and read key")
	}
	if sshsig.SecretID(k.Key) == sshsig.SecretID(k.ReadKey) {
		return SigninJoinRecord{}, ErrDeviceKeysAreOneKey
	}
	var id [16]byte
	n := make([]byte, agentdoc.NonceSize)
	if _, err := io.ReadFull(rnd, id[:]); err != nil {
		return SigninJoinRecord{}, fmt.Errorf("join: the random source: %w", err)
	}
	if _, err := io.ReadFull(rnd, n); err != nil {
		return SigninJoinRecord{}, fmt.Errorf("join: the random source: %w", err)
	}
	requestID := hex.EncodeToString(id[:])
	extra, err := agentdoc.JoinCommitExtra(k.Key, head)
	if err != nil {
		return SigninJoinRecord{}, err
	}
	commit, err := agentdoc.Commitment(agentdoc.FlowDeviceSignin, tenant, requestID, n, extra)
	if err != nil {
		return SigninJoinRecord{}, err
	}
	ts := uint64(now.Unix()) //nolint:gosec // G115: a clock before 1970 makes a ts that DecodeJoinRequest's window refuses at the approver
	doc, err := canon.Encode(agentdoc.JoinRequest{
		Commit: commit, Head: head, Key: authorizedLine(k.Key), Kind: k.Kind, Label: label, ReadKey: authorizedLine(k.ReadKey),
		RequestID: requestID, SealKey: k.SealKey, Tenant: tenant, TS: ts, Version: version,
	})
	if err != nil {
		return SigninJoinRecord{}, err
	}
	if _, err := agentdoc.DecodeJoinRequest(doc); err != nil {
		return SigninJoinRecord{}, err
	}
	return SigninJoinRecord{Tenant: tenant, RequestID: requestID, Label: label, TS: ts, HeadHash: head, Request: doc, N: n}, nil
}

func (r SigninJoinRecord) End() time.Time { return r.signed().Add(SigninLife) }

// ConfirmEnd is the end of the confirmation's window by this device's clock, its `ts` plus [ConfirmWindow], until which a
// signer that keeps a baseline may read the confirmation.
func (r SigninJoinRecord) ConfirmEnd() time.Time { return r.signed().Add(ConfirmWindow) }

func (r SigninJoinRecord) signed() time.Time {
	return time.Unix(int64(r.TS), 0) //nolint:gosec // G115: check holds ts to the request's 2^53-1
}

// ReadSigninJoin returns the sign-in join's record in the owner state directory owner, and false when there is none. It
// refuses a record whose words are outside what [NewSigninJoin] writes, and no refusal repeats a byte of it.
func ReadSigninJoin(owner string) (SigninJoinRecord, bool, error) {
	path := signinJoinPath(owner)
	var rec SigninJoinRecord
	found, err := readRecord(signinJoinName, path, maxSigninJoinFile, &rec)
	if err == nil && found {
		err = rec.check(path)
	}
	if err != nil || !found {
		return SigninJoinRecord{}, false, err
	}
	return rec, true, nil
}

// WriteSigninJoin replaces the sign-in join's record in owner with rec, whose V it sets, in a whole write. A record that
// [SigninJoinRecord.check] refuses is not written.
func WriteSigninJoin(owner string, rec SigninJoinRecord) error {
	path := signinJoinPath(owner)
	if err := rec.check(path); err != nil {
		return err
	}
	rec.V = recordVersion
	return writeRecord(signinJoinName, path, maxSigninJoinFile, rec)
}

func signinJoinPath(owner string) string { return filepath.Join(owner, localstate.SigninJoinFile) }

// check holds the record at path to what [NewSigninJoin] writes, and is the 1 judge on read and on write. The request bytes
// must carry the record's own tenant, request_id and head, because the code is computed over the record's fields and the
// anchor is read from the bytes.
func (r SigninJoinRecord) check(path string) error {
	switch {
	case !names.ValidTenant(r.Tenant), ownerv1.CheckID(r.RequestID) != nil, !names.ValidAccount(r.Label),
		!names.ValidPreviousHash(r.HeadHash), len(r.N) != agentdoc.NonceSize, !r.requestIsOwn(),
		r.E != nil && len(r.E) != agentdoc.NonceSize, !slices.Contains(signinEnds, r.Ended):
		return fmt.Errorf("join: the %s %s is not one that tilism init --join-signin wrote. Move it away", signinJoinName, path)
	}
	return nil
}

// requestIsOwn reports whether the request's bytes decode and name the tenant, the request_id and the head that the record
// keeps beside them, so that the view and the anchor of 1 record never come from 2 requests.
func (r SigninJoinRecord) requestIsOwn() bool {
	req, err := agentdoc.DecodeJoinRequest(r.Request)
	return err == nil && req.Tenant == r.Tenant && req.RequestID == r.RequestID && req.Head == r.HeadHash
}
