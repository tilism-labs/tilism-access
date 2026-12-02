package ownerv1

import (
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/auditlog"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const (
	// MaxLimit is the largest page that ListHosts, ListActivity, ListLoginReports and ListAuditRows may ask for.
	MaxLimit = 1000
	// MaxPage is the most requests or invites in 1 page, and the largest limit of a list of them. AgentService's,
	// ApproverService's and HostSyncService's lists take it too.
	MaxPage = 100
	// MaxEventLen is the most that 1 activity event may count, by [EventLen]. A page stops before the event that would
	// pass [MaxActivityBatch], so an event at this limit always fits a page.
	MaxEventLen = 4096
	// MaxActivityBatch is the most that the events of 1 ListActivity answer count in all. It is the rule of a Fetch
	// records answer, so the coordinator pages both the same way.
	MaxActivityBatch = commonv1.MaxRecordBatch
	// MaxReportPage is the most that the reports of 1 ListLoginReports answer count in all, by [ReportLen]. It is 3/4 of
	// the default response cap, so the cursor and the envelope fit beside a full page, and over the largest report,
	// 617,264, so a page always holds a report.
	MaxReportPage = 768 << 10
	// MaxAuditPage is the most that the rows of 1 ListAuditRows answer count in all, by [AuditRowLen]. It is 3/4 of the
	// default response cap, so the head and the envelope fit beside a full page, and it is over the largest row that
	// [AuditRowLen] counts, 174,828, so a page always holds a row.
	MaxAuditPage = 768 << 10
	// MaxNarrowEntries is the most entries in 1 Narrow request, which is the most that a narrowing record holds and the cap
	// of the add field of bundle.Revocation.
	MaxNarrowEntries = 1000
	// MaxCert is the most bytes in 1 certificate that this schema carries, which is over an OpenSSH user certificate
	// with a 200-byte forced command.
	MaxCert = 4 << 10
	// MaxRequestDoc is the most bytes in 1 request document. It is the format's own cap, so a stored document over it is
	// one that no reader accepts.
	MaxRequestDoc = agentdoc.MaxRequest
	// MaxApnsToken is the most bytes in 1 APNs device token. Apple fixes no length, so the cap leaves room above the 100
	// bytes of its retired binary interface and still bounds what a coordinator stores.
	MaxApnsToken = 256

	maxCursor = 128
	maxKinds  = 16
	// maxNote is the longest denied_note, the same 500 bytes as the reason of a request.
	maxNote = 500
	// maxJoinedFrom is the longest joined_from, over an IPv6 address with a zone and a port.
	maxJoinedFrom = 64
	// joinSignatures is the invite key's signature and the agent key's, both over the same bytes.
	joinSignatures = 2

	// The invite is at most 4,096 bytes and the join 2,048. The invite grows with its commits.
	maxInviteDoc = agentdoc.MaxInvite
	maxJoinDoc   = 2 << 10
	// maxReveals is the most reveals of 1 invite, because each is a device's and a policy holds 16 read keys.
	maxReveals = agentdoc.MaxSealRecipients
	// maxSeal is the format's own cap of an invite's seal, so a stored seal over it is one that no opener accepts.
	maxSeal = agentdoc.MaxSeal

	// These limits copy caps of the format packages, which this package does not import so that the wire package stays
	// free of the verifiers.

	// maxSyncKeys mirrors the max= of the sync_keys field of policydoc.Doc.
	maxSyncKeys = 4
	// maxNarrowString mirrors bundle.MaxString, the string cap of a revocation record.
	maxNarrowString = 8 << 10
	// maxPolicyObject mirrors policydoc.MaxDocument, the object cap of a policy document.
	maxPolicyObject = commonv1.MaxGrantsObject
	// maxKeyDoc mirrors hostreport.MaxKeyDoc, the payload cap of a host key document.
	maxKeyDoc = 2 << 10
	// maxKeyList mirrors policydoc.MaxKeyList, the object cap of a key list.
	maxKeyList = 72 << 10
	// maxHandleDoc mirrors policydoc.MaxHandleDoc, the payload cap of a key handle document.
	maxHandleDoc = 12 << 10
	// maxAdminKeys mirrors the max= of the admin_keys field of policydoc.Doc, because ListKeyLists gives 1 list for each
	// admin key and ListChanges lists at most 1 candidate policy for each.
	maxAdminKeys = 16
	// maxThreshold mirrors bundle.MaxThreshold, the most that a policy's admin_threshold may be.
	maxThreshold = 15
	// maxRecoveryKeys mirrors bundle.MaxRecoveryKeys, the most recovery keys that a policy may hold.
	maxRecoveryKeys = 4
	// maxAnchorReadKeys mirrors the 4 of policydoc.CheckAnchorReadKeys, the most read keys that an anchor may hold.
	maxAnchorReadKeys = 4

	// codeBytes is the size of a sign-up code before its base64, which is 43 characters.
	codeBytes   = 32
	minVerifier = 43
	maxVerifier = 128

	hostJoinSidBytes    = 16
	hostJoinPointBytes  = 32 // Ya and Yb
	hostJoinSecretBytes = 32 // the poll secret and its SHA-256
	hostJoinTagBytes    = 64 // Ta and Tb
	hostJoinHandleChars = 4
	maxHostJoinOffer    = 8 << 10
	maxHostJoinAnswer   = 80 << 10

	// ownerChangeIDPrefix starts the id of an owner change, which tells it from the id of an agent's request.
	ownerChangeIDPrefix = "o-"
	maxOwnerChangeOn    = 16
)

// EventLen is an upper bound on the JSON encoding of e, which the coordinator pages ListActivity by and a client refuses
// a page past. Each string counts twice its length because a quote or a backslash takes 2 bytes, and Validate holds
// every string to printable ASCII, so no other character expands.
func EventLen(e *ActivityEvent) int {
	n := 128 + 2*(len(e.GetActor())+len(e.GetSubject())+len(e.GetDetail()))
	if len(e.GetClear()) == 0 {
		return n
	}
	n += clearOverhead
	for name, value := range e.GetClear() {
		n += memberOverhead + 2*(len(name)+len(value))
	}
	return n
}

// ReportLen is an upper bound on the JSON encoding of r, which the coordinator pages ListLoginReports by and a client
// refuses a page past.
func ReportLen(r *StoredReport) int {
	return 128 + commonv1.Base64Len(len(r.GetReport().GetPayload())) + commonv1.Base64Len(len(r.GetReport().GetSig()))
}

func (x *PublishPolicyRequest) Validate() error {
	if err := commonv1.ValidateEntry(x.GetPolicy(), maxPolicyObject); err != nil {
		return err
	}
	if err := commonv1.ValidateEntry(x.GetKeylist(), maxKeyList); err != nil {
		return fmt.Errorf("keylist: %w", err)
	}
	return nil
}

func (x *PublishPolicyResponse) Validate() error {
	if err := CheckUpload(x.GetVerdict(), x.Refusal, "version", x.Version != nil); err != nil {
		return err
	}
	if x.GetKeylistRefused() && x.GetVerdict() != UploadVerdict_UPLOAD_VERDICT_REFUSED {
		return errors.New("keylist_refused is set only on a refusal")
	}
	if x.Version == nil {
		return nil
	}
	return CheckTime("version", x.GetVersion())
}

// Validate refuses a version that is present and not from 1 to 2^53-1, a hash that is present and not sha256: and 64
// lowercase hex characters, and a request that sends both.
func (x *GetPolicyRequest) Validate() error {
	if err := CheckHash("hash", x.Hash); err != nil {
		return err
	}
	if x.Version != nil && x.Hash != nil {
		return errors.New("version and hash are both set, and a hash names 1 document")
	}
	if x.Version == nil {
		return nil
	}
	return CheckTime("version", x.GetVersion())
}

func (x *GetPolicyResponse) Validate() error {
	return commonv1.ValidateEntry(x.GetPolicy(), maxPolicyObject)
}

func (x *PublishGrantsRequest) Validate() error {
	return commonv1.ValidateEntry(x.GetGrants(), commonv1.MaxGrantsObject)
}

func (x *PublishGrantsResponse) Validate() error {
	if err := CheckUpload(x.GetVerdict(), x.Refusal, "hash", x.Hash != nil); err != nil {
		return err
	}
	return CheckHash("hash", x.Hash)
}

func (x *GetGrantsRequest) Validate() error {
	if !names.ValidHost(x.GetServer()) {
		return errors.New("server is not a host name")
	}
	if err := CheckHash("hash", x.Hash); err != nil {
		return err
	}
	if err := CheckHash("if_not", x.IfNot); err != nil {
		return err
	}
	if x.Hash != nil && x.IfNot != nil {
		return errors.New("hash and if_not are both set, and if_not is for the head")
	}
	return nil
}

// Validate accepts an answer with no grants document, which is what a request with if_not gets for a current head. A
// caller that sent no if_not has to refuse that itself, because only it knows.
func (x *GetGrantsResponse) Validate() error {
	if x.Grants == nil {
		return nil
	}
	return commonv1.ValidateEntry(x.GetGrants(), commonv1.MaxGrantsObject)
}

func (x *OwnerServicePostRecordsRequest) Validate() error {
	if err := CheckCount("records", len(x.GetEntries()), commonv1.MaxPostRecords); err != nil {
		return err
	}
	return commonv1.ValidateRecords(x.GetEntries())
}

// Validate refuses no results, more than commonv1.MaxPostRecords of them, and a verdict that disagrees with its refusal.
// The caller still has to check that there is 1 result per record it sent.
func (x *OwnerServicePostRecordsResponse) Validate() error {
	if err := CheckCount("results", len(x.GetResults()), commonv1.MaxPostRecords); err != nil {
		return err
	}
	for i, r := range x.GetResults() {
		if err := CheckVerdict(r.GetVerdict(), r.Refusal); err != nil {
			return fmt.Errorf("result %d: %w", i, err)
		}
	}
	return nil
}

func (x *ListRecordsRequest) Validate() error {
	if err := CheckCursor("after", x.After); err != nil {
		return err
	}
	if x.Server != nil && !names.ValidHost(x.GetServer()) {
		return errors.New("server is not a host name")
	}
	return nil
}

func (x *ListRecordsResponse) Validate() error {
	if err := commonv1.ValidateRecordPage(x.GetEntries()); err != nil {
		return err
	}
	return CheckCursor("next", x.Next)
}

func (x *ListHostsRequest) Validate() error { return checkPage(x.After, x.GetLimit(), MaxLimit) }

func (x *ListHostsResponse) Validate() error {
	for i, h := range x.GetHosts() {
		if err := h.validate(); err != nil {
			return fmt.Errorf("host %d: %w", i, err)
		}
	}
	return CheckCursor("next", x.Next)
}

func (h *Host) validate() error {
	if !names.ValidHost(h.GetName()) {
		return errors.New("name is not a host name")
	}
	if err := CheckHash("applied", h.Applied); err != nil {
		return err
	}
	if err := CheckTime("enrolled_at", h.GetEnrolledAt()); err != nil {
		return err
	}
	return CheckEnum("state", int32(h.GetState()), HostState_name)
}

func (*GetCoordinatorKeysRequest) Validate() error { return nil }

func (x *GetCoordinatorKeysResponse) Validate() error {
	if len(x.GetSyncKeys()) > maxSyncKeys {
		return fmt.Errorf("%d sync keys, over the %d limit", len(x.GetSyncKeys()), maxSyncKeys)
	}
	for i, k := range x.GetSyncKeys() {
		if err := checkKey(k, true); err != nil {
			return fmt.Errorf("sync key %d: %w", i, err)
		}
	}
	if x.NextSyncKey != nil {
		if err := checkKey(x.GetNextSyncKey(), true); err != nil {
			return fmt.Errorf("next_sync_key: %w", err)
		}
	}
	if x.NarrowingKey != nil {
		if err := checkKey(x.GetNarrowingKey(), false); err != nil {
			return fmt.Errorf("narrowing_key: %w", err)
		}
	}
	for i, k := range x.GetAuditHeadKeys() {
		if err := checkKey(k, false); err != nil {
			return fmt.Errorf("audit head key %d: %w", i, err)
		}
	}
	return nil
}

func (x *ListActivityRequest) Validate() error {
	if len(x.GetKinds()) > maxKinds {
		return fmt.Errorf("%d kinds, over the %d limit", len(x.GetKinds()), maxKinds)
	}
	for i, k := range x.GetKinds() {
		if err := CheckEnum("kind", int32(k), ActivityKind_name); err != nil {
			return fmt.Errorf("kind %d: %w", i, err)
		}
	}
	return checkPage(x.After, x.GetLimit(), MaxLimit)
}

func (x *ListActivityResponse) Validate() error {
	total := 0
	for i, e := range x.GetEvents() {
		if err := e.validate(); err != nil {
			return fmt.Errorf("event %d: %w", i, err)
		}
		total += EventLen(e)
	}
	if total > MaxActivityBatch {
		return fmt.Errorf("%d events count %d bytes, over the %d limit", len(x.GetEvents()), total, MaxActivityBatch)
	}
	return CheckCursor("next", x.Next)
}

func (e *ActivityEvent) validate() error {
	if err := CheckTime("at", e.GetAt()); err != nil {
		return err
	}
	if err := CheckEnum("kind", int32(e.GetKind()), ActivityKind_name); err != nil {
		return err
	}
	if err := checkText("actor", e.GetActor()); err != nil {
		return err
	}
	if err := checkText("subject", e.GetSubject()); err != nil {
		return err
	}
	if e.Detail != nil {
		if err := checkText("detail", e.GetDetail()); err != nil {
			return err
		}
	}
	if err := CheckClear(e.GetKind(), e.GetClear()); err != nil {
		return err
	}
	if n := EventLen(e); n > MaxEventLen {
		return fmt.Errorf("event counts %d bytes, over the %d limit", n, MaxEventLen)
	}
	return nil
}

func (x *NarrowRequest) Validate() error {
	if !names.ValidScope(x.GetScope()) {
		return errors.New("scope is neither tenant nor server:<name>")
	}
	if err := checkKey(x.GetCa(), false); err != nil {
		return fmt.Errorf("ca: %w", err)
	}
	if err := CheckTime("ts", x.GetTs()); err != nil {
		return err
	}
	if err := CheckCount("entries", len(x.GetEntries()), MaxNarrowEntries); err != nil {
		return err
	}
	for i, e := range x.GetEntries() {
		if err := e.validate(); err != nil {
			return fmt.Errorf("entry %d: %w", i, err)
		}
	}
	return nil
}

func (e *NarrowEntry) validate() error {
	var ok bool
	var what string
	switch e.GetShape().(type) {
	case *NarrowEntry_Serial:
		// A serial is a decimal from 1 to 2^64-1 with no leading zero.
		ok, what = names.ValidDecimal(e.GetSerial()) && e.GetSerial() != "0", "serial"
	case *NarrowEntry_Id:
		ok, what = names.ValidCertID(e.GetId()), "id"
	case *NarrowEntry_Principal:
		ok, what = names.ValidPrincipal(e.GetPrincipal()), "principal"
	case *NarrowEntry_Line:
		ok, what = names.ValidPrincipal(e.GetLine().GetPrincipal()) && validCommand(e.GetLine().GetCommand()), "line"
	default:
		return errors.New("entry has no shape")
	}
	if !ok {
		return fmt.Errorf("%s is outside its grammar", what)
	}
	return nil
}

func validCommand(s string) bool {
	return s != "" && len(s) <= maxNarrowString && names.ValidLineCommand(s)
}

func (x *NarrowResponse) Validate() error {
	if x.Refusal != nil {
		if len(x.GetRecords()) != 0 {
			return errors.New("a refused narrowing has records")
		}
		return checkRefusal(x.GetRefusal())
	}
	if err := CheckCount("records", len(x.GetRecords()), commonv1.MaxPostRecords); err != nil {
		return err
	}
	return commonv1.ValidateRecords(x.GetRecords())
}

func (x *GetHostReportRequest) Validate() error { return checkHost(x.GetHost()) }

func (x *GetHostReportResponse) Validate() error {
	if err := commonv1.ValidateSigned(x.GetReport(), commonv1.MaxAppliedDocBytes); err != nil {
		return err
	}
	return CheckTime("received_at", x.GetReceivedAt())
}

func (x *PutHostKeyRequest) Validate() error {
	return commonv1.ValidateSigned(x.GetKeyDoc(), maxKeyDoc)
}

func (x *PutHostKeyResponse) Validate() error { return CheckVerdict(x.GetVerdict(), x.Refusal) }

func (x *GetHostKeyRequest) Validate() error { return checkHost(x.GetHost()) }

func (x *GetHostKeyResponse) Validate() error {
	return commonv1.ValidateSigned(x.GetKeyDoc(), maxKeyDoc)
}

func (x *PutKeyHandleRequest) Validate() error {
	return commonv1.ValidateSigned(x.GetHandleDoc(), maxHandleDoc)
}

func (x *PutKeyHandleResponse) Validate() error { return CheckVerdict(x.GetVerdict(), x.Refusal) }

// Validate refuses a tenant that is not a coordinator tenant UUID ([readauth.ValidTenant]) and a fingerprint that is
// not the SHA256 fingerprint of a key in its one spelling. The request carries no token, so this is the only check
// before the coordinator looks anything up.
func (x *GetKeyHandleRequest) Validate() error {
	if !readauth.ValidTenant(x.GetTenant()) {
		return errors.New("tenant is not a coordinator tenant")
	}
	return checkFingerprint(x.GetFingerprint())
}

func checkFingerprint(fingerprint string) error {
	if !names.ValidFingerprint(fingerprint) {
		return errors.New("fingerprint is not a SHA256 fingerprint")
	}
	return nil
}

func (x *GetKeyHandleResponse) Validate() error {
	return commonv1.ValidateSigned(x.GetHandleDoc(), maxHandleDoc)
}

func (*ListChangesRequest) Validate() error { return nil }

func (x *ListChangesResponse) Validate() error {
	if n := len(x.GetChanges()); n > maxAdminKeys {
		return fmt.Errorf("%d changes, over the %d limit", n, maxAdminKeys)
	}
	for i, c := range x.GetChanges() {
		if err := c.validate(); err != nil {
			return fmt.Errorf("change %d: %w", i, err)
		}
	}
	return nil
}

func (c *CandidateChange) validate() error {
	hash := c.GetHash()
	if err := CheckHash("hash", &hash); err != nil {
		return err
	}
	if err := CheckTime("version", c.GetVersion()); err != nil {
		return err
	}
	if err := CheckCount("signers", int(c.GetSigners()), maxAdminKeys); err != nil {
		return err
	}
	return CheckTime("stored_at", c.GetStoredAt())
}

func (x *ListCandidateGrantsRequest) Validate() error {
	if err := CheckPage(x.After, x.GetLimit()); err != nil {
		return err
	}
	if x.Server == nil {
		return nil
	}
	if err := checkHost(x.GetServer()); err != nil {
		return fmt.Errorf("server: %w", err)
	}
	return nil
}

func (x *ListCandidateGrantsResponse) Validate() error {
	if n := len(x.GetGrants()); n > MaxPage {
		return fmt.Errorf("%d grants, over the %d limit", n, MaxPage)
	}
	for i, g := range x.GetGrants() {
		if err := g.validate(); err != nil {
			return fmt.Errorf("grant %d: %w", i, err)
		}
	}
	return CheckCursor("next", x.Next)
}

func (g *CandidateGrant) validate() error {
	if err := checkHost(g.GetServer()); err != nil {
		return fmt.Errorf("server: %w", err)
	}
	hash := g.GetHash()
	if err := CheckHash("hash", &hash); err != nil {
		return err
	}
	return checkFingerprint(g.GetFingerprint())
}

func (x *OwnerServiceListRequestsRequest) Validate() error {
	if err := CheckPage(x.After, x.GetLimit()); err != nil {
		return err
	}
	if x.State == nil {
		return nil
	}
	return CheckEnum("state", int32(x.GetState()), RequestState_name)
}

func (x *OwnerServiceListRequestsResponse) Validate() error {
	return checkRequestPage(x.GetRequests(), (*ListedRequest).ownerChangeID, x.Next)
}

func (x *OwnerServiceGetRequestRequest) Validate() error { return checkRequestRef(x.GetId()) }

func (x *OwnerServiceGetRequestResponse) Validate() error {
	if err := x.GetRequest().Validate(); err != nil {
		return fmt.Errorf("request: %w", err)
	}
	return nil
}

func (x *ApproveRequestRequest) Validate() error {
	if err := CheckID(x.GetId()); err != nil {
		return err
	}
	return CheckCert("cert", x.GetCert())
}

func (x *ApproveRequestResponse) Validate() error { return CheckVerdict(x.GetVerdict(), x.Refusal) }

func (x *DenyRequestRequest) Validate() error {
	if err := checkRequestRef(x.GetId()); err != nil {
		return err
	}
	if x.Note == nil {
		return nil
	}
	if isOwnerChangeID(x.GetId()) {
		return errors.New("note is set with the id of an owner change")
	}
	return checkNote("note", x.GetNote())
}

func (x *DenyRequestResponse) Validate() error { return CheckVerdict(x.GetVerdict(), x.Refusal) }

func (x *CreateInviteRequest) Validate() error {
	if err := commonv1.ValidateSigned(x.GetInvite(), maxInviteDoc); err != nil {
		return err
	}
	return checkSeal(x.GetSeal())
}

// checkSeal refuses a seal over [maxSeal]. What the seal says is the coordinator's to check by agentdoc.DecodeSeal, and
// the opener's by agentdoc.OpenInvite.
func checkSeal(seal []byte) error {
	if n := len(seal); n > maxSeal {
		return fmt.Errorf("seal is %d bytes, over the %d limit", n, maxSeal)
	}
	return nil
}

func (x *CreateInviteResponse) Validate() error {
	return CheckCreated(x.GetVerdict(), x.Refusal, x.InviteId, x.State != nil, int32(x.GetState()), InviteState_name)
}

// Validate refuses an invite document that is missing or over its cap, a seal over its cap, reveals that fail
// [CheckReveals], an unknown state, a join that fails [CheckJoin] or disagrees with the state, and a bad joined_from. An
// absent invite is refused as one with no document, because the getters answer for a nil receiver.
func (x *StoredInvite) Validate() error {
	if err := commonv1.ValidateSigned(x.GetInvite(), maxInviteDoc); err != nil {
		return fmt.Errorf("invite: %w", err)
	}
	if err := checkSeal(x.GetSeal()); err != nil {
		return err
	}
	if err := CheckReveals(x.GetReveals()); err != nil {
		return err
	}
	if err := CheckEnum("state", int32(x.GetState()), InviteState_name); err != nil {
		return err
	}
	hasJoin := x.Join != nil
	switch s := x.GetState(); {
	case s == InviteState_INVITE_STATE_OPEN && hasJoin:
		return fmt.Errorf("state %s has a join", s)
	case (s == InviteState_INVITE_STATE_JOINED || s == InviteState_INVITE_STATE_APPROVED) && !hasJoin:
		return fmt.Errorf("state %s has no join", s)
	}
	if hasJoin {
		if err := CheckJoin(x.GetJoin()); err != nil {
			return err
		}
	}
	// A nil x never gets here, because the signed check above refuses it (the row "answer with no invite"), and an
	// optional field has no getter that tells absent from empty.
	if x.JoinedFrom == nil { //nolint:nilaway // see the comment above
		return nil
	}
	if !hasJoin {
		return errors.New("joined_from is set without a join")
	}
	if n := len(x.GetJoinedFrom()); n > maxJoinedFrom {
		return fmt.Errorf("joined_from is %d bytes, over the %d limit", n, maxJoinedFrom)
	}
	return checkText("joined_from", x.GetJoinedFrom())
}

func (x *OwnerServiceGetInviteRequest) Validate() error { return CheckID(x.GetInviteId()) }

func (x *OwnerServiceGetInviteResponse) Validate() error { return x.GetInvite().Validate() }

func (x *ListInvitesRequest) Validate() error { return CheckPage(x.After, x.GetLimit()) }

func (x *ListInvitesResponse) Validate() error {
	if n := len(x.GetInvites()); n > MaxPage {
		return fmt.Errorf("%d invites, over the %d limit", n, MaxPage)
	}
	for i, r := range x.GetInvites() {
		if err := r.validate(); err != nil {
			return fmt.Errorf("invite %d: %w", i, err)
		}
	}
	return CheckCursor("next", x.Next)
}

func (r *InviteRow) validate() error {
	if err := CheckID(r.GetInviteId()); err != nil {
		return err
	}
	if !names.ValidAccount(r.GetAgent()) {
		return errors.New("agent is not in the account name grammar")
	}
	if err := CheckEnum("state", int32(r.GetState()), InviteState_name); err != nil {
		return err
	}
	return CheckTime("expires", r.GetExpires())
}

func (x *WaitInviteRequest) Validate() error {
	if err := CheckID(x.GetInviteId()); err != nil {
		return err
	}
	if x.StateWas == nil {
		return nil
	}
	return CheckEnum("state_was", int32(x.GetStateWas()), InviteState_name)
}

func (x *WaitInviteResponse) Validate() error { return x.GetInvite().Validate() }

func (x *CancelInviteRequest) Validate() error {
	if err := CheckID(x.GetInviteId()); err != nil {
		return err
	}
	return CheckEnum("reason", int32(x.GetReason()), CancelReason_name)
}

// Validate refuses a state that is not a known value, and OPEN and JOINED, which a cancel never answers because it
// either ends the invite or finds it ended.
func (x *CancelInviteResponse) Validate() error {
	if err := CheckEnum("state", int32(x.GetState()), InviteState_name); err != nil {
		return err
	}
	if s := x.GetState(); s == InviteState_INVITE_STATE_OPEN || s == InviteState_INVITE_STATE_JOINED {
		return fmt.Errorf("state %s is one that a cancel never answers", s)
	}
	return nil
}

// Validate refuses a device that is no account name and a reveal that is not exactly [agentdoc.NonceSize] bytes. Whether the reveal meets the device's commitment is for the coordinator and the
// agent to check.
func (x *InviteReveal) Validate() error { return checkReveal(x.GetDevice(), x.GetReveal()) }

func checkReveal(device string, reveal []byte) error {
	if !names.ValidAccount(device) {
		return errors.New("device is not an account name")
	}
	if n := len(reveal); n != agentdoc.NonceSize {
		return fmt.Errorf("reveal is %d bytes, want %d", n, agentdoc.NonceSize)
	}
	return nil
}

// CheckReveals refuses more than 16 reveals, a reveal that fails [InviteReveal.Validate], and 2 reveals with 1 device,
// for a StoredInvite and for AgentService's GetInviteResponse. No reveal at all passes.
func CheckReveals(reveals []*InviteReveal) error {
	if n := len(reveals); n > maxReveals {
		return fmt.Errorf("%d reveals, over the %d limit", n, maxReveals)
	}
	seen := make(map[string]bool, len(reveals))
	for i, r := range reveals {
		if err := r.Validate(); err != nil {
			return fmt.Errorf("reveal %d: %w", i, err)
		}
		if seen[r.GetDevice()] {
			return fmt.Errorf("reveal %d repeats device %s", i, r.GetDevice())
		}
		seen[r.GetDevice()] = true
	}
	return nil
}

func (x *RevealInviteRequest) Validate() error {
	if err := CheckID(x.GetInviteId()); err != nil {
		return err
	}
	return checkReveal(x.GetDevice(), x.GetReveal())
}

func (x *RevealInviteResponse) Validate() error { return CheckVerdict(x.GetVerdict(), x.Refusal) }

func (*ListKeyListsRequest) Validate() error { return nil }

// Validate refuses more than 16 lists, and a list that does not hold exactly 1 signature, which is what makes 16 of
// them fit the response cap.
func (x *ListKeyListsResponse) Validate() error {
	if n := len(x.GetKeylists()); n > maxAdminKeys {
		return fmt.Errorf("%d keylists, over the %d limit", n, maxAdminKeys)
	}
	for i, e := range x.GetKeylists() {
		if err := commonv1.ValidateEntry(e, maxKeyList); err != nil {
			return fmt.Errorf("keylist %d: %w", i, err)
		}
		if n := len(e.GetSigs()); n != 1 {
			return fmt.Errorf("keylist %d has %d signatures, want 1", i, n)
		}
	}
	return nil
}

func (x *ListLoginReportsRequest) Validate() error {
	if err := checkHost(x.GetHost()); err != nil {
		return err
	}
	if err := CheckEnum("kind", int32(x.GetKind()), ReportKind_name); err != nil {
		return err
	}
	if x.Since != nil {
		if err := CheckTime("since", x.GetSince()); err != nil {
			return err
		}
	}
	return checkPage(x.After, x.GetLimit(), MaxLimit)
}

func (x *ListLoginReportsResponse) Validate() error {
	if n := len(x.GetReports()); n > MaxLimit {
		return fmt.Errorf("%d reports, over the %d limit", n, MaxLimit)
	}
	total := 0
	for i, r := range x.GetReports() {
		if err := r.validate(); err != nil {
			return fmt.Errorf("report %d: %w", i, err)
		}
		total += ReportLen(r)
	}
	if total > MaxReportPage {
		return fmt.Errorf("%d reports count %d bytes, over the %d limit", len(x.GetReports()), total, MaxReportPage)
	}
	return CheckCursor("next", x.Next)
}

// validate holds the payload to the cap of the larger kind, because a response does not say its kind. The reader that
// parses the report holds it to the cap of the kind it asked for.
func (r *StoredReport) validate() error {
	if err := commonv1.ValidateSigned(r.GetReport(), max(commonv1.MaxLoginsDocBytes, commonv1.MaxClaimsDocBytes)); err != nil {
		return err
	}
	return CheckTime("received_at", r.GetReceivedAt())
}

// AuditRowLen is an upper bound on the JSON encoding of a row of ListAuditRows, which the coordinator pages by and a
// client refuses a page past. It counts the row as the object of an entry with no signature.
func AuditRowLen(row []byte) int { return commonv1.EncodedLen(&commonv1.Entry{Object: row}) }

// Validate refuses a from_seq over 2^53-1, a since_ts that is outside 1 to 2^53-1 or comes with a from_seq above 0, and
// a limit outside 1 to [MaxLimit]. A from_seq of 0 is the oldest row held, so it passes beside a since_ts.
func (x *ListAuditRowsRequest) Validate() error {
	if x.GetFromSeq() > canon.MaxSafeInt {
		return fmt.Errorf("from_seq %d is over %d", x.GetFromSeq(), uint64(canon.MaxSafeInt))
	}
	if x.SinceTs != nil {
		if err := CheckTime("since_ts", x.GetSinceTs()); err != nil {
			return err
		}
		if x.GetFromSeq() > 0 {
			return errors.New("since_ts and from_seq are both set")
		}
	}
	return checkLimit(x.GetLimit(), MaxLimit)
}

// Validate checks the sizes and key line of a head but does not look inside the payload or the signature, which a
// reader verifies under the key.
func (x *AuditHead) Validate() error {
	if err := commonv1.ValidateSigned(&commonv1.Signed{Payload: x.GetPayload(), Sig: x.GetSig()}, auditlog.MaxHeadPayload); err != nil {
		return err
	}
	if err := checkKey(x.GetKey(), false); err != nil {
		return fmt.Errorf("key: %w", err)
	}
	return nil
}

// Validate refuses an absent head or one that [AuditHead.Validate] refuses, a first_seq outside 1 to 2^53-1, more than
// [MaxLimit] rows, a row that is empty or over 131,072 bytes, and rows that count over [MaxAuditPage] by [AuditRowLen].
// An empty page is legal.
func (x *ListAuditRowsResponse) Validate() error {
	if err := x.GetHead().Validate(); err != nil {
		return fmt.Errorf("head: %w", err)
	}
	if err := CheckTime("first_seq", x.GetFirstSeq()); err != nil {
		return err
	}
	if n := len(x.GetRows()); n > MaxLimit {
		return fmt.Errorf("%d rows, over the %d limit", n, MaxLimit)
	}
	total := 0
	for i, row := range x.GetRows() {
		if n := len(row); n == 0 {
			return fmt.Errorf("row %d is empty", i)
		} else if n > auditlog.MaxRow {
			return fmt.Errorf("row %d is %d bytes, over the %d limit", i, n, auditlog.MaxRow)
		}
		total += AuditRowLen(row)
	}
	if total > MaxAuditPage {
		return fmt.Errorf("%d rows count %d bytes, over the %d limit", len(x.GetRows()), total, MaxAuditPage)
	}
	return nil
}

// Validate refuses a request document that fails the signed check, an unknown state, a certificate unless the state is
// APPROVED and no certificate when it is, and a denied_note unless the state is DENIED. AgentService and ApproverService
// answer with requests too, so this is the 1 owner of the rule.
func (x *AccessRequest) Validate() error {
	if err := commonv1.ValidateSigned(x.GetRequest(), MaxRequestDoc); err != nil {
		return fmt.Errorf("request: %w", err)
	}
	if err := CheckEnum("state", int32(x.GetState()), RequestState_name); err != nil {
		return err
	}
	approved := x.GetState() == RequestState_REQUEST_STATE_APPROVED
	switch x.GetApproval().(type) {
	case *AccessRequest_Cert:
		if !approved {
			return errors.New("cert is set exactly when the state is APPROVED")
		}
		return CheckCert("cert", x.GetCert())
	case *AccessRequest_DeniedNote:
		if x.GetState() != RequestState_REQUEST_STATE_DENIED {
			return errors.New("denied_note is set only when the state is DENIED")
		}
		return checkNote("denied_note", x.GetDeniedNote())
	default:
		if approved {
			return errors.New("cert is set exactly when the state is APPROVED")
		}
	}
	return nil
}

func (x *ListedRequest) Validate() error {
	switch x.GetKind().(type) {
	case *ListedRequest_Access:
		if err := x.GetAccess().Validate(); err != nil {
			return fmt.Errorf("access: %w", err)
		}
	case *ListedRequest_OwnerChange:
		if err := x.GetOwnerChange().Validate(); err != nil {
			return fmt.Errorf("owner_change: %w", err)
		}
	default:
		return errors.New("kind is not set")
	}
	return nil
}

type changeField uint8

const (
	changeAgent changeField = 1 << iota
	changeAs
	changeOn
	changeTTL
	changeCaHost
)

var changeFieldNames = [...]string{"agent", "as", "on", "ttl_s", "ca_host"}

func (f changeField) String() string {
	var named []string
	for i, name := range changeFieldNames {
		if f&(1<<i) != 0 {
			named = append(named, name)
		}
	}
	return strings.Join(named, ", ")
}

// changeShape is the fields that an owner change of 1 action must carry and those that it may. A field in neither is
// refused.
type changeShape struct{ required, optional changeField }

// changeShapes is the 1 owner of which fields each action carries. [CheckEnum] refuses an action that the proto does not
// name, and [OwnerChange.checkFieldsOfAction] refuses one that the proto names and this map lacks.
var changeShapes = map[OwnerChangeAction]changeShape{
	OwnerChangeAction_OWNER_CHANGE_ACTION_AGENT_REMOVE: {required: changeAgent},
	OwnerChangeAction_OWNER_CHANGE_ACTION_ACCESS_GIVE:  {required: changeAgent | changeAs | changeOn, optional: changeTTL},
	OwnerChangeAction_OWNER_CHANGE_ACTION_ACCESS_TAKE:  {required: changeAgent | changeAs | changeOn},
	OwnerChangeAction_OWNER_CHANGE_ACTION_CA_SERVER:    {required: changeCaHost},
}

// Validate refuses an id that is not "o-" and 32 lowercase hex characters, a bad ts, an unspecified or unknown state or
// action, and a field that its action does not carry or a missing one that it does, then holds each field to its grammar.
// It checks no field against a policy document, which is the owner device's step.
func (x *OwnerChange) Validate() error {
	if x == nil {
		return errors.New("owner change is missing")
	}
	if !isOwnerChangeID(x.GetId()) {
		return errors.New("id is not \"o-\" and 32 lowercase hex characters")
	}
	if err := CheckTime("ts", x.GetTs()); err != nil {
		return err
	}
	if err := CheckEnum("state", int32(x.GetState()), RequestState_name); err != nil {
		return err
	}
	if err := CheckEnum("action", int32(x.GetAction()), OwnerChangeAction_name); err != nil {
		return err
	}
	if err := x.checkFieldsOfAction(); err != nil {
		return err
	}
	if err := x.checkFields(); err != nil {
		return err
	}
	if err := checkFingerprint(x.GetSessionKey()); err != nil {
		return fmt.Errorf("session_key: %w", err)
	}
	return nil
}

func (x *OwnerChange) present() changeField {
	var set changeField
	for _, f := range []struct {
		field changeField
		is    bool
	}{
		{changeAgent, x.Agent != nil},
		{changeAs, x.As != nil},
		{changeOn, len(x.GetOn()) > 0},
		{changeTTL, x.TtlS != nil},
		{changeCaHost, x.CaHost != nil},
	} {
		if f.is {
			set |= f.field
		}
	}
	return set
}

func (x *OwnerChange) checkFieldsOfAction() error {
	shape, ok := changeShapes[x.GetAction()]
	if !ok {
		return fmt.Errorf("action %s has no fields to check", x.GetAction())
	}
	set := x.present()
	if extra := set &^ (shape.required | shape.optional); extra != 0 {
		return fmt.Errorf("%s set, which %s does not carry", extra, x.GetAction())
	}
	if missing := shape.required &^ set; missing != 0 {
		return fmt.Errorf("%s missing, which %s carries", missing, x.GetAction())
	}
	return nil
}

func (x *OwnerChange) checkFields() error {
	if x.Agent != nil && !policydoc.ValidAgentName(x.GetAgent()) {
		return errors.New("agent is not the name of an agent")
	}
	if x.As != nil && !names.ValidAccount(x.GetAs()) {
		return errors.New("as is not an account name")
	}
	if len(x.GetOn()) > 0 {
		if err := checkOwnerChangeOn(x.GetOn()); err != nil {
			return err
		}
	}
	if x.TtlS != nil && !policydoc.ValidRoutineTTL(uint64(x.GetTtlS())) {
		return fmt.Errorf("ttl_s %d is outside %d to %d", x.GetTtlS(), policydoc.MinTTL, policydoc.MaxTTL)
	}
	if x.CaHost != nil {
		if err := x.GetCaHost().Validate(); err != nil {
			return fmt.Errorf("ca_host: %w", err)
		}
	}
	return nil
}

func checkOwnerChangeOn(on []string) error {
	if err := CheckCount("on entries", len(on), maxOwnerChangeOn); err != nil {
		return err
	}
	seen := make(map[string]bool, len(on))
	for i, entry := range on {
		switch {
		case !policydoc.ValidOn(entry):
			return fmt.Errorf("on %d is not \"*\", the name of a host or \"tag:\" and a tag", i)
		case seen[entry]:
			return fmt.Errorf("on %d repeats an earlier entry", i)
		}
		seen[entry] = true
	}
	return nil
}

func (x *OwnerChangeCaHost) Validate() error {
	if err := checkHost(x.GetName()); err != nil {
		return fmt.Errorf("name: %w", err)
	}
	if err := checkKey(x.GetRelayKey(), false); err != nil {
		return fmt.Errorf("relay_key: %w", err)
	}
	return nil
}

func isOwnerChangeID(id string) bool {
	hex, ok := strings.CutPrefix(id, ownerChangeIDPrefix)
	return ok && names.ValidHex16(hex)
}

// checkRequestRef refuses an id that is neither the 32 lowercase hex characters of an agent's request nor the id of an owner
// change. ApproveRequest takes [CheckID] alone, because it approves no owner change.
func checkRequestRef(id string) error {
	if isOwnerChangeID(id) {
		return nil
	}
	if err := CheckID(id); err != nil {
		return fmt.Errorf("%w, or \"o-\" and 32 of them", err)
	}
	return nil
}

// Validate refuses a malformed code, verifier, key or signature, counts outside their limits, 2 recovery keys of 1
// identity, and a recovery key that is no admin key but has an admin key's identity, because the first document holds no 2
// keys of 1 identity. It does not check the anchor's own rules or a signature, which the coordinator does after this.
func (x *SignUpRequest) Validate() error {
	if err := checkCode(x.GetCode()); err != nil {
		return err
	}
	if err := checkVerifier(x.GetCodeVerifier()); err != nil {
		return err
	}
	admin, err := parseKeys("admin_keys", x.GetAdminKeys(), maxAdminKeys)
	if err != nil {
		return err
	}
	if t := x.GetThreshold(); t < 1 || t > maxThreshold {
		return fmt.Errorf("threshold %d is outside 1 to %d", t, maxThreshold)
	}
	if _, err := parseKeys("read_keys", x.GetReadKeys(), maxAnchorReadKeys); err != nil {
		return err
	}
	recovery, err := parseKeys("recovery_keys", x.GetRecoveryKeys(), maxRecoveryKeys)
	if err != nil {
		return err
	}
	if err := CheckRecoveryIdentities(admin, recovery); err != nil {
		return err
	}
	if n := len(x.GetSigs()); n != len(admin) {
		return fmt.Errorf("%d sigs for %d admin keys, want 1 each", n, len(admin))
	}
	for i, sig := range x.GetSigs() {
		if err := commonv1.ValidateSig(sig); err != nil {
			return fmt.Errorf("sig %d: %w", i, err)
		}
	}
	return nil
}

// checkCode refuses a code that is not the unpadded URL-safe base64 of 32 bytes in its 1 spelling. The decoder skips CR
// and LF and takes bits past the last byte, so the encoding is compared with the code.
func checkCode(code string) error {
	e := base64.RawURLEncoding
	if b, _ := e.DecodeString(code); len(b) != codeBytes || e.EncodeToString(b) != code {
		return errors.New("code is not 43 characters of the unpadded URL-safe base64 of 32 bytes, in its 1 spelling")
	}
	return nil
}

func checkVerifier(v string) error {
	if len(v) < minVerifier || len(v) > maxVerifier {
		return fmt.Errorf("code_verifier is %d characters, want %d to %d", len(v), minVerifier, maxVerifier)
	}
	for i := range len(v) {
		if c := v[i]; !isUnreserved(c) {
			return fmt.Errorf("code_verifier has a character that is not a letter, a digit or - . _ ~ at %d", i)
		}
	}
	return nil
}

func isUnreserved(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~'
}

func parseKeys(what string, lines []string, max int) ([]ssh.PublicKey, error) {
	if err := CheckCount(what, len(lines), max); err != nil {
		return nil, err
	}
	keys := make([]ssh.PublicKey, len(lines))
	for i, line := range lines {
		k, err := names.KeyLine(line)
		if err != nil {
			return nil, fmt.Errorf("%s %d: %w", what, i, err)
		}
		keys[i] = k
	}
	return keys, nil
}

// CheckRecoveryIdentities is the rule of the recovery_keys of a [SignUpRequest], for SignUp and the operator's `tenant
// create`. It refuses 2 recovery keys of 1 identity, so a key and its FIDO twin are 1 recovery key, and a recovery key
// that is not an admin key but has the identity of 1, so a key keeps 1 role.
func CheckRecoveryIdentities(admin, recovery []ssh.PublicKey) error {
	adminEncodings := map[string]bool{}
	adminSecrets := map[string]bool{}
	for _, k := range admin {
		adminEncodings[string(k.Marshal())] = true
		adminSecrets[sshsig.SecretID(k)] = true
	}
	seen := map[string]bool{}
	for i, k := range recovery {
		id := sshsig.SecretID(k)
		if seen[id] {
			return fmt.Errorf("recovery_keys %d has the identity of an earlier recovery key", i)
		}
		seen[id] = true
		if !adminEncodings[string(k.Marshal())] && adminSecrets[id] {
			return fmt.Errorf("recovery_keys %d is no admin key and has the identity of 1", i)
		}
	}
	return nil
}

func (x *SignUpResponse) Validate() error {
	if (x.GetTenant() != "") == (x.GetExistingCreatedAt() != 0) {
		return errors.New("tenant is set exactly when existing_created_at is not")
	}
	if x.GetTenant() != "" && !readauth.ValidTenant(x.GetTenant()) {
		return errors.New("tenant is not a coordinator tenant")
	}
	if x.GetExistingCreatedAt() > canon.MaxSafeInt {
		return fmt.Errorf("existing_created_at %d is over %d", x.GetExistingCreatedAt(), uint64(canon.MaxSafeInt))
	}
	return nil
}

// Validate refuses an APNs token that is empty or over [MaxApnsToken] bytes, an unknown environment, and a ts that
// [CheckTime] refuses. It does not hold ts to the clock window, which needs the coordinator's clock.
func (x *RegisterNotificationsRequest) Validate() error {
	if n := len(x.GetApnsToken()); n < 1 || n > MaxApnsToken {
		return fmt.Errorf("apns_token is %d bytes, want 1 to %d", n, MaxApnsToken)
	}
	if err := CheckEnum("environment", int32(x.GetEnvironment()), ApnsEnvironment_name); err != nil {
		return err
	}
	return CheckTime("ts", x.GetTs())
}

func (*RegisterNotificationsResponse) Validate() error { return nil }

// Validate refuses a ts that [CheckTime] refuses. It does not hold ts to the clock window, which needs the
// coordinator's clock.
func (x *UnregisterNotificationsRequest) Validate() error { return CheckTime("ts", x.GetTs()) }

func (*UnregisterNotificationsResponse) Validate() error { return nil }

// Validate refuses a sid, a Ya or a poll secret hash that is not its exact size, and an offer that is empty or over
// [maxHostJoinOffer] bytes. It does not look inside the offer, which the coordinator checks for a report_pub.
func (x *RegisterHostJoinRequest) Validate() error {
	return firstError(
		checkSize("sid", x.GetSid(), hostJoinSidBytes),
		checkSize("ya", x.GetYa(), hostJoinPointBytes),
		CheckCount("offer bytes", len(x.GetOffer()), maxHostJoinOffer),
		checkSize("poll_secret_hash", x.GetPollSecretHash(), hostJoinSecretBytes),
	)
}

func (x *RegisterHostJoinResponse) Validate() error {
	return firstError(checkHandle(x.GetHandle()), CheckTime("expires", x.GetExpires()))
}

func (x *GetHostJoinAnswerRequest) Validate() error {
	return firstError(checkSize("poll_secret", x.GetPollSecret(), hostJoinSecretBytes), checkStateWas(x.StateWas))
}

func (x *GetHostJoinAnswerResponse) Validate() error {
	if err := checkHostJoinState(x.GetState()); err != nil {
		return err
	}
	const when = "state is HOST_JOIN_STATE_ANSWERED"
	answered := x.GetState() == HostJoinState_HOST_JOIN_STATE_ANSWERED
	return firstError(
		checkWhen("yb", x.Yb != nil, answered, when, checkSize("yb", x.GetYb(), hostJoinPointBytes)),
		checkWhen("answer", x.Answer != nil, answered, when, CheckCount("answer bytes", len(x.GetAnswer()), maxHostJoinAnswer)),
		checkWhen("tb", x.Tb != nil, answered, when, checkSize("tb", x.GetTb(), hostJoinTagBytes)),
	)
}

func (x *ConfirmHostJoinRequest) Validate() error {
	return firstError(checkSize("poll_secret", x.GetPollSecret(), hostJoinSecretBytes), checkOutcome(x))
}

func checkOutcome(x *ConfirmHostJoinRequest) error {
	switch x.GetOutcome().(type) {
	case *ConfirmHostJoinRequest_Ta:
		return checkSize("ta", x.GetTa(), hostJoinTagBytes)
	case *ConfirmHostJoinRequest_Refused:
		if !x.GetRefused() {
			return errors.New("refused is false, which says nothing")
		}
		return nil
	default:
		return errors.New("no outcome")
	}
}

func (x *ConfirmHostJoinResponse) Validate() error { return checkHostJoinState(x.GetState()) }

func (x *ClaimHostJoinRequest) Validate() error { return checkHandle(x.GetHandle()) }

func (x *ClaimHostJoinResponse) Validate() error {
	if err := CheckEnum("claim", int32(x.GetClaim()), HostJoinClaim_name); err != nil {
		return err
	}
	const when = "claim is HOST_JOIN_CLAIM_CLAIMED"
	claimed := x.GetClaim() == HostJoinClaim_HOST_JOIN_CLAIM_CLAIMED
	return firstError(
		checkWhen("sid", x.Sid != nil, claimed, when, checkSize("sid", x.GetSid(), hostJoinSidBytes)),
		checkWhen("ya", x.Ya != nil, claimed, when, checkSize("ya", x.GetYa(), hostJoinPointBytes)),
		checkWhen("offer", x.Offer != nil, claimed, when, CheckCount("offer bytes", len(x.GetOffer()), maxHostJoinOffer)),
		checkWhen("expires", x.Expires != nil, claimed, when, CheckTime("expires", x.GetExpires())),
	)
}

func (x *AnswerHostJoinRequest) Validate() error {
	return firstError(
		checkSize("sid", x.GetSid(), hostJoinSidBytes),
		checkSize("yb", x.GetYb(), hostJoinPointBytes),
		CheckCount("answer bytes", len(x.GetAnswer()), maxHostJoinAnswer),
		checkSize("tb", x.GetTb(), hostJoinTagBytes),
	)
}

// Validate refuses a state that is not a known value, and WAITING and CLAIMED, because a record that holds a stored
// answer reads neither.
func (x *AnswerHostJoinResponse) Validate() error {
	return checkHostJoinState(x.GetState(), HostJoinState_HOST_JOIN_STATE_WAITING, HostJoinState_HOST_JOIN_STATE_CLAIMED)
}

func (x *WaitHostJoinRequest) Validate() error {
	return firstError(checkSize("sid", x.GetSid(), hostJoinSidBytes), checkStateWas(x.StateWas))
}

func (x *WaitHostJoinResponse) Validate() error {
	if err := checkHostJoinState(x.GetState(), HostJoinState_HOST_JOIN_STATE_WAITING); err != nil {
		return err
	}
	confirmed := x.GetState() == HostJoinState_HOST_JOIN_STATE_CONFIRMED
	return checkWhen("ta", x.Ta != nil, confirmed, "state is HOST_JOIN_STATE_CONFIRMED", checkSize("ta", x.GetTa(), hostJoinTagBytes))
}

func (x *CancelHostJoinRequest) Validate() error {
	return checkSize("sid", x.GetSid(), hostJoinSidBytes)
}

// Validate refuses a state that is not a known value, and WAITING, ANSWERED and CONFIRMED, which a cancel never
// answers.
func (x *CancelHostJoinResponse) Validate() error {
	return checkHostJoinState(x.GetState(),
		HostJoinState_HOST_JOIN_STATE_WAITING, HostJoinState_HOST_JOIN_STATE_ANSWERED, HostJoinState_HOST_JOIN_STATE_CONFIRMED)
}

// checkHandle refuses a host join handle that is not exactly 4 characters of the code alphabet in upper case.
func checkHandle(handle string) error {
	if len(handle) != hostJoinHandleChars || !agentdoc.InCodeAlphabet(handle) {
		return fmt.Errorf("handle is not %d characters of the code alphabet in upper case", hostJoinHandleChars)
	}
	return nil
}

func checkSize(what string, v []byte, want int) error {
	if len(v) != want {
		return fmt.Errorf("%s is %d bytes, want exactly %d", what, len(v), want)
	}
	return nil
}

// checkHostJoinState refuses a state that is not a known value, and any of never, the states that the answer of 1
// procedure does not give.
func checkHostJoinState(state HostJoinState, never ...HostJoinState) error {
	if err := CheckEnum("state", int32(state), HostJoinState_name); err != nil {
		return err
	}
	if slices.Contains(never, state) {
		return fmt.Errorf("state %s is one that this answer never gives", state)
	}
	return nil
}

func checkStateWas(was *HostJoinState) error {
	if was == nil {
		return nil
	}
	return CheckEnum("state_was", int32(*was), HostJoinState_name)
}

// checkWhen holds an optional field to be set exactly when gate holds, and to pass valueErr once it is set. valueErr is
// not read for a field that is not set.
func checkWhen(what string, set, gate bool, when string, valueErr error) error {
	if set != gate {
		return fmt.Errorf("%s is set exactly when the %s", what, when)
	}
	if !set {
		return nil
	}
	return valueErr
}

// firstError returns the first of checks that is not nil, so that a message reports the first field that fails in the
// order of its table.
func firstError(checks ...error) error {
	for _, err := range checks {
		if err != nil {
			return err
		}
	}
	return nil
}

// CheckCert refuses a certificate that is empty or over [MaxCert] bytes. It does not look inside the certificate.
func CheckCert(name string, cert []byte) error {
	if n := len(cert); n < 1 || n > MaxCert {
		return fmt.Errorf("%s is %d bytes, want 1 to %d", name, n, MaxCert)
	}
	return nil
}

// CheckID refuses an id that is not 16 bytes as 32 lowercase hex characters.
func CheckID(id string) error {
	if !names.ValidHex16(id) {
		return errors.New("id is not 16 bytes as 32 lowercase hex characters")
	}
	return nil
}

func checkNote(what, note string) error {
	if n := len(note); n < 1 || n > maxNote || !names.Printable(note) {
		return fmt.Errorf("%s is empty, over %d bytes or not printable ASCII", what, maxNote)
	}
	return nil
}

// CheckCreated is [CheckUpload] for the answer of a create call, which names what it stored by an id and its state. It
// also refuses an id that [CheckID] refuses, a state set without the id, and a state not in stateNames.
func CheckCreated(v UploadVerdict, refusal *Refusal, id *string, stateSet bool, state int32, stateNames map[int32]string) error {
	if err := CheckUpload(v, refusal, "id", id != nil); err != nil {
		return err
	}
	if stateSet != (id != nil) {
		return errors.New("state is set exactly when id is")
	}
	if id == nil {
		return nil
	}
	if err := CheckID(*id); err != nil {
		return err
	}
	return CheckEnum("state", state, stateNames)
}

// CheckJoin refuses a join document that fails the entry check with its cap, and one that has any number of signatures
// but 2. AgentService's JoinInvite takes the same document.
func CheckJoin(join *commonv1.Entry) error {
	if err := commonv1.ValidateEntry(join, maxJoinDoc); err != nil {
		return err
	}
	if n := len(join.GetSigs()); n != joinSignatures {
		return fmt.Errorf("join has %d signatures, want %d", n, joinSignatures)
	}
	return nil
}

// CheckPage refuses a cursor that [CheckCursor] refuses and a limit outside 1 to [MaxPage].
func CheckPage(after *string, limit uint32) error { return checkPage(after, limit, MaxPage) }

func checkPage(after *string, limit, max uint32) error {
	if err := CheckCursor("after", after); err != nil {
		return err
	}
	return checkLimit(limit, max)
}

// CheckRequestPage refuses more than [MaxPage] requests, a request that [AccessRequest.Validate] refuses, and a
// malformed cursor. An empty page is legal, because the last page may be.
func CheckRequestPage(requests []*AccessRequest, next *string) error {
	return checkRequestPage(requests, signedID, next)
}

// checkRequestPage refuses a page of more than [MaxPage] requests, an invalid one, 2 with the same id, and a cursor that
// [CheckCursor] refuses. id returns "" for a request whose id is only inside a document, which this check cannot
// compare.
func checkRequestPage[R interface{ Validate() error }](requests []R, id func(R) string, next *string) error {
	if n := len(requests); n > MaxPage {
		return fmt.Errorf("%d requests, over the %d limit", n, MaxPage)
	}
	first := make(map[string]int, len(requests))
	for i, r := range requests {
		if err := r.Validate(); err != nil {
			return fmt.Errorf("request %d: %w", i, err)
		}
		key := id(r)
		if key == "" {
			continue
		}
		if j, seen := first[key]; seen {
			return fmt.Errorf("request %d has the id of request %d", i, j)
		}
		first[key] = i
	}
	return CheckCursor("next", next)
}

// ownerChangeID is "" for a listed access request, whose id is inside its signed document.
func (x *ListedRequest) ownerChangeID() string { return x.GetOwnerChange().GetId() }

// signedID is "" for an access request, whose id is inside its signed document, which the wire checks do not decode.
func signedID(*AccessRequest) string { return "" }

func checkHost(host string) error {
	if !names.ValidHost(host) {
		return errors.New("host is not a host name")
	}
	return nil
}

// CheckEnum refuses a value that is unspecified (0) or that names no value, which protojson accepts as any number.
// valueNames is the generated name map of the enum.
func CheckEnum(what string, v int32, valueNames map[int32]string) error {
	if _, known := valueNames[v]; !known || v == 0 {
		return fmt.Errorf("%s is %d, which is not a known value", what, v)
	}
	return nil
}

// CheckVerdict holds a verdict and a refusal to their enums, and holds the refusal to be set exactly on a refused
// upload.
func CheckVerdict(v UploadVerdict, refusal *Refusal) error {
	if err := CheckEnum("verdict", int32(v), UploadVerdict_name); err != nil {
		return err
	}
	if refused := v == UploadVerdict_UPLOAD_VERDICT_REFUSED; refused != (refusal != nil) {
		return errors.New("a refusal is set exactly when the verdict is REFUSED")
	}
	if refusal == nil {
		return nil
	}
	return checkRefusal(*refusal)
}

// checkRefusal is [CheckEnum] for a refusal, and it also refuses RELEASED and REVOKED, which only the routine CA's
// PostResult carries and which an older reader of these messages would not know.
func checkRefusal(r Refusal) error {
	if r == Refusal_REFUSAL_RELEASED || r == Refusal_REFUSAL_REVOKED {
		return fmt.Errorf("refusal is %s, which only CAService.PostResult carries", r)
	}
	return CheckEnum("refusal", int32(r), Refusal_name)
}

// CheckUpload is CheckVerdict for an upload that also answers with a version, a hash, an id or a state, named by field
// and set exactly when the upload is not refused.
func CheckUpload(v UploadVerdict, refusal *Refusal, field string, set bool) error {
	if err := CheckVerdict(v, refusal); err != nil {
		return err
	}
	if set == (v == UploadVerdict_UPLOAD_VERDICT_REFUSED) {
		return fmt.Errorf("%s is set exactly when the upload is not refused", field)
	}
	return nil
}

// CheckTime refuses a version or a time that is 0 or over [canon.MaxSafeInt], the largest integer that a signed document
// may hold.
func CheckTime(what string, v uint64) error {
	if v < 1 || v > canon.MaxSafeInt {
		return fmt.Errorf("%s %d is outside 1 to %d", what, v, uint64(canon.MaxSafeInt))
	}
	return nil
}

// CheckHash refuses a hash that is present and not sha256: and 64 lowercase hex digits, which includes an empty one.
func CheckHash(what string, h *string) error {
	if h != nil && !names.ValidPreviousHash(*h) {
		return fmt.Errorf("%s is not sha256: and 64 lowercase hex characters", what)
	}
	return nil
}

// checkText refuses an empty string and one that is not printable ASCII, which keeps an escape out of EventLen's count.
func checkText(what, s string) error {
	if s == "" || !names.Printable(s) {
		return fmt.Errorf("%s is empty or not printable ASCII", what)
	}
	return nil
}

func CheckCount(what string, n, max int) error {
	if n < 1 || n > max {
		return fmt.Errorf("%d %s, want 1 to %d", n, what, max)
	}
	return nil
}

// CheckCursor refuses a cursor that is present and empty, over [maxCursor] bytes, or not printable ASCII.
func CheckCursor(name string, c *string) error {
	if c != nil && (*c == "" || len(*c) > maxCursor || !names.Printable(*c)) {
		return fmt.Errorf("%s is empty, over %d bytes or not printable ASCII", name, maxCursor)
	}
	return nil
}

func checkLimit(n, max uint32) error {
	if n < 1 || n > max {
		return fmt.Errorf("limit %d is outside 1 to %d", n, max)
	}
	return nil
}

func checkKey(line string, ed25519 bool) error {
	k, err := names.KeyLine(line)
	if err != nil {
		return err
	}
	if ed25519 && k.Type() != ssh.KeyAlgoED25519 {
		return fmt.Errorf("key type is %s, not %s", k.Type(), ssh.KeyAlgoED25519)
	}
	return nil
}
