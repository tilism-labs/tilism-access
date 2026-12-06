package wire_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/wire"
)

type checkedMessage interface {
	proto.Message
	Validate() error
}

func TestOwnerCapsAreTheFormatCapsAndTheLargestLegalMessagesFit(t *testing.T) {
	records := func(n int) []*commonv1.Entry {
		out := make([]*commonv1.Entry, n)
		for i := range out {
			out[i] = worstEntry(commonv1.MaxRecordObject)
		}
		return out
	}
	hosts := make([]*ownerv1.Host, ownerv1.MaxLimit)
	for i := range hosts {
		hosts[i] = &ownerv1.Host{Name: strings.Repeat("a", 62) + ".a", State: ownerv1.HostState_HOST_STATE_NEVER_REPORTED,
			EnrolledAt: canon.MaxSafeInt, Applied: proto.String("sha256:" + strings.Repeat("f", 64))}
	}
	var page []*commonv1.Entry
	for n := 0; n+commonv1.EncodedLen(worstEntry(commonv1.MaxRecordObject)) <= commonv1.MaxRecordBatch; {
		page = append(page, worstEntry(commonv1.MaxRecordObject))
		n += commonv1.EncodedLen(page[0])
	}
	publishPolicyWireMax := commonv1.GrantsEntryWireMax + commonv1.EncodedLen(worstEntry(policydoc.MaxKeyList))
	svc := ownerv1.File_tilism_access_owner_v1_owner_proto.Services().ByName("OwnerService")
	tests := []struct {
		method   string
		req, res int
		largest  checkedMessage
		isAnswer bool
	}{
		{"PublishPolicy", publishPolicyWireMax, 0, &ownerv1.PublishPolicyRequest{Policy: worstEntry(commonv1.MaxGrantsObject), Keylist: worstEntry(policydoc.MaxKeyList)}, false},
		{"GetPolicy", 0, commonv1.GrantsEntryWireMax, &ownerv1.GetPolicyResponse{Policy: worstEntry(commonv1.MaxGrantsObject)}, true},
		{"PublishGrants", commonv1.GrantsEntryWireMax, 0, &ownerv1.PublishGrantsRequest{Grants: worstEntry(commonv1.MaxGrantsObject)}, false},
		{"GetGrants", 0, commonv1.GrantsEntryWireMax, &ownerv1.GetGrantsResponse{Grants: worstEntry(commonv1.MaxGrantsObject)}, true},
		{"PostRecords", commonv1.PostRecordsWireMax, 0, &ownerv1.OwnerServicePostRecordsRequest{Entries: records(commonv1.MaxPostRecords)}, false},
		{"Narrow", 0, commonv1.PostRecordsWireMax, &ownerv1.NarrowResponse{Records: records(commonv1.MaxPostRecords)}, true},
		{"GetHostReport", 0, 0, &ownerv1.GetHostReportResponse{Report: worstSigned(commonv1.MaxAppliedDocBytes), ReceivedAt: canon.MaxSafeInt}, true},
		{"PutHostKey", 0, 0, &ownerv1.PutHostKeyRequest{KeyDoc: worstSigned(hostreport.MaxKeyDoc)}, false},
		{"GetHostKey", 0, 0, &ownerv1.GetHostKeyResponse{KeyDoc: worstSigned(hostreport.MaxKeyDoc)}, true},
		{"ListRecords", 0, 0, &ownerv1.ListRecordsResponse{Entries: page}, true},
		{"ListHosts", 0, 0, &ownerv1.ListHostsResponse{Hosts: hosts}, true},
		{"GetCoordinatorKeys", 0, 0, nil, false},
		{"ListActivity", 0, 0, nil, false},
		{"ListRequests", 0, pageWireMax, &ownerv1.OwnerServiceListRequestsResponse{Requests: slices.Repeat([]*ownerv1.ListedRequest{ownerv1.ListedAccess(worstAccessRequest())}, ownerv1.MaxPage), Next: worstCursor()}, true},
		{"GetRequest", 0, 0, &ownerv1.OwnerServiceGetRequestResponse{Request: ownerv1.ListedAccess(worstAccessRequest())}, true},
		{"ApproveRequest", 0, 0, &ownerv1.ApproveRequestRequest{Id: "00112233445566778899aabbccddeeff", Cert: make([]byte, ownerv1.MaxCert)}, false},
		{"DenyRequest", 0, 0, nil, false},
		{"CreateInvite", 0, 0, &ownerv1.CreateInviteRequest{Invite: worstSigned(agentdoc.MaxInvite), Seal: make([]byte, agentdoc.MaxSeal)}, false},
		{"GetInvite", 0, 0, &ownerv1.OwnerServiceGetInviteResponse{Invite: worstInvite()}, true},
		{"ListInvites", 0, 0, &ownerv1.ListInvitesResponse{Invites: slices.Repeat([]*ownerv1.InviteRow{worstInviteRow()}, ownerv1.MaxPage), Next: worstCursor()}, true},
		{"WaitInvite", 0, 0, &ownerv1.WaitInviteResponse{Invite: worstInvite()}, true},
		{"CancelInvite", 0, 0, nil, false},
		{"ListKeyLists", 0, keyListsWireMax, &ownerv1.ListKeyListsResponse{Keylists: slices.Repeat([]*commonv1.Entry{worstKeyListEntry()}, 16)}, true},
		{"ListLoginReports", 0, 0, worstReportPage(), true},
		{"PutKeyHandle", 0, 0, &ownerv1.PutKeyHandleRequest{HandleDoc: worstSigned(policydoc.MaxHandleDoc)}, false},
		{"GetKeyHandle", commonv1.GetKeyHandleWireMax, 0, &ownerv1.GetKeyHandleResponse{HandleDoc: worstSigned(policydoc.MaxHandleDoc)}, true},
		{"ListChanges", 0, 0, &ownerv1.ListChangesResponse{Changes: slices.Repeat([]*ownerv1.CandidateChange{worstCandidateChange()}, 16)}, true},
		{"ListCandidateGrants", 0, 0, &ownerv1.ListCandidateGrantsResponse{Grants: slices.Repeat([]*ownerv1.CandidateGrant{worstCandidateGrant()}, ownerv1.MaxPage), Next: worstCursor()}, true},
		{"RevealInvite", 0, 0, &ownerv1.RevealInviteRequest{InviteId: strings.Repeat("f", 32), Device: strings.Repeat("a", 32), Reveal: make([]byte, agentdoc.NonceSize)}, false},
		{"GetSignUp", commonv1.GetSignUpWireMax, 0, nil, false},
		{"SignUp", commonv1.SignUpWireMax, 0, worstSignUp(t), false},
		{"RegisterNotifications", 0, 0, nil, false},
		{"UnregisterNotifications", 0, 0, nil, false},
		{"ListAuditRows", 0, 0, worstAuditPage(t), true},
		{"RegisterHostJoin", commonv1.RegisterHostJoinWireMax, 0, worstRegisterHostJoin(), false},
		{"GetHostJoinAnswer", commonv1.HostJoinServerWireMax, 0, worstGetHostJoinAnswerResponse(), true},
		{"ConfirmHostJoin", commonv1.HostJoinServerWireMax, 0, nil, false},
		{"ClaimHostJoin", 0, 0, worstClaimHostJoin(), true},
		{"AnswerHostJoin", 0, 0, worstAnswerHostJoin(), false},
		{"WaitHostJoin", 0, 0, nil, false},
		{"CancelHostJoin", 0, 0, nil, false},
		{"CreateJoinRequest", 0, 0, &ownerv1.CreateJoinRequestRequest{Request: worstSigned(2 << 10)}, false},
		{"ListJoinRequests", 0, 0, &ownerv1.ListJoinRequestsResponse{Requests: slices.Repeat([]*ownerv1.StoredJoinRequest{worstJoinRequest()}, 16)}, true},
		{"GetJoinRequest", 0, 0, &ownerv1.GetJoinRequestResponse{Request: worstJoinRequest()}, true},
		{"AnswerJoinRequest", 0, 0, nil, false},
		{"RevealJoinRequest", 0, 0, nil, false},
		{"CancelJoinRequest", 0, 0, nil, false},
		{"ProveJoinRequest", 0, 0, nil, false},
		{"RedeemJoinCode", commonv1.RedeemJoinCodeWireMax, 0, &ownerv1.RedeemJoinCodeRequest{Code: strings.Repeat("A", 43), CodeVerifier: strings.Repeat("v", 128)}, false},
		{"BlockJoinIdentity", 0, 0, nil, false},
		{"ListJoinBlocks", 0, 0, nil, false},
		{"LiftJoinBlock", 0, 0, nil, false},
		{"StartMethodAdd", 0, 0, nil, false},
		{"FinishMethodAdd", 0, 0, nil, false},
		{"ApplyMethodChange", commonv1.ApplyMethodChangeWireMax, 0, &ownerv1.ApplyMethodChangeRequest{Change: worstSigned(2 << 10)}, false},
		{"ListMethodChanges", 0, 0, &ownerv1.ListMethodChangesResponse{Changes: slices.Repeat([]*ownerv1.AppliedMethodChange{{Change: worstSigned(2 << 10), AppliedAt: canon.MaxSafeInt}}, 100)}, true},
		{"ListSignInMethods", 0, 0, worstSignInMethods(), true},
		{"PostClosure", commonv1.PostClosureWireMax, 0, &ownerv1.PostClosureRequest{Closure: worstEntry(2 << 10)}, false},
		{"GetClosure", 0, 0, &ownerv1.GetClosureResponse{Closure: worstEntry(2 << 10)}, true},
		{"BindHostedCA", 0, 0, &ownerv1.BindHostedCAResponse{Result: &ownerv1.BindHostedCAResponse_Binding{Binding: worstBinding()}}, true},
	}
	if want := svc.Methods().Len(); len(tests) != want {
		t.Fatalf("the table has %d methods and OwnerService has %d", len(tests), want)
	}
	for _, tc := range tests {
		t.Run(tc.method, func(t *testing.T) {
			req, res, err := wire.Caps(connect.Spec{Schema: svc.Methods().ByName(protoreflect.Name(tc.method))})
			if err != nil {
				t.Fatal(err)
			}
			wantReq, wantRes := orDefault(tc.req), orDefault(tc.res)
			if req != wantReq || res != wantRes {
				t.Errorf("caps are %d and %d, want %d and %d", req, res, wantReq, wantRes)
			}
			if tc.largest == nil {
				return
			}
			if err := tc.largest.Validate(); err != nil {
				t.Fatalf("the largest message is not a legal one: %v", err)
			}
			b, err := protojson.Marshal(tc.largest)
			if err != nil {
				t.Fatal(err)
			}
			limit := req
			if tc.isAnswer {
				limit = res
			}
			if len(b) > limit {
				t.Errorf("the largest legal message is %d bytes, over its cap of %d", len(b), limit)
			}
		})
	}
}

func TestOwnerChangePageFitsTheListRequestsCap(t *testing.T) {
	page := &ownerv1.OwnerServiceListRequestsResponse{Next: worstCursor()}
	for i := range ownerv1.MaxPage {
		change := worstOwnerChange()
		change.Id = fmt.Sprintf("o-%032x", i)
		page.Requests = append(page.Requests, &ownerv1.ListedRequest{Kind: &ownerv1.ListedRequest_OwnerChange{OwnerChange: change}})
	}
	if err := page.Validate(); err != nil {
		t.Fatalf("the largest page is not a legal one: %v", err)
	}
	b, err := protojson.Marshal(page)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > pageWireMax {
		t.Errorf("a page of the largest owner changes is %d bytes, over the cap of %d", len(b), pageWireMax)
	}
}

func worstOwnerChange() *ownerv1.OwnerChange {
	on := make([]string, 16)
	for i := range on {
		on[i] = "tag:" + strings.Repeat("a", 62) + "." + string(rune('a'+i))
	}
	return &ownerv1.OwnerChange{
		Id: "o-" + strings.Repeat("f", 32), Ts: canon.MaxSafeInt,
		State:  ownerv1.RequestState_REQUEST_STATE_EXPIRED,
		Action: ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_ACCESS_GIVE,
		Agent:  proto.String(strings.Repeat("a", 32)), As: proto.String(strings.Repeat("a", 32)),
		On: on, TtlS: proto.Uint32(policydoc.MaxTTL), SessionKey: "SHA256:" + strings.Repeat("A", 43),
	}
}

func TestGetKeyHandleRequestFitsItsCap(t *testing.T) {
	req := &ownerv1.GetKeyHandleRequest{Tenant: "00000000-0000-4000-8000-000000000000", Fingerprint: "SHA256:" + strings.Repeat("A", 43)}
	if err := req.Validate(); err != nil {
		t.Fatalf("the largest request is not a legal one: %v", err)
	}
	b, err := protojson.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > commonv1.GetKeyHandleWireMax {
		t.Errorf("the largest legal request is %d bytes, over its cap of %d", len(b), commonv1.GetKeyHandleWireMax)
	}
}

func TestBindHostedCARequestFitsItsCap(t *testing.T) {
	job := worstBindJob(t).GetBind()
	req := &ownerv1.BindHostedCARequest{AdminKeys: job.GetAdminKeys(), Threshold: job.GetThreshold(), Nonce: job.GetNonce()}
	if err := req.Validate(); err != nil {
		t.Fatalf("the largest request is not a legal one: %v", err)
	}
	b, err := protojson.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > commonv1.DefaultWireMax {
		t.Errorf("the largest legal request is %d bytes, over its cap of %d", len(b), commonv1.DefaultWireMax)
	}
}

func TestSignUpWorstRequestIsTheSizeThatTheProcedureTableCounts(t *testing.T) {
	const counted = 135_020
	b, err := protojson.Marshal(worstSignUp(t))
	if err != nil {
		t.Fatal(err)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, b); err != nil {
		t.Fatal(err)
	}
	if compact.Len() != counted {
		t.Errorf("the largest legal request is %d bytes without added white space, want the %d that the procedure table counts", compact.Len(), counted)
	}
	if headroom := commonv1.SignUpWireMax - counted; headroom != 4_244 {
		t.Errorf("SignUp's cap leaves %d bytes of headroom over its largest request, want the 4,244 that the procedure table counts", headroom)
	}
}

func TestEventLenBoundsTheJSON(t *testing.T) {
	quotes := strings.Repeat(`"`, 600)
	e := &ownerv1.ActivityEvent{At: canon.MaxSafeInt, Kind: ownerv1.ActivityKind_ACTIVITY_KIND_GRANTS_PUBLISHED,
		Actor: quotes, Subject: quotes, Detail: proto.String(quotes),
		Clear: map[string]string{"key_id": quotes, "serial": quotes}}
	b, err := protojson.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	if n := ownerv1.EventLen(e); n < len(b) {
		t.Errorf("EventLen is %d, below the %d bytes of its JSON", n, len(b))
	}
}

func TestAuditRowLenBoundsTheJSON(t *testing.T) {
	for _, n := range []int{1, 128 << 10} {
		row := make([]byte, n)
		b, err := protojson.Marshal(&ownerv1.ListAuditRowsResponse{Rows: [][]byte{row}})
		if err != nil {
			t.Fatal(err)
		}
		if got := ownerv1.AuditRowLen(row); got < len(b) {
			t.Errorf("AuditRowLen of %d bytes is %d, below the %d bytes of its JSON", n, got, len(b))
		}
	}
}

func TestReportLenBoundsTheJSON(t *testing.T) {
	r := worstStoredReport(commonv1.MaxLoginsDocBytes)
	b, err := protojson.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if n := ownerv1.ReportLen(r); n < len(b) {
		t.Errorf("ReportLen is %d, below the %d bytes of its JSON", n, len(b))
	}
}

func worstStoredReport(payload int) *ownerv1.StoredReport {
	return &ownerv1.StoredReport{Report: worstSigned(payload), ReceivedAt: canon.MaxSafeInt}
}

func worstReportPage() *ownerv1.ListLoginReportsResponse {
	first := worstStoredReport(commonv1.MaxLoginsDocBytes)
	left := ownerv1.MaxReportPage - ownerv1.ReportLen(first) - ownerv1.ReportLen(worstStoredReport(0))
	return &ownerv1.ListLoginReportsResponse{
		Reports: []*ownerv1.StoredReport{first, worstStoredReport(left / 4 * 3)},
		Next:    worstCursor(),
	}
}

const keyListsWireMax = 1664 << 10

func worstKeyListEntry() *commonv1.Entry {
	return &commonv1.Entry{Object: make([]byte, policydoc.MaxKeyList), Sigs: [][]byte{make([]byte, commonv1.MaxSigBytes)}}
}

func worstReveals() []*ownerv1.InviteReveal {
	var out []*ownerv1.InviteReveal
	for i := range agentdoc.MaxSealRecipients {
		out = append(out, &ownerv1.InviteReveal{Device: fmt.Sprintf("d%031d", i), Reveal: make([]byte, agentdoc.NonceSize)})
	}
	return out
}

func worstInvite() *ownerv1.StoredInvite {
	return &ownerv1.StoredInvite{
		Invite:     worstSigned(agentdoc.MaxInvite),
		Seal:       make([]byte, agentdoc.MaxSeal),
		Reveals:    worstReveals(),
		State:      ownerv1.InviteState_INVITE_STATE_JOINED,
		Join:       &commonv1.Entry{Object: make([]byte, 2<<10), Sigs: slices.Repeat([][]byte{make([]byte, commonv1.MaxSigBytes)}, 2)},
		JoinedFrom: proto.String(strings.Repeat("a", 64)),
		Proof:      make([]byte, 32),
	}
}

func worstInviteRow() *ownerv1.InviteRow {
	return &ownerv1.InviteRow{InviteId: strings.Repeat("f", 32), Agent: strings.Repeat("a", 32), State: ownerv1.InviteState_INVITE_STATE_APPROVED, Expires: canon.MaxSafeInt}
}

func worstJoinRequest() *ownerv1.StoredJoinRequest {
	nonce := make([]byte, 32)
	return &ownerv1.StoredJoinRequest{Request: worstSigned(2 << 10), State: ownerv1.JoinRequestState_JOIN_REQUEST_STATE_REVEALED,
		Answer: nonce, Reveal: nonce, Proof: nonce,
		Identity: &ownerv1.JoinIdentity{MethodId: strings.Repeat("f", 32), Method: "google", Email: proto.String(strings.Repeat("a", 252) + "@b")}}
}

func worstSignInMethods() *ownerv1.ListSignInMethodsResponse {
	m := &ownerv1.SignInMethod{Id: strings.Repeat("f", 32), Kind: "passkey", PasskeyLabel: proto.String(strings.Repeat("a", 64)),
		Synced: proto.Bool(true), AddedAt: canon.MaxSafeInt, AddedFrom: proto.String(strings.Repeat("a", 32)), LastUsedAt: proto.Uint64(canon.MaxSafeInt),
		Credential: proto.String(strings.Repeat("A", 1364)), KeyHash: proto.String("sha256:" + strings.Repeat("f", 64))}
	methods := make([]*ownerv1.SignInMethod, 64)
	for i := range methods {
		c := proto.CloneOf(m)
		c.Id = fmt.Sprintf("%032x", i)
		methods[i] = c
	}
	return &ownerv1.ListSignInMethodsResponse{Methods: methods, ProvidersOn: true, AccountCreatedAt: canon.MaxSafeInt}
}

func worstCandidateChange() *ownerv1.CandidateChange {
	return &ownerv1.CandidateChange{Hash: "sha256:" + strings.Repeat("f", 64), Version: canon.MaxSafeInt, Signers: 16, StoredAt: canon.MaxSafeInt}
}

func worstCandidateGrant() *ownerv1.CandidateGrant {
	return &ownerv1.CandidateGrant{Server: strings.Repeat("a", 62) + ".a", Hash: "sha256:" + strings.Repeat("f", 64), Fingerprint: "SHA256:" + strings.Repeat("A", 43)}
}

func worstSignUp(t testing.TB) *ownerv1.SignUpRequest {
	t.Helper()
	lines := make([]string, 24)
	for i := range lines {
		lines[i] = worstKeyLine(t)
	}
	return &ownerv1.SignUpRequest{
		Code:         strings.Repeat("A", 43),
		CodeVerifier: strings.Repeat("v", 128),
		AdminKeys:    lines[:16],
		Threshold:    15,
		ReadKeys:     lines[16:20],
		RecoveryKeys: lines[20:],
		Sigs:         slices.Repeat([][]byte{make([]byte, commonv1.MaxSigBytes)}, 16),
	}
}

const (
	hostJoinSidBytes    = 16
	hostJoinPointBytes  = 32
	hostJoinSecretBytes = 32
	hostJoinTagBytes    = 64
	hostJoinMaxOffer    = 8 << 10
	hostJoinMaxAnswer   = 80 << 10
)

func worstRegisterHostJoin() *ownerv1.RegisterHostJoinRequest {
	return &ownerv1.RegisterHostJoinRequest{Sid: make([]byte, hostJoinSidBytes), Ya: make([]byte, hostJoinPointBytes),
		Offer: make([]byte, hostJoinMaxOffer), PollSecretHash: make([]byte, hostJoinSecretBytes)}
}

func worstGetHostJoinAnswerRequest() *ownerv1.GetHostJoinAnswerRequest {
	longest := ownerv1.HostJoinState_HOST_JOIN_STATE_CONFIRMED
	return &ownerv1.GetHostJoinAnswerRequest{PollSecret: make([]byte, hostJoinSecretBytes), StateWas: &longest}
}

func worstConfirmHostJoin() *ownerv1.ConfirmHostJoinRequest {
	return &ownerv1.ConfirmHostJoinRequest{PollSecret: make([]byte, hostJoinSecretBytes), Outcome: &ownerv1.ConfirmHostJoinRequest_Ta{Ta: make([]byte, hostJoinTagBytes)}}
}

func worstGetHostJoinAnswerResponse() *ownerv1.GetHostJoinAnswerResponse {
	return &ownerv1.GetHostJoinAnswerResponse{State: ownerv1.HostJoinState_HOST_JOIN_STATE_ANSWERED,
		Yb: make([]byte, hostJoinPointBytes), Answer: make([]byte, hostJoinMaxAnswer), Tb: make([]byte, hostJoinTagBytes)}
}

func worstClaimHostJoin() *ownerv1.ClaimHostJoinResponse {
	return &ownerv1.ClaimHostJoinResponse{Claim: ownerv1.HostJoinClaim_HOST_JOIN_CLAIM_CLAIMED,
		Sid: make([]byte, hostJoinSidBytes), Ya: make([]byte, hostJoinPointBytes), Offer: make([]byte, hostJoinMaxOffer), Expires: proto.Uint64(canon.MaxSafeInt)}
}

func worstAnswerHostJoin() *ownerv1.AnswerHostJoinRequest {
	return &ownerv1.AnswerHostJoinRequest{Sid: make([]byte, hostJoinSidBytes), Yb: make([]byte, hostJoinPointBytes), Answer: make([]byte, hostJoinMaxAnswer), Tb: make([]byte, hostJoinTagBytes)}
}

func TestHostJoinWorstMessagesAreTheSizesThatTheProcedureTableCounts(t *testing.T) {
	tests := []struct {
		name    string
		msg     checkedMessage
		counted int
		cap     int
	}{
		{"RegisterHostJoin request", worstRegisterHostJoin(), 11_085, commonv1.RegisterHostJoinWireMax},
		{"GetHostJoinAnswer request", worstGetHostJoinAnswerRequest(), 100, commonv1.HostJoinServerWireMax},
		{"ConfirmHostJoin request", worstConfirmHostJoin(), 157, commonv1.HostJoinServerWireMax},
		{"GetHostJoinAnswer answer", worstGetHostJoinAnswerResponse(), 109_424, commonv1.DefaultWireMax},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.msg.Validate(); err != nil {
				t.Fatalf("the largest message is not a legal one: %v", err)
			}
			b, err := protojson.Marshal(tc.msg)
			if err != nil {
				t.Fatal(err)
			}
			var compact bytes.Buffer
			if err := json.Compact(&compact, b); err != nil {
				t.Fatal(err)
			}
			if compact.Len() != tc.counted {
				t.Errorf("the largest legal message is %d bytes without added white space, want the %d that the procedure table counts", compact.Len(), tc.counted)
			}
			// A writer may add a space after each colon and comma, which the cap leaves room for.
			if spaced := compact.Len() + bytes.Count(compact.Bytes(), []byte(":")) + bytes.Count(compact.Bytes(), []byte(",")); spaced > tc.cap {
				t.Errorf("the largest legal message is %d bytes with a space after each colon and comma, over its cap of %d", spaced, tc.cap)
			}
		})
	}
}

func worstKeyLine(t testing.TB) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) + " "
	return line + strings.Repeat(`\`, names.MaxKeyLine-len(line))
}

func worstAuditPage(t testing.TB) *ownerv1.ListAuditRowsResponse {
	t.Helper()
	const maxRow = 128 << 10
	rows := slices.Repeat([][]byte{make([]byte, maxRow)}, 4)
	left := ownerv1.MaxAuditPage - 4*ownerv1.AuditRowLen(rows[0]) - ownerv1.AuditRowLen(nil)
	rows = append(rows, make([]byte, left/4*3))
	return &ownerv1.ListAuditRowsResponse{
		Head:     &ownerv1.AuditHead{Payload: make([]byte, 256), Sig: make([]byte, commonv1.MaxSigBytes), Key: worstKeyLine(t)},
		FirstSeq: canon.MaxSafeInt,
		Rows:     rows,
	}
}

func worstSigned(payload int) *commonv1.Signed {
	return &commonv1.Signed{Payload: make([]byte, payload), Sig: make([]byte, commonv1.MaxSigBytes)}
}

func orDefault(n int) int {
	if n == 0 {
		return commonv1.DefaultWireMax
	}
	return n
}
