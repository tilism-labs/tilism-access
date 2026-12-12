package wire_test

import (
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"

	// Every service package is imported, so that the walkers below see its descriptors.
	_ "github.com/tilism-labs/tilism-access/pkg/proto/agent/v1"
	_ "github.com/tilism-labs/tilism-access/pkg/proto/approver/v1"
	_ "github.com/tilism-labs/tilism-access/pkg/proto/ca/v1"
	_ "github.com/tilism-labs/tilism-access/pkg/proto/hostsync/v1"
	_ "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

// zeroOK lists the numeric, boolean and enum fields without presence, with the reason that absent and zero mean the
// same. Every other such field must be proto3 optional.
var zeroOK = map[protoreflect.FullName]string{
	"tilism.access.hostsync.v1.FetchRequest.hold":              "a held call is a hint, and no hold is the same as hold false",
	"tilism.access.owner.v1.PublishPolicyResponse.verdict":     "an unspecified verdict is refused, so absent and unspecified are the same",
	"tilism.access.owner.v1.PublishGrantsResponse.verdict":     "an unspecified verdict is refused, so absent and unspecified are the same",
	"tilism.access.owner.v1.PutHostKeyResponse.verdict":        "an unspecified verdict is refused, so absent and unspecified are the same",
	"tilism.access.owner.v1.PutKeyHandleResponse.verdict":      "an unspecified verdict is refused, so absent and unspecified are the same",
	"tilism.access.owner.v1.RecordResult.verdict":              "an unspecified verdict is refused, so absent and unspecified are the same",
	"tilism.access.owner.v1.Host.state":                        "an unspecified state is refused, so absent and unspecified are the same",
	"tilism.access.owner.v1.Host.enrolled_at":                  "a time of 0 is refused, so absent and 0 are the same",
	"tilism.access.owner.v1.ListHostsRequest.limit":            "a limit of 0 is refused, so absent and 0 are the same",
	"tilism.access.owner.v1.ListActivityRequest.limit":         "a limit of 0 is refused, so absent and 0 are the same",
	"tilism.access.owner.v1.ActivityEvent.at":                  "a time of 0 is refused, so absent and 0 are the same",
	"tilism.access.owner.v1.ActivityEvent.kind":                "an unspecified kind is refused, so absent and unspecified are the same",
	"tilism.access.owner.v1.NarrowRequest.ts":                  "a ts of 0 is refused, so absent and 0 are the same",
	"tilism.access.owner.v1.GetHostReportResponse.received_at": "a time of 0 is refused, so absent and 0 are the same",

	"tilism.access.owner.v1.AccessRequest.state":                   "an unspecified state is refused, so absent and unspecified are the same",
	"tilism.access.owner.v1.PublishPolicyResponse.keylist_refused": "false names the policy, or no refusal, so absent and false are the same",
	"tilism.access.owner.v1.OwnerServiceListRequestsRequest.limit": "a limit of 0 is refused, so absent and 0 are the same",
	"tilism.access.owner.v1.ListInvitesRequest.limit":              "a limit of 0 is refused, so absent and 0 are the same",
	"tilism.access.owner.v1.ApproveRequestResponse.verdict":        "an unspecified verdict is refused, so absent and unspecified are the same",
	"tilism.access.owner.v1.DenyRequestResponse.verdict":           "an unspecified verdict is refused, so absent and unspecified are the same",
	"tilism.access.owner.v1.CreateInviteResponse.verdict":          "an unspecified verdict is refused, so absent and unspecified are the same",
	"tilism.access.owner.v1.RevealInviteResponse.verdict":          "an unspecified verdict is refused, so absent and unspecified are the same",
	"tilism.access.owner.v1.StoredInvite.state":                    "an unspecified state is refused, so absent and unspecified are the same",
	"tilism.access.owner.v1.InviteRow.state":                       "an unspecified state is refused, so absent and unspecified are the same",
	"tilism.access.owner.v1.InviteRow.expires":                     "a time of 0 is refused, so absent and 0 are the same",
	"tilism.access.owner.v1.CancelInviteRequest.reason":            "an unspecified reason is refused, so absent and unspecified are the same",
	"tilism.access.owner.v1.CancelInviteResponse.state":            "an unspecified state is refused, so absent and unspecified are the same",
	"tilism.access.owner.v1.ListLoginReportsRequest.kind":          "an unspecified kind is refused, so absent and unspecified are the same",
	"tilism.access.owner.v1.ListLoginReportsRequest.limit":         "a limit of 0 is refused, so absent and 0 are the same",
	"tilism.access.owner.v1.StoredReport.received_at":              "a time of 0 is refused, so absent and 0 are the same",
	"tilism.access.owner.v1.ListAuditRowsRequest.from_seq":         "0 means from the oldest row held, so absent and 0 are the same",
	"tilism.access.owner.v1.ListAuditRowsRequest.limit":            "a limit of 0 is refused, so absent and 0 are the same",
	"tilism.access.owner.v1.ListAuditRowsResponse.first_seq":       "a first_seq of 0 is refused, so absent and 0 are the same",
	"tilism.access.owner.v1.CandidateChange.version":               "a version of 0 is refused by CheckTime, so absent and 0 are the same",
	"tilism.access.owner.v1.CandidateChange.signers":               "a count of 0 is refused by CheckCount, so absent and 0 are the same",
	"tilism.access.owner.v1.CandidateChange.stored_at":             "a time of 0 is refused by CheckTime, so absent and 0 are the same",
	"tilism.access.owner.v1.ListCandidateGrantsRequest.limit":      "a limit of 0 is refused by CheckPage, so absent and 0 are the same",
	"tilism.access.owner.v1.GetSignUpResponse.offer":               "an unspecified offer is refused, so absent and unspecified are the same",
	"tilism.access.owner.v1.SignUpRequest.threshold":               "a threshold of 0 is refused, so absent and 0 are the same",
	"tilism.access.owner.v1.SignUpResponse.existing_created_at":    "0 is the answer that names a tenant, and an answer that names neither is refused, so absent and 0 are the same",
	"tilism.access.owner.v1.OwnerChange.ts":                        "a ts of 0 is refused, so absent and 0 are the same",
	"tilism.access.owner.v1.OwnerChange.state":                     "an unspecified state is refused, so absent and unspecified are the same",
	"tilism.access.owner.v1.OwnerChange.action":                    "an unspecified action is refused, so absent and unspecified are the same",
	"tilism.access.agent.v1.CreateRequestResponse.verdict":         "an unspecified verdict is refused, so absent and unspecified are the same",
	"tilism.access.agent.v1.ListRequestsRequest.limit":             "a limit of 0 is refused, so absent and 0 are the same",
	"tilism.access.agent.v1.RequestCertResponse.not_after":         "a time of 0 is refused, so absent and 0 are the same",
	"tilism.access.agent.v1.JoinInviteResponse.verdict":            "an unspecified verdict is refused, so absent and unspecified are the same",
	"tilism.access.agent.v1.GetInviteResponse.state":               "an unspecified state is refused, so absent and unspecified are the same",

	"tilism.access.owner.v1.RegisterNotificationsRequest.environment": "an unspecified environment is refused, so absent and unspecified are the same",
	"tilism.access.owner.v1.RegisterNotificationsRequest.ts":          "a ts of 0 is refused by CheckTime, so absent and 0 are the same",
	"tilism.access.owner.v1.UnregisterNotificationsRequest.ts":        "a ts of 0 is refused by CheckTime, so absent and 0 are the same",

	"tilism.access.owner.v1.RegisterHostJoinResponse.expires": "a time of 0 is refused, so absent and 0 are the same",
	"tilism.access.owner.v1.GetHostJoinAnswerResponse.state":  "an unspecified state is refused, so absent and unspecified are the same",
	"tilism.access.owner.v1.ConfirmHostJoinResponse.state":    "an unspecified state is refused, so absent and unspecified are the same",
	"tilism.access.owner.v1.ClaimHostJoinResponse.claim":      "an unspecified claim is refused, so absent and unspecified are the same",
	"tilism.access.owner.v1.AnswerHostJoinResponse.state":     "an unspecified state is refused, so absent and unspecified are the same",
	"tilism.access.owner.v1.WaitHostJoinResponse.state":       "an unspecified state is refused, so absent and unspecified are the same",
	"tilism.access.owner.v1.CancelHostJoinResponse.state":     "an unspecified state is refused, so absent and unspecified are the same",

	"tilism.access.owner.v1.StoredJoinRequest.state":                      "an unspecified state is refused, so absent and unspecified are the same",
	"tilism.access.owner.v1.CreateJoinRequestResponse.verdict":            "an unspecified verdict is refused, so absent and unspecified are the same",
	"tilism.access.owner.v1.AnswerJoinRequestResponse.verdict":            "an unspecified verdict is refused, so absent and unspecified are the same",
	"tilism.access.owner.v1.RevealJoinRequestResponse.verdict":            "an unspecified verdict is refused, so absent and unspecified are the same",
	"tilism.access.owner.v1.CancelJoinRequestRequest.reason":              "an unspecified reason is refused, so absent and unspecified are the same",
	"tilism.access.owner.v1.CancelJoinRequestResponse.state":              "an unspecified state is refused, so absent and unspecified are the same",
	"tilism.access.owner.v1.ProveJoinRequestResponse.verdict":             "an unspecified verdict is refused, so absent and unspecified are the same",
	"tilism.access.owner.v1.RedeemJoinCodeResponse.head_version":          "a version of 0 is refused by CheckTime, so absent and 0 are the same",
	"tilism.access.owner.v1.RedeemJoinCodeResponse.created_at":            "a time of 0 is refused by CheckTime, so absent and 0 are the same",
	"tilism.access.owner.v1.JoinBlock.blocked_at":                         "a time of 0 is refused by CheckTime, so absent and 0 are the same",
	"tilism.access.owner.v1.ApplyMethodChangeResponse.verdict":            "an unspecified verdict is refused, so absent and unspecified are the same",
	"tilism.access.owner.v1.AppliedMethodChange.applied_at":               "a time of 0 is refused by CheckTime, so absent and 0 are the same",
	"tilism.access.owner.v1.ListSignInMethodsResponse.providers_on":       "false says that the provider methods are off, so absent and false are the same",
	"tilism.access.owner.v1.ListSignInMethodsResponse.account_created_at": "a time of 0 is refused by CheckTime, so absent and 0 are the same",
	"tilism.access.owner.v1.SignInMethod.added_at":                        "a time of 0 is refused by CheckTime, so absent and 0 are the same",
	"tilism.access.owner.v1.SignInMethod.this_session":                    "true is refused on every OwnerService call, so absent and false are the same",
	"tilism.access.owner.v1.PostClosureResponse.verdict":                  "an unspecified verdict is refused, so absent and unspecified are the same",
	"tilism.access.owner.v1.PostClosureResponse.deleted":                  "false says that the tenant is not gone, so absent and false are the same",
	"tilism.access.agent.v1.ProveInviteResponse.verdict":                  "an unspecified verdict is refused, so absent and unspecified are the same",

	"tilism.access.hostsync.v1.HostSyncServiceGetPolicyRequest.version": "a version of 0 is refused by CheckTime, so absent and 0 are the same",
	"tilism.access.hostsync.v1.HostSyncServiceGetPolicyResponse.head":   "a head of 0 is refused by CheckTime, so absent and 0 are the same",
	"tilism.access.hostsync.v1.HostSyncServiceListPendingRequest.limit": "a limit of 0 is refused, so absent and 0 are the same",
	"tilism.access.hostsync.v1.HostSyncServiceApproveResponse.verdict":  "an unspecified verdict is refused, so absent and unspecified are the same",

	"tilism.access.approver.v1.ListPendingRequest.limit":       "a limit of 0 is refused, so absent and 0 are the same",
	"tilism.access.approver.v1.ListPendingGrantsRequest.limit": "a limit of 0 is refused, so absent and 0 are the same",
	"tilism.access.approver.v1.ApproveResponse.verdict":        "an unspecified verdict is refused, so absent and unspecified are the same",
	"tilism.access.approver.v1.CosignResponse.verdict":         "an unspecified verdict is refused, so absent and unspecified are the same",

	"tilism.access.ca.v1.BindJob.threshold":                "a threshold of 0 is refused, so absent and 0 are the same",
	"tilism.access.owner.v1.BindHostedCARequest.threshold": "a threshold of 0 is refused, so absent and 0 are the same",
}

func ourFiles(t *testing.T) []protoreflect.FileDescriptor {
	t.Helper()
	var out []protoreflect.FileDescriptor
	protoregistry.GlobalFiles.RangeFiles(func(fd protoreflect.FileDescriptor) bool {
		if strings.HasPrefix(string(fd.Package()), "tilism.access.") {
			out = append(out, fd)
		}
		return true
	})
	if len(out) == 0 {
		t.Fatal("no Tilism Access file is registered in this test")
	}
	return out
}

func methods(t *testing.T) []protoreflect.MethodDescriptor {
	t.Helper()
	var out []protoreflect.MethodDescriptor
	for _, fd := range ourFiles(t) {
		for i := range fd.Services().Len() {
			ms := fd.Services().Get(i).Methods()
			for j := range ms.Len() {
				out = append(out, ms.Get(j))
			}
		}
	}
	if len(out) == 0 {
		t.Fatal("no Tilism Access service is registered in this test")
	}
	return out
}

func messages(t *testing.T) []protoreflect.MessageDescriptor {
	t.Helper()
	var out []protoreflect.MessageDescriptor
	var add func(ms protoreflect.MessageDescriptors)
	add = func(ms protoreflect.MessageDescriptors) {
		for i := range ms.Len() {
			out = append(out, ms.Get(i))
			add(ms.Get(i).Messages())
		}
	}
	for _, fd := range ourFiles(t) {
		add(fd.Messages())
	}
	return out
}

func TestEveryProcedureIsUnary(t *testing.T) {
	for _, m := range methods(t) {
		if m.IsStreamingClient() || m.IsStreamingServer() {
			t.Errorf("%s streams, and every procedure here is unary", m.FullName())
		}
	}
}

func TestEveryRequestAndResponseTypeHasValidate(t *testing.T) {
	for _, m := range methods(t) {
		for _, md := range []protoreflect.MessageDescriptor{m.Input(), m.Output()} {
			mt, err := protoregistry.GlobalTypes.FindMessageByName(md.FullName())
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := mt.New().Interface().(interface{ Validate() error }); !ok {
				t.Errorf("%s has no Validate method", md.FullName())
			}
		}
	}
}

func TestEveryFieldWhereZeroDiffersFromAbsentHasPresence(t *testing.T) {
	for _, md := range messages(t) {
		if md.IsMapEntry() {
			continue
		}
		for i := range md.Fields().Len() {
			f := md.Fields().Get(i)
			switch k := f.Kind(); {
			case k == protoreflect.MessageKind || k == protoreflect.GroupKind:
			case k == protoreflect.StringKind || k == protoreflect.BytesKind:
			case f.IsList() || f.IsMap() || f.HasPresence() || zeroOK[f.FullName()] != "":
			default:
				t.Errorf("%s is %s and has no presence, so absent and zero look the same", f.FullName(), k)
			}
		}
	}
}

func TestEncodedLenBoundsTheJSON(t *testing.T) {
	for name, e := range map[string]*commonv1.Entry{
		"largest record": worstEntry(commonv1.MaxRecordObject),
		"small record":   {Object: []byte("x"), Sigs: [][]byte{[]byte("s")}},
	} {
		t.Run(name, func(t *testing.T) {
			b, err := protojson.Marshal(e)
			if err != nil {
				t.Fatal(err)
			}
			if n := commonv1.EncodedLen(e); n < len(b) {
				t.Errorf("EncodedLen is %d, below the %d bytes of its JSON", n, len(b))
			}
		})
	}
	if n := commonv1.EncodedLen(worstEntry(commonv1.MaxRecordObject)); n > commonv1.RecordEntryWireMax {
		t.Errorf("the largest record counts %d, over the %d cap of 1 record entry", n, commonv1.RecordEntryWireMax)
	}
}

func worstEntry(object int) *commonv1.Entry {
	e := &commonv1.Entry{Object: make([]byte, object)}
	for range commonv1.MaxEntrySigs {
		e.Sigs = append(e.Sigs, make([]byte, commonv1.MaxSigBytes))
	}
	return e
}
