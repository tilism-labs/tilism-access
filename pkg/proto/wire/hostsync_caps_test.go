package wire_test

import (
	"slices"
	"testing"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	commonv1 "github.com/tilism-labs/tlmaccess/pkg/proto/common/v1"
	hostsyncv1 "github.com/tilism-labs/tlmaccess/pkg/proto/hostsync/v1"
	ownerv1 "github.com/tilism-labs/tlmaccess/pkg/proto/owner/v1"
)

func TestHostSyncCapsAreTheFormatCapsAndTheLargestLegalMessagesFit(t *testing.T) {
	svc := hostsyncv1.File_tilism_access_hostsync_v1_hostsync_proto.Services().ByName("HostSyncService")
	checkCaps(t, svc, []capCase{
		{"Report", 0, 0, nil, false},
		{"PostLogins", 0, 0, nil, false},
		{"PostClaims", 0, 0, nil, false},
		{"PostRecords", commonv1.PostRecordsWireMax, 0, nil, false},
		{"Fetch", 0, commonv1.GrantsEntryWireMax, nil, false},
		{"GetPolicy", 0, commonv1.GrantsEntryWireMax, &hostsyncv1.HostSyncServiceGetPolicyResponse{Policy: worstEntry(commonv1.MaxGrantsObject), Head: canon.MaxSafeInt}, true},
		{"ListPending", 0, pageWireMax, &hostsyncv1.HostSyncServiceListPendingResponse{Requests: slices.Repeat([]*ownerv1.AccessRequest{worstAccessRequest()}, ownerv1.MaxPage), Next: worstCursor()}, true},
		{"Approve", 0, 0, &hostsyncv1.HostSyncServiceApproveRequest{Id: "00112233445566778899aabbccddeeff", Cert: make([]byte, ownerv1.MaxCert)}, false},
	})
}
