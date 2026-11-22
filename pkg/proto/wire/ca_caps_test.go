package wire_test

import (
	"crypto/ed25519"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
	cav1 "github.com/tilism-labs/tilism-access/pkg/proto/ca/v1"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
)

func TestCACapsAreTheFormatCapsAndTheLargestLegalMessagesFit(t *testing.T) {
	records := &cav1.GetRecordsResponse{}
	for total := 0; ; {
		e := worstEntry(commonv1.MaxRecordObject)
		if total += commonv1.EncodedLen(e); total > commonv1.MaxRecordBatch {
			break
		}
		records.Entries = append(records.Entries, e)
	}
	svc := cav1.File_tilism_access_ca_v1_ca_proto.Services().ByName("CAService")
	checkCaps(t, svc, []capCase{
		{"Lease", 0, 0, nil, false},
		{"Poll", 0, pageWireMax, &cav1.PollResponse{Jobs: slices.Repeat([]*cav1.Job{worstBindJob(t)}, cav1.MaxJobs)}, true},
		{"PostResult", 0, 0, &cav1.PostResultRequest{LeaseId: strings.Repeat("f", 32), Key: worstHash, Result: &cav1.PostResultRequest_Binding{Binding: worstBinding()}}, false},
		{"GetPolicy", 0, commonv1.GrantsEntryWireMax, &cav1.CAServiceGetPolicyResponse{Policy: worstEntry(commonv1.MaxGrantsObject)}, true},
		{"GetRecords", 0, 0, records, true},
	})
}

func worstBinding() *commonv1.Entry {
	return &commonv1.Entry{Object: make([]byte, cav1.MaxBindingDoc), Sigs: [][]byte{make([]byte, commonv1.MaxSigBytes), make([]byte, commonv1.MaxSigBytes)}}
}

const worstHash = "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"

func worstBindJob(t *testing.T) *cav1.Job {
	t.Helper()
	var lines []string
	for i := range 16 {
		seed := make([]byte, ed25519.SeedSize)
		seed[0] = byte(i)
		k, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(seed).Public())
		if err != nil {
			t.Fatal(err)
		}
		line := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(k)), "\n") + " a"
		lines = append(lines, line+strings.Repeat(`\`, names.MaxKeyLine-len(line)-1)+"a")
	}
	return &cav1.Job{Key: worstHash, Work: &cav1.Job_Bind{Bind: &cav1.BindJob{Tenant: "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", AdminKeys: lines, Threshold: 15, Nonce: slices.Repeat([]byte{0xff}, cav1.NonceLen)}}}
}
