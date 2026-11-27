package signertest

import (
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const recordTenant = "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74"

func ownerRecord(t *testing.T, ids ...string) []byte {
	t.Helper()
	_, raw, err := bundle.NewRevocationDraft(bundle.KindRevokeOwner, bundle.Revocation{
		Tenant: recordTenant, Role: "owner", Scope: "tenant", TS: 1_700_000_000, Retire: bundle.NewList(ids...)})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// `sign-record` takes its steps in order, and a request that fails one is answered before any approval is logged.
func TestSignRecordChecksTheFramingTheNamespaceAndTheNamedRecords(t *testing.T) {
	first, second := []byte("the first named record"), []byte("the second named record")
	one, two := bundle.RecordID(first), bundle.RecordID(second)
	msg := ownerRecord(t, one, two)
	preimage := sshsig.Preimage(bundle.NamespaceRevokeOwner, msg)
	const framing, refused = "bad sign-record framing", "refusing to sign this record"
	for _, row := range []struct {
		name  string
		stdin []byte
		want  string
	}{
		{"a request in order", chunked(preimage, msg, first, second), ""},
		{"a record that names 1 record twice takes it once", chunked(
			sshsig.Preimage(bundle.NamespaceRevokeOwner, ownerRecord(t, one, one)), ownerRecord(t, one, one), first), ""},
		{"a request whose last chunk is longer than the input", append(chunked(preimage, msg), 0, 0, 1, 0, 'x'), framing},
		{"a request of only the preimage", chunked(preimage), framing},
		{"a preimage of another namespace", chunked(sshsig.Preimage(policydoc.Namespace, msg), msg, first, second), framing},
		{"a preimage that hashes another message", chunked(sshsig.Preimage(bundle.NamespaceRevokeOwner, []byte("another")), msg, first, second), framing},
		{"a message that is no owner record", chunked(sshsig.Preimage(bundle.NamespaceRevokeOwner, []byte("no record")), []byte("no record")), refused},
		{"a named record that is missing", chunked(preimage, msg, first), refused},
		{"a named record too many", chunked(preimage, msg, first, second, []byte("a third")), refused},
		{"the named records out of order", chunked(preimage, msg, second, first), refused},
		{"a named record that does not hash to its ID", chunked(preimage, msg, first, []byte("another record")), refused},
	} {
		t.Run(row.name, func(t *testing.T) {
			state := t.TempDir()
			t.Setenv(StateEnv, state)
			status, stdout, stderr := serve([]string{"sign-record"}, row.stdin)
			approved, err := Approvals(state)
			if err != nil {
				t.Fatal(err)
			}
			if row.want == "" {
				if status != 0 || strings.Count(stdout, "\n") != 1 || !slices.Equal(approved, []string{"sign-record"}) {
					t.Errorf("status %d, stdout %q, stderr %q, approvals %v, want 1 signature line and 1 approval", status, stdout, stderr, approved)
				}
				return
			}
			if status != 1 || stdout != "" || !strings.HasPrefix(stderr, row.want) || len(approved) != 0 {
				t.Errorf("status %d, stdout %q, stderr %q, approvals %v, want status 1, nothing signed, no approval and stderr from %q", status, stdout, stderr, approved, row.want)
			}
		})
	}
}
