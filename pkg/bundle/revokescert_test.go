package bundle

import (
	"testing"

	"github.com/tilism-labs/tilism-access/internal/names"
)

func TestRevokesCertMatchesEachEntryKindUnderTheCertificatesCAOnly(t *testing.T) {
	g := revGrants()
	owner := func(add ...Target) Record { return mustAdmit(t, g, nil, record("owner", add...), 1) }
	for _, row := range []struct {
		name string
		key  string
		recs []Record
		want bool
	}{
		{"a key entry on the agent's key", "", []Record{owner(Target{Key: testKey(4)})}, true},
		// A FIDO twin of another application is in none of the forms that Revoke lists, so only its secret matches.
		{"a key entry on the agent's key, for a certificate of its FIDO twin", testFIDOTwinFor(testKey(4), "ssh:other"), []Record{owner(Target{Key: testKey(4)})}, true},
		{"a key entry on the CA", "", []Record{owner(Target{Key: testKey(5)})}, true},
		{"a serial entry", "", []Record{owner(Target{CA: testKey(5), Serial: 77})}, true},
		{"an ID entry on the agent", "", []Record{owner(Target{CA: testKey(5), ID: "agent-m"})}, true},
		{"a principal entry", "", []Record{owner(Target{CA: testKey(5), Principal: "logs@s2"})}, true},
		{"a line entry with the certificate's command", "", []Record{owner(Target{CA: testKey(5), Principal: "logs@s2", Command: "/bin/a"})}, true},
		{"a line entry with another command", "", []Record{owner(Target{CA: testKey(5), Principal: "logs@s2", Command: "/bin/b"})}, false},
		{"a principal entry on another host", "", []Record{owner(Target{CA: testKey(5), Principal: "logs@s3"})}, false},
		{"a serial entry under another CA", "", []Record{owner(Target{CA: testKey(8), Serial: 77})}, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			key := pub(4)
			if row.key != "" {
				var err error
				if key, err = names.KeyLine(row.key); err != nil {
					t.Fatal(err)
				}
			}
			q := CertQuery{CA: pub(5), Key: key, Serial: 77, ID: "agent-m", Principal: "logs@s2", Command: "/bin/a"}
			if got := Revoke(g, row.recs, hostNow).RevokesCert(q); got != row.want {
				t.Errorf("RevokesCert = %v; want %v", got, row.want)
			}
		})
	}
}
