package publish

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func agentOf(scope string, entries ...bundle.Target) retiredRecord {
	return retiredRecord{id: "sha256:" + strings.Repeat("a", 64), rev: bundle.Revocation{Role: "agent", Scope: scope, Add: bundle.NewList(entries...)}}
}

func keyEntries(t *testing.T, n int) []bundle.Target {
	t.Helper()
	var out []bundle.Target
	for range n {
		out = append(out, bundle.Target{Key: keyLineOf(t)})
	}
	return out
}

func fingerprint(t *testing.T, line string) string {
	t.Helper()
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	return ssh.FingerprintSHA256(pub)
}

func TestARetireIsDescribedByTheEntriesThatItEndsAndTheServersThatTheyStopOn(t *testing.T) {
	t.Parallel()
	key, ca := keyLineOf(t), keyLineOf(t)
	fpKey, fpCA := fingerprint(t, key), fingerprint(t, ca)
	serverRecords := func(servers int) []retiredRecord {
		var recs []retiredRecord
		for i := range servers {
			recs = append(recs, agentOf(fmt.Sprintf("server:s%02d", i+1), keyEntries(t, 17/servers+1)...))
		}
		return recs
	}
	tests := []struct {
		name string
		recs []retiredRecord
		want []string
	}{
		{"a key of tenant scope", []retiredRecord{agentOf("tenant", bundle.Target{Key: key})},
			[]string{"the key " + fpKey + " (agent record) regains every login it gives on every server of the tenant"}},
		{"a certificate by serial, of 1 server", []retiredRecord{agentOf("server:web1", bundle.Target{CA: ca, Serial: 7})},
			[]string{"certificate 7 under the key " + fpCA + " (agent record) regains its logins on web1"}},
		{"a certificate by ID", []retiredRecord{agentOf("tenant", bundle.Target{CA: ca, ID: "run-1"})},
			[]string{"ID entry 1 of record 1 under the key " + fpCA + " (agent record) regains their logins on every server of the tenant"}},
		{"a principal of a CA, and its line that forces a command", []retiredRecord{agentOf("tenant", bundle.Target{CA: ca, Principal: "deploy"}, bundle.Target{CA: ca, Principal: "deploy", Command: "ls -l"})},
			[]string{"deploy (agent record) regains every line of the key " + fpCA + " on every server of the tenant", "deploy's forced-command line under the key " + fpCA + " (agent record) regains its logins on every server of the tenant"}},
		{"2 lines of 1 principal under 1 CA, named by their places", []retiredRecord{agentOf("tenant", bundle.Target{CA: ca, Principal: "deploy", Command: "ls -l"}, bundle.Target{CA: ca, Principal: "deploy", Command: "id"})},
			[]string{"line entry 1 of record 1 under the key " + fpCA + " (agent record) regains its logins on every server of the tenant; line entry 2 of record 1 under the key " + fpCA + " (agent record) regains its logins on every server of the tenant"}},
		{"16 entries lead with no count headline", []retiredRecord{agentOf("tenant", keyEntries(t, 16)...)}, nil},
		{"17 entries of tenant scope", []retiredRecord{agentOf("tenant", keyEntries(t, 17)...)},
			[]string{"17 revocations stop when this record takes effect, giving back access that 17 revocation entries took away on every server of the tenant"}},
		{"17 entries on 8 servers name them", serverRecords(8),
			[]string{"on s01, s02, s03, s04, s05, s06, s07, s08"}},
		{"entries on 9 servers are counted", serverRecords(9),
			[]string{"giving back access that", "on 9 servers"}},
		{"a tenant record among server records is every server", append(serverRecords(9), agentOf("tenant", bundle.Target{Key: key})),
			[]string{"on every server of the tenant"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := describeRetires(nil, tc.recs)
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range tc.want {
				if !strings.Contains(got, want) {
					t.Errorf("the description is\n%s\nwant it to hold %q", got, want)
				}
			}
			entries := 0
			for _, r := range tc.recs {
				entries += r.rev.Add.Len()
			}
			if counted := strings.Contains(got, "revocations stop when this record takes effect"); counted != (entries > maxHeadlines) {
				t.Errorf("the description counts its entries: %v, with %d entries", counted, entries)
			}
			if !strings.Contains(got, " regains ") || strings.Count(got, "\n") > 1 {
				t.Errorf("the description is\n%s\nwant a headline for each entry, in 1 line after the count headline", got)
			}
		})
	}
}

func TestARetireOfARecordThatHoldsARetireOrNoEntryIsNotDescribed(t *testing.T) {
	t.Parallel()
	retiring := agentOf("tenant", bundle.Target{Key: keyLineOf(t)})
	retiring.rev.Retire = bundle.NewList("sha256:" + strings.Repeat("b", 64))
	for name, rec := range map[string]retiredRecord{"a record that holds a retire": retiring, "a record with no entry": agentOf("tenant")} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := describeRetires(nil, []retiredRecord{rec}); !errors.Is(err, errNotDescribed) {
				t.Errorf("describeRetires = %v, want %v", err, errNotDescribed)
			}
		})
	}
}

func TestAServerLineTakesTheFirstOf4FormsThatFits(t *testing.T) {
	t.Parallel()
	all := make([]string, 20)
	for i := range all {
		all[i] = fmt.Sprintf("s%02d", i+1)
	}
	for _, row := range []struct {
		name                    string
		named, judged, unjudged int
		later, complement       bool
		want                    string
	}{
		{"form 1", 20, 20, 0, true, false, "every server of the tenant"},
		{"form 1 never holds with an unjudged server", 19, 19, 1, true, false, "19 servers and every server enrolled later"},
		{"form 2 at 8 servers", 8, 20, 0, false, false, "s01, s02, s03, s04, s05, s06, s07, s08"},
		{"form 2 at 8 servers and later", 8, 20, 0, true, false, "s01, s02, s03, s04, s05, s06, s07, s08, every server enrolled later"},
		{"form 2 at no server and later", 0, 20, 0, true, false, "every server enrolled later"},
		{"form 3 with 1 server left out", 9, 10, 0, false, true, "every judged server of its scope but s10"},
		{"form 3 with none left out", 9, 9, 0, false, true, "every judged server of its scope"},
		{"form 3 of a tenant names the unjudged server it leaves out", 9, 9, 1, true, true, "every server of the tenant but s10"},
		{"form 3 is withheld from a line that takes none", 9, 10, 0, false, false, "9 servers"},
		{"form 4 at 9 servers", 9, 18, 0, false, true, "9 servers"},
		{"form 4 and later", 9, 20, 0, true, false, "9 servers and every server enrolled later"},
	} {
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			r := serverReach{named: slices.Clone(all[:row.named]), judged: all[:row.judged], unjudged: all[row.judged : row.judged+row.unjudged], later: row.later, complement: row.complement}
			if got := serversText(r); got != row.want {
				t.Errorf("serversText = %q, want %q", got, row.want)
			}
		})
	}
}
