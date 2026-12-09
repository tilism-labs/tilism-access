//go:build unix

package report

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

func TestRolledBackHoldsWhileTheHostRunsLessThanItLastReported(t *testing.T) {
	const other = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	last := hostreport.AppliedReport{Hash: testHash, Version: 5}
	marked := hostreport.AppliedReport{Hash: testHash, Version: 5, RolledBack: true}
	for _, c := range []struct {
		name    string
		last    hostreport.AppliedReport
		had     bool
		hash    string
		version uint64
		want    bool
	}{
		{"a host with no earlier report has not rolled back", hostreport.AppliedReport{}, false, "", 0, false},
		{"the document that the last report named is no roll back", last, true, testHash, 5, false},
		{"a newer document is no roll back", last, true, other, 6, false},
		{"an older document than the last report named is a roll back", last, true, other, 4, true},
		{"no document after a report that named one is a roll back", last, true, "", 0, true},
		{"a roll back stays while the host runs the document that the last report named", marked, true, testHash, 5, true},
		{"a document that applies after a roll back ends it", marked, true, other, 6, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := RolledBack(c.last, c.had, c.hash, c.version); got != c.want {
				t.Errorf("RolledBack = %v, want %v", got, c.want)
			}
		})
	}
}

func TestReissueKeepsTheMarkAndDigestAndRenewsOnlyTheNonceTsAndFetcherKey(t *testing.T) {
	const newKey = "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBIozP9zGs/HQOVqDuX9ibptqOupXFhaWksFOuTjm4ymJq3a4EVTlBBfg3Xo4gny2OMUaFt4TfIk7V+csIOgm6WHhRMT3AGmLSx7sWjrdzTzhxb9Kz2QFFgLodkMWdWCrug== rotated\n"
	in := baseApplied(t)
	in.Dangers, in.RolledBack = []string{"account web: no delegated principals"}, true
	raw, err := BuildApplied(in, testNonce, 1_700_000_100)
	if err != nil {
		t.Fatal(err)
	}
	last, err := hostreport.DecodeApplied(raw)
	if err != nil {
		t.Fatal(err)
	}
	out := &fakeOutbox{nextTS: 1_700_000_201}
	if err := (Publisher{out, sealer}).Reissue(last, LoginRun{}, nil, CA{}, []byte(newKey), time.Unix(1_700_000_200, 0)); err != nil {
		t.Fatal(err)
	}
	payload, ok := cutNamespace(out.applied, hostreport.NamespaceApplied)
	if !ok {
		t.Fatalf("the reissued report was sealed as %q", out.applied)
	}
	got, err := hostreport.DecodeApplied(payload)
	if err != nil {
		t.Fatal(err)
	}
	want := last
	want.FetcherKey, want.Nonce, want.TS = strings.TrimSuffix(newKey, "\n"), out.nonce, 1_700_000_201
	if got.Nonce == last.Nonce || !reflect.DeepEqual(got, want) {
		t.Errorf("reissued report = %+v\nwant %+v, with a nonce other than %q", got, want, last.Nonce)
	}
}

func TestAReissueCarriesItsOwnLoginStepAndServerAccountsAndCAAndNotTheOnesItCopies(t *testing.T) {
	none := func(string) bool { return false }
	in := baseApplied(t)
	in.Logins = LoginRun{Seq: 3, Read: true, Proof: true}
	in.ServerAccounts = &ServerAccounts{Listed: []string{"web"}, Created: none}
	in.CA = CA{Pair: testCAPair(t), Signs: true, Fault: hostreport.Refusal{Kind: hostreport.KindCAStart, Text: "the start failed"}}
	raw, err := BuildApplied(in, testNonce, 1_700_000_100)
	if err != nil {
		t.Fatal(err)
	}
	last, err := hostreport.DecodeApplied(raw)
	if err != nil || !canon.ListHas(last.Caps, hostreport.CapLoginProof) {
		t.Fatalf("the report to reissue has caps %v (%v); want login-proof among them", last.Caps, err)
	}
	out := &fakeOutbox{nextTS: 1_700_000_201}
	read := &ServerAccounts{Listed: []string{"backup"}, Unlisted: true, Created: none}
	if err := (Publisher{out, sealer}).Reissue(last, LoginRun{Err: errors.New("exit status 1")}, read, CA{}, []byte(testSyncKey), time.Unix(1_700_000_200, 0)); err != nil {
		t.Fatal(err)
	}
	payload, _ := cutNamespace(out.applied, hostreport.NamespaceApplied)
	got, err := hostreport.DecodeApplied(payload)
	if err != nil || canon.ListHas(got.Caps, hostreport.CapLoginProof) || got.LoginSeq != 0 || loginNotice(got) != kindLogin {
		t.Errorf("the reissue has caps %v, login_seq %d and the login notice %q (%v); want no cap, no login_seq and the failed read told",
			got.Caps, got.LoginSeq, loginNotice(got), err)
	}
	if accounts := serverAccounts(got); !slices.Equal(accounts, []string{"backup"}) || !got.ServerAccountsCut {
		t.Errorf("the reissue has server_accounts %q and cut %v; want the one-shot's read, backup and cut", accounts, got.ServerAccountsCut)
	}
	if got.CAPub != "" || canon.ListHas(got.Caps, hostreport.CapRoutineCA) || caNotice(got) != (hostreport.Refusal{}) {
		t.Errorf("the reissue has ca_pub %q, caps %v and the CA's notice %+v; want the one-shot's word, no pair", got.CAPub, got.Caps, caNotice(got))
	}
}
