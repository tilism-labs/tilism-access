package report

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

const testTenant = "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74"

const (
	testHost    = "s2"
	testNonce   = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testHash    = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	testSyncKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBG3c9B02GKG5KwL91+XmbQZXmD7Oidj0C2I6UMoiCqV testvectors-ed25519\n"
)

func noRecords(t testing.TB) bundle.Set {
	t.Helper()
	s, err := bundle.DigestOf(bundle.Grants{Tenant: testTenant, Server: testHost}, nil, time.Unix(1_700_000_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func baseApplied(t testing.TB) Applied {
	return Applied{Host: testHost, Build: "1.4.0+3f2a9c1", Hash: testHash, Version: 2, Records: noRecords(t), Mark: 1_700_000_050,
		FetcherKey: []byte(testSyncKey), Caps: []string{"routine-accounts"}, RoutineAccounts: []string{"deploy"}, Denial: DenialInForce}
}

func TestBuildAppliedCarriesTheHostsStateInTheFormatsOwnTypes(t *testing.T) {
	in := baseApplied(t)
	in.Expired, in.RolledBack, in.Dangers = true, true, []string{"account web: no delegated principals"}
	in.Rejected = &Rejected{Hash: testHash, Version: 3, Why: errors.New("a document\nthat chains wrongly")}
	raw, err := BuildApplied(in, testNonce, 1_700_000_100)
	if err != nil {
		t.Fatal(err)
	}
	got, err := hostreport.DecodeApplied(raw)
	if err != nil {
		t.Fatal(err)
	}
	want := hostreport.AppliedReport{
		Build: in.Build, Caps: bundle.NewList("routine-accounts", capNetworkDenied), Expired: true, FetcherKey: strings.TrimSuffix(testSyncKey, "\n"),
		Hash: testHash, Host: testHost, Nonce: testNonce, Records: in.Records.Digest(), RecordsCount: 0,
		Refused:         bundle.NewList(hostreport.Refusal{Kind: kindRender, Text: "account web: no delegated principals"}),
		Rejected:        hostreport.Rejection{Hash: testHash, Text: "a document?that chains wrongly", Version: 3},
		RolledBack:      true,
		RoutineAccounts: bundle.NewList("deploy"), TimeMark: 1_700_000_050, TS: 1_700_000_100, Version: 2,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("decoded report = %+v\nwant %+v", got, want)
	}
}

func TestBuildAppliedRefusesWhatTheFormatsDecoderRefuses(t *testing.T) {
	for _, c := range []struct {
		name           string
		mutate         func(*Applied)
		wantFetcherKey bool
	}{
		{"records that pkg/bundle never computed", func(in *Applied) { in.Records = bundle.Set{} }, false},
		{"a fetcher key that is not sync's ed25519 key", func(in *Applied) { in.FetcherKey = []byte("junk") }, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			in := baseApplied(t)
			c.mutate(&in)
			raw, err := BuildApplied(in, testNonce, 1_700_000_100)
			if err == nil || errors.Is(err, ErrFetcherKey) != c.wantFetcherKey {
				t.Errorf("BuildApplied = %s, %v; want a refusal, and ErrFetcherKey only for the key (%v)", raw, err, c.wantFetcherKey)
			}
		})
	}
}

func TestAppliedReportKeepsToTheDecodersCaps(t *testing.T) {
	in := baseApplied(t)
	long := strings.Repeat("\x00é", 1000)
	for range 20 {
		in.Dangers = append(in.Dangers, long)
	}
	in.InboxLeft, in.InboxUnread, in.LoginsLost, in.Denial = 2, 3, 4, DenialOff
	in.Rejected = &Rejected{Hash: testHash, Version: 3, Why: errors.New(long)}
	raw, err := BuildApplied(in, testNonce, 1_700_000_100)
	if err != nil {
		t.Fatalf("BuildApplied: %v", err)
	}
	r, err := hostreport.DecodeApplied(raw)
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, f := range r.Refused.All() {
		kinds = append(kinds, f.Kind)
	}
	if want := []string{kindRender, kindRender, kindRender, kindMore, kindInbox, kindInbox, kindLogin, kindDenialOff}; !reflect.DeepEqual(kinds, want) {
		t.Errorf("refusal kinds = %v; want %v, the 4 counted notices kept and 1 line for the dangers that did not fit", kinds, want)
	}
	if text := r.Refused.At(3).Text; !strings.HasPrefix(text, "17 more") {
		t.Errorf("the overflow notice says %q; want it to count the 17 dangers that were cut", text)
	}
}

func TestAReportHasTheDenialCapOrAnInForceNoticeNeverBothNorNeither(t *testing.T) {
	for _, d := range []Denial{DenialUnknown, DenialInForce, DenialOff, DenialResidual} {
		in := baseApplied(t)
		in.Denial = d
		raw, err := BuildApplied(in, testNonce, 1_700_000_100)
		if err != nil {
			t.Fatalf("Denial %d: %v", d, err)
		}
		r, err := hostreport.DecodeApplied(raw)
		if err != nil {
			t.Fatal(err)
		}
		notices := 0
		for _, f := range r.Refused.All() {
			if strings.HasPrefix(f.Kind, "network-denial-") {
				notices++
			}
		}
		wantNotices := 1
		if d == DenialInForce {
			wantNotices = 0
		}
		if hasCap := canon.ListHas(r.Caps, capNetworkDenied); hasCap != (d == DenialInForce) || notices != wantNotices {
			t.Errorf("Denial %d: the cap is %v with %d denial notices; want the cap for DenialInForce alone, and 1 notice for every other", d, hasCap, notices)
		}
	}
}

func TestARefusalWithNoVersionIsTheFirstNoticeOfAFullReport(t *testing.T) {
	in := baseApplied(t)
	for range 20 {
		in.Dangers = append(in.Dangers, "a line the render left out")
	}
	in.Rejected = &Rejected{Hash: testHash, Why: errors.New("reverted")}
	raw, err := BuildApplied(in, testNonce, 1_700_000_100)
	if err != nil {
		t.Fatalf("BuildApplied: %v", err)
	}
	r, err := hostreport.DecodeApplied(raw)
	if err != nil {
		t.Fatal(err)
	}
	if first := r.Refused.At(0); first.Kind != kindRejected || !strings.Contains(first.Text, testHash) || r.Rejected != (hostreport.Rejection{}) {
		t.Errorf("the first notice is %+v and rejected %+v; want the refusal of %s first and no rejected", first, r.Rejected, testHash)
	}
}
