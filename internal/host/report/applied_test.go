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
	testSyncKey = "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBIv2Fw8GulN7aoC4EC3wIkL+ijzbltzxZeMf4aqi795Clqe5f2hRYDpd8yCRtBihAjO8PXI2u8gvEdbdFLVul0qd1k67qp0HZNwKZxKbFu6L58AANXMhuYDrLKc9bDV8rA== testvectors-ecdsa-p384\n"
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
		{"a fetcher key that is not a key line", func(in *Applied) { in.FetcherKey = []byte("junk") }, true},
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
	const ts = 1_700_000_100
	in := baseApplied(t)
	long := strings.Repeat("\x00é", 1000)
	for range 20 {
		in.Dangers = append(in.Dangers, long)
	}
	in.InboxLeft, in.InboxUnread, in.Denial = 2, 3, DenialOff
	in.Logins = LoginRun{Read: true, Proof: true, Unshown: 4, Full: true, Last: (ts - 2*3600) * 1e6}
	in.Rejected = &Rejected{Hash: testHash, Why: errors.New(long)}
	in.Kept = &Rejected{Hash: testHash, Version: 3, Why: errors.New(long)}
	in.RoutineAccounts = accountNames(64, 32)
	in.ServerAccounts = &ServerAccounts{Listed: accountNames(65, 32), Unlisted: true, Created: func(string) bool { return false }}
	in.CA = CA{Pair: testCAPair(t), Signs: true, Fault: hostreport.Refusal{Kind: hostreport.KindCAStart, Text: long}}
	raw, err := BuildApplied(in, testNonce, ts)
	if err != nil {
		t.Fatalf("BuildApplied: %v", err)
	}
	if len(raw) > hostreport.MaxAppliedReport {
		t.Errorf("the widest report is %d bytes; want at most %d", len(raw), hostreport.MaxAppliedReport)
	}
	r, err := hostreport.DecodeApplied(raw)
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, f := range r.Refused.All() {
		kinds = append(kinds, f.Kind)
	}
	want := []string{kindRejected, kindMore, kindInbox, kindInbox, kindDenialOff, kindLogin, kindLoginBehind, hostreport.KindCAStart}
	if !reflect.DeepEqual(kinds, want) {
		t.Errorf("refusal kinds = %v; want %v, the first, 3 counted, 2 login notices and the CA's kept and 1 line for the dangers that did not fit", kinds, want)
	}
	if text := r.Refused.At(1).Text; !strings.HasPrefix(text, "20 more") {
		t.Errorf("the overflow notice says %q; want it to count the 20 dangers that were cut", text)
	}
}

func TestTheLoginCapIsGivenOnlyWhenTheRunReadAProvingLogToWithinAnHour(t *testing.T) {
	const ts = 1_700_000_100
	read := LoginRun{Seq: 7, Read: true, Proof: true}
	for _, c := range []struct {
		name   string
		edit   func(*LoginRun)
		proof  bool
		notice string
	}{
		{"a full read of a proving log that reached a line within the hour gives the cap", func(r *LoginRun) { r.Full, r.Last = true, (ts-3600)*1e6 }, true, ""},
		{"a read that failed gives a notice", func(r *LoginRun) { r.Err = errors.New("exit status 1") }, false, kindLogin},
		{"a reader that stopped more than 1 hour behind gives login-behind", func(r *LoginRun) { r.Full, r.Last = true, (ts-3601)*1e6 }, false, kindLoginBehind},
		{"a lost line gives a notice and keeps the cap", func(r *LoginRun) { r.Unshown = 1 }, true, kindLogin},
		{"a log that any process can write gives neither", func(r *LoginRun) { r.Proof = false }, false, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			in := baseApplied(t)
			in.Logins = read
			c.edit(&in.Logins)
			raw, err := BuildApplied(in, testNonce, ts)
			if err != nil {
				t.Fatal(err)
			}
			r, err := hostreport.DecodeApplied(raw)
			if err != nil {
				t.Fatal(err)
			}
			wantSeq := map[bool]uint64{true: read.Seq}[c.proof]
			if got := canon.ListHas(r.Caps, hostreport.CapLoginProof); got != c.proof || r.LoginSeq != wantSeq || loginNotice(r) != c.notice {
				t.Errorf("the cap is %v with login_seq %d and the login notice %q; want %v, %d and %q", got, r.LoginSeq, loginNotice(r), c.proof, wantSeq, c.notice)
			}
		})
	}
}

func loginNotice(r hostreport.AppliedReport) string {
	for _, f := range r.Refused.All() {
		if f.Kind == kindLogin || f.Kind == kindLoginBehind {
			return f.Kind
		}
	}
	return ""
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
