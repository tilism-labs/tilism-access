package enrol

import (
	"errors"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

func TestJudgeSaysAppliedOnlyForTheSentHashFromAPinThatVouches(t *testing.T) {
	const sent, other = "sha256:aa", "sha256:bb"
	runs := func(hash string) hostreport.AppliedReport {
		return hostreport.AppliedReport{Host: "web1", Hash: hash, Version: 7}
	}
	rejecting := func(r hostreport.AppliedReport, hash string) hostreport.AppliedReport {
		r.Rejected = hostreport.Rejection{Hash: hash, Version: 7}
		return r
	}
	for _, tc := range []struct {
		name   string
		report hostreport.AppliedReport
		sent   string
		pin    hosts.Pin
		want   Verdict
		doubt  string
	}{
		{name: "the sent hash from a known_hosts pin", report: runs(sent), sent: sent, pin: hosts.PinKnownHosts, want: Applied},
		{name: "the sent hash from a fingerprint pin", report: runs(sent), sent: sent, pin: hosts.PinFingerprint, want: Applied},
		{name: "another hash", report: runs(other), sent: sent, pin: hosts.PinKnownHosts, want: NotYet},
		{name: "no document run", report: runs(""), sent: sent, pin: hosts.PinKnownHosts, want: NotYet},
		{name: "an empty sent hash and a report that runs none", report: runs(""), sent: "", pin: hosts.PinKnownHosts, want: NotYet},
		{name: "the sent hash from a first-use pin", report: runs(sent), sent: sent, pin: hosts.PinFirstUse, want: NotConfirmed, doubt: "the pin is first-use"},
		{name: "the sent hash from no pin", report: runs(sent), sent: sent, pin: "", want: NotConfirmed, doubt: "holds no record of web1"},
		{name: "a rejection of the sent hash", report: rejecting(runs(other), sent), sent: sent, pin: hosts.PinKnownHosts, want: Refused},
		{name: "a rejection of the sent hash by a report that also runs it", report: rejecting(runs(sent), sent), sent: sent, pin: hosts.PinKnownHosts, want: Refused},
		{name: "a rejection of another hash", report: rejecting(runs(sent), other), sent: sent, pin: hosts.PinKnownHosts, want: Applied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, doubt := Judge(tc.report, tc.sent, tc.pin)
			if got != tc.want || !strings.Contains(doubt, tc.doubt) || (tc.doubt == "") != (doubt == "") {
				t.Errorf("Judge = %d and %q, want %d and a doubt holding %q", got, doubt, tc.want, tc.doubt)
			}
		})
	}
}

func TestFindingsShowsOnlyTheNetworkDenialResidualAsInformation(t *testing.T) {
	notice := func(kind string) hostreport.Refusal {
		return hostreport.Refusal{Kind: kind, Text: "words of " + kind}
	}
	for _, tc := range []struct {
		name    string
		notices []hostreport.Refusal
		looks   int
		info    int
	}{
		{name: "the residual alone", notices: []hostreport.Refusal{notice(hostreport.KindNetworkDenialResidual)}, info: 1},
		{name: "the residual beside the fault of the same prefix", notices: []hostreport.Refusal{notice(hostreport.KindNetworkDenialResidual), notice("network-denial-off")}, looks: 1, info: 1},
		{name: "the residual kind in another case", notices: []hostreport.Refusal{notice("Network-Denial-Residual")}, looks: 1},
		{name: "the residual kind with a trailing space", notices: []hostreport.Refusal{notice("network-denial-residual ")}, looks: 1},
		{name: "a kind that the client does not know", notices: []hostreport.Refusal{notice("a-kind-from-later")}, looks: 1},
		{name: "a notice with no kind", notices: []hostreport.Refusal{notice("")}, looks: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			looks, info := Findings(hostreport.AppliedReport{Host: "web1", Refused: bundle.NewList(tc.notices...)})
			if len(looks) != tc.looks || len(info) != tc.info {
				t.Errorf("Findings = looks %q and info %q, want %d looks and %d info", looks, info, tc.looks, tc.info)
			}
		})
	}
}

func TestKeptKeyRefusesWhatTheHeadDidNotVouchFor(t *testing.T) {
	admin, stranger := signerOf(t, 1), signerOf(t, 2)
	head := headOf(admin)
	head.Tenant = tenant
	good := keptBy(t, admin, base+100)
	otherHost, otherHostSig := signedBy(t, admin, tenant, "web2.example.test", base+100)
	otherTenant, otherTenantSig := signedBy(t, admin, "223e4567-e89b-42d3-a456-426614174000", host, base+100)
	for _, tc := range []struct {
		name     string
		kept     *hosts.KeptKeyDoc
		noVerify bool
		want     error
	}{
		{name: "a document that the head's admin signed", kept: good},
		{name: "no kept document", want: ErrNoKept},
		{name: "a kept document and no verifier", kept: good, noVerify: true, want: errNoKeptTrust},
		{name: "a document that a key outside the head signed", kept: keptBy(t, stranger, base+100), want: ErrKeyDocUnverified},
		{name: "a document that does not read", kept: &hosts.KeptKeyDoc{Doc: "{", Sig: good.Sig}, want: ErrKeyDocUnverified},
		{name: "a document of another host", kept: &hosts.KeptKeyDoc{Doc: string(otherHost), Sig: string(otherHostSig)}, want: ErrKeyDocScope},
		{name: "a document of another tenant", kept: &hosts.KeptKeyDoc{Doc: string(otherTenant), Sig: string(otherTenantSig)}, want: ErrKeyDocScope},
	} {
		t.Run(tc.name, func(t *testing.T) {
			trust := KeptTrust{Verifier: realVerifier(t), Head: head}
			if tc.noVerify {
				trust.Verifier = nil
			}
			key, err := KeptKey(t.Context(), trust, tc.kept, host)
			switch {
			case tc.want == nil && (err != nil || key == nil || string(key.Marshal()) != string(signerOf(t, 9).PublicKey().Marshal())):
				t.Errorf("KeptKey = %v and %v, want the report key of the document", key, err)
			case tc.want != nil && !errors.Is(err, tc.want):
				t.Errorf("KeptKey = %v, want %v", err, tc.want)
			case tc.want != nil && key != nil:
				t.Errorf("KeptKey gave a key beside the refusal %v", err)
			}
		})
	}
}
