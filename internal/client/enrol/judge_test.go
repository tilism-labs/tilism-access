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

func TestFindingSetSplitsEachFindingIntoKindSubjectAndText(t *testing.T) {
	hostile := "x\n\x1b[31m" + strings.Repeat("y", 100)
	quotedHostile := `"x\n\x1b[31m` + strings.Repeat("y", 25) + `"... (107 bytes)`
	for _, tc := range []struct {
		name   string
		report hostreport.AppliedReport
		want   Finding
		line   string
	}{
		{name: "a notice with a kind and a subject",
			report: hostreport.AppliedReport{Refused: bundle.NewList(hostreport.Refusal{Kind: "render", Subject: "deploy", Text: "a grant is left out"})},
			want:   Finding{Kind: "render", Subject: `"deploy"`, Text: `"a grant is left out"`}, line: `notice "render" "deploy": "a grant is left out"`},
		{name: "a notice of a kind that no client knows keeps its text",
			report: hostreport.AppliedReport{Refused: bundle.NewList(hostreport.Refusal{Kind: "from-later", Text: "words of a later host"})},
			want:   Finding{Kind: "from-later", Text: `"words of a later host"`}, line: `notice "from-later": "words of a later host"`},
		{name: "a notice with no kind and no subject",
			report: hostreport.AppliedReport{Refused: bundle.NewList(hostreport.Refusal{Text: "no more"})},
			want:   Finding{Text: `"no more"`}, line: `notice: "no more"`},
		{name: "a notice whose subject has a newline, a terminal escape and 100 bytes more",
			report: hostreport.AppliedReport{Refused: bundle.NewList(hostreport.Refusal{Kind: "render", Subject: hostile, Text: hostile})},
			want:   Finding{Kind: "render", Subject: quotedHostile, Text: quotedHostile}, line: `notice "render" ` + quotedHostile + ": " + quotedHostile},
		{name: "a document that the host undid, which has the host's words quoted inside the client's sentence",
			report: hostreport.AppliedReport{Hash: "sha256:aa", RolledBack: true, Rejected: hostreport.Rejection{Hash: "sha256:bb", Version: 2, Text: "sshd -t refused it"}},
			want:   Finding{Text: `refused or undid version 2: "sshd -t refused it"`}, line: `refused or undid version 2: "sshd -t refused it"`},
		{name: "a grants document that expired",
			report: hostreport.AppliedReport{Expired: true},
			want:   Finding{Text: "its grants document expired, so it dropped the routine and delegated CA lines"}, line: "its grants document expired, so it dropped the routine and delegated CA lines"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			looks, _ := FindingSet(tc.report)
			lines, _ := Findings(tc.report)
			if len(looks) != 1 || len(lines) != 1 {
				t.Fatalf("FindingSet = %+v and Findings = %q, want 1 look each", looks, lines)
			}
			got := looks[0]
			if got.Kind != tc.want.Kind || got.Subject != tc.want.Subject || got.Text != tc.want.Text || got.Line() != tc.line || lines[0] != tc.line {
				t.Errorf("the finding is %+v with the line %q, want kind %q, subject %q, text %q and the line %q", got, got.Line(), tc.want.Kind, tc.want.Subject, tc.want.Text, tc.line)
			}
			if strings.ContainsAny(got.Subject+got.Text, "\n\x1b") {
				t.Errorf("the finding %+v holds a raw newline or terminal escape", got)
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
		{name: "a kept floor with no document, which a host pinned with no report key keeps", kept: &hosts.KeptKeyDoc{Floor: base + 100}, want: ErrNoKept},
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
