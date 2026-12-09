package report

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

func testCAPair(t testing.TB) hostreport.CAKeys {
	t.Helper()
	var keys [2]ssh.PublicKey
	for i := range keys {
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if keys[i], err = ssh.NewPublicKey(&k.PublicKey); err != nil {
			t.Fatal(err)
		}
	}
	return hostreport.CAKeys{Custody: hostreport.CustodyFile, Pub: keys[0], RelayPub: keys[1]}
}

func caNotice(r hostreport.AppliedReport) hostreport.Refusal {
	for _, f := range r.Refused.All() {
		if hostreport.IsCAKind(f.Kind) {
			return f
		}
	}
	return hostreport.Refusal{}
}

var (
	tpmFault  = hostreport.Refusal{Kind: hostreport.KindCAKeyTPM, Text: "the TPM failed"}
	tpmNotice = hostreport.Refusal{Kind: hostreport.KindCAKeyTPM, Text: "s2 couldn't make its routine CA key in its TPM (the TPM failed), " +
		"so it can't be your routine CA until its TPM works. Fix the TPM, and s2 tries again."}
)

func TestAReportCarriesTheCAPairAndTheCapOnlyWhileItsCASigns(t *testing.T) {
	pair := testCAPair(t)
	for _, row := range []struct {
		name         string
		ca           CA
		held, capped bool
		notice       hostreport.Refusal
	}{
		{"a server that holds no pair", CA{}, false, false, hostreport.Refusal{}},
		{"a pair whose CA does not sign", CA{Pair: pair}, true, false, hostreport.Refusal{}},
		{"a pair whose CA signs", CA{Pair: pair, Signs: true}, true, true, hostreport.Refusal{}},
		{"a CA that signs with no pair to name", CA{Signs: true}, false, false, hostreport.Refusal{}},
		{"a fault", CA{Fault: tpmFault}, false, false, tpmNotice},
	} {
		t.Run(row.name, func(t *testing.T) {
			in := baseApplied(t)
			in.CA = row.ca
			raw, err := BuildApplied(in, testNonce, 1_700_000_100)
			if err != nil {
				t.Fatal(err)
			}
			got, err := hostreport.DecodeApplied(raw)
			if err != nil {
				t.Fatal(err)
			}
			k, err := got.CAKeys()
			if err != nil || k.Held() != row.held || canon.ListHas(got.Caps, hostreport.CapRoutineCA) != row.capped || caNotice(got) != row.notice {
				t.Errorf("the report holds a pair %v, the cap %v and the notice %+v (%v); want %v, %v and %+v",
					k.Held(), canon.ListHas(got.Caps, hostreport.CapRoutineCA), caNotice(got), err, row.held, row.capped, row.notice)
			}
		})
	}
}

func TestTheCANoticeKeepsItsPlaceWhenTheRenderFillsTheReport(t *testing.T) {
	in := baseApplied(t)
	in.Dangers = strings.Split(strings.Repeat("a line of the render,", 2*hostreport.MaxRefusals), ",")
	in.CA = CA{Fault: tpmFault}
	raw, err := BuildApplied(in, testNonce, 1_700_000_100)
	if err != nil {
		t.Fatal(err)
	}
	got, err := hostreport.DecodeApplied(raw)
	if err != nil || caNotice(got) != tpmNotice || got.Refused.Len() > hostreport.MaxRefusals {
		t.Errorf("the report holds %d notices and the CA's notice %+v (%v)", got.Refused.Len(), caNotice(got), err)
	}
}
