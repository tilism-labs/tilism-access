package main

import (
	"bytes"
	"testing"

	"github.com/tilism-labs/tilism-access/testvectors"
)

func buildHostCertCases(t *testing.T) ([]*rec, map[string][]byte) {
	t.Helper()
	g := &gen{root: "..", writes: map[string][]byte{}}
	cases, err := g.hostCertCases()
	if err != nil {
		t.Fatal(err)
	}
	return cases, g.writes
}

func TestTheCheckedInHostCertCaseIsWhatTheGeneratorBuildsTwice(t *testing.T) {
	cases, first := buildHostCertCases(t)
	_, second := buildHostCertCases(t)
	checkedIn, err := testvectors.Load(hostCertFamily)
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) != 1 || len(checkedIn) != 1 || checkedIn[0].ID != cases[0].id {
		t.Fatalf("the generator builds %d cases and the corpus holds %d; want the 1 case %s", len(cases), len(checkedIn), hostCertCaseID)
	}
	for role, path := range cases[0].files {
		built := first[hostCertFamily+"/"+path]
		if !bytes.Equal(built, second[hostCertFamily+"/"+path]) {
			t.Errorf("2 builds of the %s file differ", role)
		}
		if !bytes.Equal(built, checkedIn[0].File(role)) {
			t.Errorf("the %s file of %s is not the bytes that the generator builds", role, hostCertCaseID)
		}
	}
}

func TestTheHostCertCaseBeforeIsTheBundleOfTheSignerRow(t *testing.T) {
	const rowID = "sign-host-certs-accept-one-cert"
	rows, err := (&gen{root: ".."}).signerRows()
	if err != nil {
		t.Fatal(err)
	}
	cases, files := buildHostCertCases(t)
	before := files[hostCertFamily+"/"+cases[0].files["before"]]
	if len(before) == 0 {
		t.Fatal("the generator builds no before file")
	}
	for _, row := range rows {
		if row.id == rowID {
			if !bytes.Contains(row.stdin, before) {
				t.Errorf("the request of %s does not carry the before file of %s", rowID, hostCertCaseID)
			}
			return
		}
	}
	t.Fatalf("no signer row %s", rowID)
}
