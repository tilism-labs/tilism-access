package testvectors

import (
	"errors"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

const revocationID = "stale-old-nonce"

func sha256Of(b string) string { return "sha256:" + strings.Repeat(b, 32) }

func revocationObjects(t *testing.T, namespace string, names ...string) canon.Entries[RevocationObject] {
	t.Helper()
	var pairs []canon.Entry[RevocationObject]
	for _, n := range names {
		o := RevocationObject{Msg: revocationID + "/" + n + ".json", Namespace: namespace, Sigs: canon.NewList(revocationID + "/" + n + ".sig")}
		pairs = append(pairs, canon.Entry[RevocationObject]{Name: n, Value: o})
	}
	e, err := canon.NewEntries(pairs...)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func oneObject(t *testing.T, name string, o RevocationObject) canon.Entries[RevocationObject] {
	t.Helper()
	e, err := canon.NewEntries(canon.Entry[RevocationObject]{Name: name, Value: o})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func noObjects(t *testing.T) canon.Entries[RevocationObject] {
	t.Helper()
	e, err := canon.NewEntries[RevocationObject]()
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func validRevocationCase(t *testing.T) RevocationEntry {
	t.Helper()
	want := RevocationWant{Active: canon.NewList[RevocationActive](), Digest: sha256Of("ab")}
	proof := RevocationWant{Active: want.Active, Digest: want.Digest, Verdict: VerdictSync}
	return RevocationEntry{
		Aud:       "tenant https://coordinator.example.com sha256:ab",
		Documents: revocationObjects(t, "", "d1"),
		Host:      "s2",
		ID:        revocationID,
		Proofs:    revocationObjects(t, "", "p1"),
		Records:   revocationObjects(t, "tlmaccess-revoke-owner", "r1"),
		Steps: canon.NewList(
			RevocationStep{Op: OpMark, Mark: 10, Want: want},
			RevocationStep{Op: OpApply, Document: "d1", Want: want},
			RevocationStep{Op: OpReceive, Records: canon.NewList("r1"), Want: want},
			RevocationStep{Op: OpReport, Nonce: strings.Repeat("0f", 32), Want: want},
			RevocationStep{Op: OpProof, Proof: "p1", Now: 20, Want: proof},
			RevocationStep{Op: OpFreshHost, Want: want},
		),
		Threat: "stale",
	}
}

func revocationFS(t *testing.T, cases ...RevocationEntry) fstest.MapFS {
	t.Helper()
	raw, err := canon.Encode(manifestOf[RevocationEntry]{Cases: canon.NewList(cases...)})
	if err != nil {
		t.Fatal(err)
	}
	fsys := fstest.MapFS{"revocation/manifest.json": {Data: raw}}
	for _, f := range []string{"d1.json", "d1.sig", "p1.json", "p1.sig", "p2.sig", "r1.json", "r1.sig"} {
		fsys["revocation/"+revocationID+"/"+f] = &fstest.MapFile{Data: []byte(f)}
	}
	fsys["revocation/other/d1.json"] = &fstest.MapFile{Data: []byte("d1.json")}
	return fsys
}

func editSteps(e *RevocationEntry, i int, edit func(*RevocationStep)) {
	steps := make([]RevocationStep, 0, e.Steps.Len())
	for j, s := range e.Steps.All() {
		if j == i {
			edit(&s)
		}
		steps = append(steps, s)
	}
	e.Steps = canon.NewList(steps...)
}

func TestLoadRevocationReadsTheEmbeddedFamily(t *testing.T) {
	if _, err := LoadRevocation(); err != nil {
		t.Fatal(err)
	}
}

func TestLoadRevocationReadsACaseThatHoldsEveryOp(t *testing.T) {
	cases, err := LoadRevocationFS(revocationFS(t, validRevocationCase(t)))
	if err != nil || len(cases) != 1 {
		t.Fatalf("LoadRevocationFS = %d cases, %v", len(cases), err)
	}
}

func TestLoadRevocationRefusesACaseThatBreaksARuleOfTheFamily(t *testing.T) {
	const mark, apply, receive, report, proof, freshHost = 0, 1, 2, 3, 4, 5
	active := func(ids ...string) canon.List[RevocationActive] {
		var as []RevocationActive
		for _, id := range ids {
			as = append(as, RevocationActive{ID: id})
		}
		return canon.NewList(as...)
	}
	for _, row := range []struct {
		name string
		edit func(*RevocationEntry)
	}{
		{"an id that is not lower-case words", func(e *RevocationEntry) {
			e.ID = "Stale-old-nonce"
			e.Documents, e.Records, e.Proofs = noObjects(t), noObjects(t), noObjects(t)
			e.Steps = canon.NewList(RevocationStep{Op: OpFreshHost, Want: e.Steps.At(freshHost).Want})
		}},
		{"a threat that the family lacks", func(e *RevocationEntry) { e.Threat = "theft" }},
		{"a host that is not a server name", func(e *RevocationEntry) { e.Host = "s 2" }},
		{"an empty aud", func(e *RevocationEntry) { e.Aud = "" }},
		{"a path in the directory of another case", func(e *RevocationEntry) {
			e.Documents = oneObject(t, "d1", RevocationObject{Msg: "other/d1.json", Sigs: canon.NewList(revocationID + "/d1.sig")})
		}},
		{"a path that is named twice", func(e *RevocationEntry) {
			e.Proofs = oneObject(t, "p1", RevocationObject{Msg: revocationID + "/d1.json", Sigs: canon.NewList(revocationID + "/p1.sig")})
		}},
		{"an object named with an upper-case word", func(e *RevocationEntry) {
			e.Documents = oneObject(t, "D1", RevocationObject{Msg: revocationID + "/d1.json", Sigs: canon.NewList(revocationID + "/d1.sig")})
			editSteps(e, apply, func(s *RevocationStep) { s.Document = "D1" })
		}},
		{"a document with a namespace", func(e *RevocationEntry) { e.Documents = revocationObjects(t, "tlmaccess-revoke-owner", "d1") }},
		{"a record with no namespace", func(e *RevocationEntry) { e.Records = revocationObjects(t, "", "r1") }},
		{"a document with no signature", func(e *RevocationEntry) {
			e.Documents = oneObject(t, "d1", RevocationObject{Msg: revocationID + "/d1.json", Sigs: canon.NewList[string]()})
		}},
		{"a proof with 2 signatures", func(e *RevocationEntry) {
			e.Proofs = oneObject(t, "p1", RevocationObject{Msg: revocationID + "/p1.json", Sigs: canon.NewList(revocationID+"/p1.sig", revocationID+"/p2.sig")})
		}},
		{"a case with no step", func(e *RevocationEntry) { e.Steps = canon.NewList[RevocationStep]() }},
		{"an op that the family lacks", func(e *RevocationEntry) { editSteps(e, freshHost, func(s *RevocationStep) { s.Op = "wipe" }) }},
		{"a proof with no now", func(e *RevocationEntry) { editSteps(e, proof, func(s *RevocationStep) { s.Now = 0 }) }},
		{"an apply that names a nonce", func(e *RevocationEntry) {
			editSteps(e, apply, func(s *RevocationStep) { s.Nonce = strings.Repeat("0f", 32) })
		}},
		{"a mark with no mark", func(e *RevocationEntry) { editSteps(e, mark, func(s *RevocationStep) { s.Mark = 0 }) }},
		{"an apply of a document that the case lacks", func(e *RevocationEntry) { editSteps(e, apply, func(s *RevocationStep) { s.Document = "d2" }) }},
		{"a proof of a proof that the case lacks", func(e *RevocationEntry) { editSteps(e, proof, func(s *RevocationStep) { s.Proof = "p2" }) }},
		{"a report with a nonce in upper case", func(e *RevocationEntry) {
			editSteps(e, report, func(s *RevocationStep) { s.Nonce = strings.Repeat("0F", 32) })
		}},
		{"a receive of a record that the case lacks", func(e *RevocationEntry) {
			editSteps(e, receive, func(s *RevocationStep) { s.Records = canon.NewList("r1", "r2") })
		}},
		{"a mark that is not above the mark before it", func(e *RevocationEntry) {
			editSteps(e, apply, func(s *RevocationStep) { *s = RevocationStep{Op: OpMark, Mark: 10, Want: s.Want} })
		}},
		{"a want with a digest that is not sha256", func(e *RevocationEntry) { editSteps(e, mark, func(s *RevocationStep) { s.Want.Digest = "ab" }) }},
		{"an active entry with an ID that is not sha256", func(e *RevocationEntry) {
			editSteps(e, receive, func(s *RevocationStep) { s.Want.Active = active("ab") })
		}},
		{"active entries out of order", func(e *RevocationEntry) {
			editSteps(e, receive, func(s *RevocationStep) { s.Want.Active = active(sha256Of("bb"), sha256Of("aa")) })
		}},
		{"an active entry twice", func(e *RevocationEntry) {
			editSteps(e, receive, func(s *RevocationStep) { s.Want.Active = active(sha256Of("aa"), sha256Of("aa")) })
		}},
		{"a verdict on a step that is not a proof", func(e *RevocationEntry) {
			editSteps(e, receive, func(s *RevocationStep) { s.Want.Verdict = VerdictSync })
		}},
		{"a check on a step that is not a proof", func(e *RevocationEntry) { editSteps(e, receive, func(s *RevocationStep) { s.Want.Check = 1 }) }},
		{"a sync with a check", func(e *RevocationEntry) { editSteps(e, proof, func(s *RevocationStep) { s.Want.Check = 1 }) }},
		{"a refusal with no check", func(e *RevocationEntry) { editSteps(e, proof, func(s *RevocationStep) { s.Want.Verdict = Refuse }) }},
		{"a refusal of a check past the last", func(e *RevocationEntry) {
			editSteps(e, proof, func(s *RevocationStep) { s.Want.Verdict, s.Want.Check = Refuse, proofChecks+1 })
		}},
		{"a proof with a verdict that is not sync or refuse", func(e *RevocationEntry) { editSteps(e, proof, func(s *RevocationStep) { s.Want.Verdict = "maybe" }) }},
	} {
		t.Run(row.name, func(t *testing.T) {
			e := validRevocationCase(t)
			row.edit(&e)
			if _, err := LoadRevocationFS(revocationFS(t, e)); !errors.Is(err, ErrRevocationCase) {
				t.Errorf("LoadRevocationFS error = %v; want %v", err, ErrRevocationCase)
			}
		})
	}
}
