package testvectors

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

const goodContext = `{"now":1700000000,"role":"admin"}`

var forgetHash = "sha256:" + strings.Repeat("ab", 32)

func signerCase(t *testing.T) SignerEntry {
	t.Helper()
	return SignerEntry{
		Answer: "refusing to sign this publish as a pair",
		Argv:   canon.NewList("sign-publish"),
		Files:  filesOf(t, map[string]string{"stdin": "stdin/c.bin", "context": "context/c.json", "baseline": "baseline/c.bin"}),
		ID:     "sign-publish-refuse-version-gap",
		Reason: "Shape",
		Want:   Refuse,
	}
}

func signerFS(t *testing.T, ctx string, cases ...SignerEntry) fstest.MapFS {
	t.Helper()
	raw, err := canon.Encode(manifestOf[SignerEntry]{Cases: canon.NewList(cases...)})
	if err != nil {
		t.Fatal(err)
	}
	return fstest.MapFS{
		"signer/manifest.json":  {Data: raw},
		"signer/stdin/c.bin":    {Data: []byte("stdin")},
		"signer/context/c.json": {Data: []byte(ctx)},
		"signer/baseline/c.bin": {Data: []byte("baseline")},
		"signer/bases/c.bin":    {Data: []byte("bases")},
	}
}

func TestLoadSignerReadsTheEmbeddedFamily(t *testing.T) {
	if _, err := LoadSigner(); err != nil {
		t.Fatal(err)
	}
}

func TestLoadSignerReadsACaseOfEachCall(t *testing.T) {
	accept := func(id string, argv ...string) func(*SignerEntry) {
		return func(e *SignerEntry) {
			e.ID, e.Argv, e.Want, e.Answer, e.Reason = id, canon.NewList(argv...), Accept, "", ""
		}
	}
	for _, row := range []struct {
		name string
		edit func(*SignerEntry)
	}{
		{"a refusal of sign-publish that Go makes first", func(*SignerEntry) {}},
		{"a refusal that only the helper makes, with any other failure", func(e *SignerEntry) { e.Reason, e.Answer = "", AnswerOther }},
		{"sign", accept("sign-accept-host-cert", "sign")},
		{"sign --message-stdin", accept("sign-message-accept-policy-next", "sign", "--message-stdin")},
		{"sign-first-publish", accept("sign-first-publish-accept-pair", "sign-first-publish")},
		{"sign-recovery-publish", accept("sign-recovery-publish-accept-recovery-key-signs", "sign-recovery-publish")},
		{"sign-move-publish", accept("sign-move-publish-accept-old-key-signs", "sign-move-publish")},
		{"sign-record", accept("sign-record-accept-256-named-records", "sign-record")},
		{"sign-host-certs, with its digest", func(e *SignerEntry) {
			accept("sign-host-certs-accept-one-cert", "sign-host-certs")(e)
			e.Digest = strings.Repeat("0f", 32)
		}},
		{"forget-first-publish of a hash", accept("forget-first-publish-accept-version-1", "forget-first-publish", forgetHash)},
	} {
		t.Run(row.name, func(t *testing.T) {
			e := signerCase(t)
			row.edit(&e)
			cases, err := LoadSignerFS(signerFS(t, goodContext, e))
			if err != nil || len(cases) != 1 {
				t.Fatalf("LoadSignerFS = %d cases, %v", len(cases), err)
			}
			c := cases[0]
			ctx := c.Context
			if ctx.Now != 1700000000 || ctx.Role != RoleAdmin || ctx.HeldTenants.Len() != 0 || string(c.File("stdin")) != "stdin" || string(c.File("baseline")) != "baseline" {
				t.Errorf("case %s: context %+v, stdin %q, baseline %q", c.ID, c.Context, c.File("stdin"), c.File("baseline"))
			}
		})
	}
}

func TestLoadSignerReadsTheBasesBesideTheBaseline(t *testing.T) {
	e := signerCase(t)
	e.Files = filesOf(t, map[string]string{"stdin": "stdin/c.bin", "context": "context/c.json", "baseline": "baseline/c.bin", "bases": "bases/c.bin"})
	cases, err := LoadSignerFS(signerFS(t, goodContext, e))
	if err != nil || len(cases) != 1 || string(cases[0].File("bases")) != "bases" {
		t.Fatalf("LoadSignerFS = %d cases, %v; want 1 case that holds its bases", len(cases), err)
	}
}

func TestLoadSignerReadsTheHeldTenantsOfAContext(t *testing.T) {
	const tenant = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77"
	ctx := `{"held_tenants":["` + tenant + `"],"now":1700000000,"role":"admin"}`
	cases, err := LoadSignerFS(signerFS(t, ctx, signerCase(t)))
	if err != nil || len(cases) != 1 {
		t.Fatalf("LoadSignerFS = %d cases, %v", len(cases), err)
	}
	if held := cases[0].Context.HeldTenants; held.Len() != 1 || held.At(0) != tenant {
		t.Errorf("the held tenants are %d, want only %s", held.Len(), tenant)
	}
}

func TestLoadSignerRefusesACaseThatBreaksARuleOfTheFamily(t *testing.T) {
	files := func(roles map[string]string) func(*SignerEntry) {
		return func(e *SignerEntry) { e.Files = filesOf(t, roles) }
	}
	for _, row := range []struct {
		name string
		edit func(*SignerEntry)
		ctx  string
		is   error
	}{
		{"an empty argv", func(e *SignerEntry) { e.Argv = canon.NewList[string]() }, goodContext, ErrSignerCase},
		{"an argv with a token that the call does not take", func(e *SignerEntry) { e.Argv = canon.NewList("sign-publish", "--presence") }, goodContext, ErrSignerCase},
		{"forget-first-publish of a hash in upper case", func(e *SignerEntry) {
			e.Argv, e.ID = canon.NewList("forget-first-publish", strings.ToUpper(forgetHash)), "forget-first-publish-refuse-version-gap"
		}, goodContext, ErrSignerCase},
		{"a want that is not accept or refuse", func(e *SignerEntry) {
			e.Want, e.ID, e.Answer, e.Reason = "maybe", "sign-publish-maybe-version-gap", "", ""
		}, goodContext, ErrSignerCase},
		{"an id of another call", func(e *SignerEntry) { e.ID = "sign-first-publish-refuse-version-gap" }, goodContext, ErrSignerCase},
		{"an id of another verdict", func(e *SignerEntry) { e.ID = "sign-publish-accept-version-gap" }, goodContext, ErrSignerCase},
		{"an id with no words after its verdict", func(e *SignerEntry) { e.ID = "sign-publish-refuse-" }, goodContext, ErrSignerCase},
		{"an id with an upper-case word", func(e *SignerEntry) { e.ID = "sign-publish-refuse-Version-gap" }, goodContext, ErrSignerCase},
		{"an accept with a reason", func(e *SignerEntry) { e.Want, e.ID, e.Answer = Accept, "sign-publish-accept-version-gap", "" }, goodContext, ErrSignerCase},
		{"a refusal with no answer", func(e *SignerEntry) { e.Answer = "" }, goodContext, ErrSignerCase},
		{"an accept with an answer", func(e *SignerEntry) { e.Want, e.ID, e.Reason = Accept, "sign-publish-accept-version-gap", "" }, goodContext, ErrSignerCase},
		{"an answer that is not in the table", func(e *SignerEntry) { e.Answer = "refusing" }, goodContext, ErrSignerCase},
		{"a digest on a case that is no sign-host-certs accept", func(e *SignerEntry) { e.Digest = strings.Repeat("0f", 32) }, goodContext, ErrSignerCase},
		{"a sign-host-certs accept with no digest", func(e *SignerEntry) {
			e.Argv, e.ID, e.Want, e.Answer, e.Reason = canon.NewList("sign-host-certs"), "sign-host-certs-accept-one-cert", Accept, "", ""
		}, goodContext, ErrSignerCase},
		{"a digest in upper case", func(e *SignerEntry) {
			e.Argv, e.ID, e.Want, e.Answer, e.Reason = canon.NewList("sign-host-certs"), "sign-host-certs-accept-one-cert", Accept, "", ""
			e.Digest = strings.Repeat("0F", 32)
		}, goodContext, ErrSignerCase},
		{"a file of a role that the family lacks", files(map[string]string{"stdin": "stdin/c.bin", "context": "context/c.json", "pub": "stdin/c.bin"}), goodContext, ErrSignerCase},
		{"bases with no baseline", files(map[string]string{"stdin": "stdin/c.bin", "context": "context/c.json", "bases": "bases/c.bin"}), goodContext, ErrSignerCase},
		{"no stdin", files(map[string]string{"context": "context/c.json", "baseline": "baseline/c.bin"}), goodContext, ErrSignerCase},
		{"no context", files(map[string]string{"stdin": "stdin/c.bin", "baseline": "baseline/c.bin"}), goodContext, ErrSignerCase},
		{"a context with a field that the schema lacks", func(*SignerEntry) {}, `{"now":1700000000,"policy":"","role":"admin"}`, canon.ErrUnknownField},
		{"a context with a clock of 0", func(*SignerEntry) {}, `{"now":0,"role":"admin"}`, ErrSignerCase},
		{"a context with a role that is not admin or read", func(*SignerEntry) {}, `{"now":1700000000,"role":"owner"}`, ErrSignerCase},
		{"a context with a held tenant that is no tenant ID", func(*SignerEntry) {}, `{"held_tenants":["db1"],"now":1700000000,"role":"admin"}`, ErrSignerCase},
	} {
		t.Run(row.name, func(t *testing.T) {
			e := signerCase(t)
			row.edit(&e)
			if _, err := LoadSignerFS(signerFS(t, row.ctx, e)); !errors.Is(err, row.is) {
				t.Errorf("LoadSignerFS error = %v; want %v", err, row.is)
			}
		})
	}
}

func TestSignerAnswersAreSignerMDsTable(t *testing.T) {
	doc, err := os.ReadFile("../spec/signer.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(doc), "\n## Answers\n")
	if !ok {
		t.Fatal(`signer.md has no "## Answers" section`)
	}
	section, _, _ = strings.Cut(section, "\n## ")
	var table []string
	for line := range strings.SplitSeq(section, "\n") {
		if cell, ok := strings.CutPrefix(line, "| `"); ok {
			answer, _, _ := strings.Cut(cell, "`")
			table = append(table, answer)
		}
	}
	if !slices.Equal(table, signerAnswers) {
		t.Errorf("signer.md's answers are %q; the loader holds %q", table, signerAnswers)
	}
}
