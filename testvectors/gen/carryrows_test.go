package main

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/testvectors"
)

func carryRowsJudged(t *testing.T) []signerRow {
	t.Helper()
	g := &gen{root: ".."}
	rows, err := g.signerRows()
	if err != nil {
		t.Fatal(err)
	}
	var judged []signerRow
	for _, r := range rows {
		if r.carry != nil {
			judged = append(judged, r)
		}
	}
	return judged
}

func TestEveryCarryRowGetsTheVerdictOfCheckCarry(t *testing.T) {
	judged := carryRowsJudged(t)
	if len(judged) != 19 {
		t.Fatalf("%d rows are judged by CheckCarry; want the 6 accepts and 13 of the 15 refusals", len(judged))
	}
	for _, row := range judged {
		t.Run(row.id, func(t *testing.T) {
			err := bundle.CheckCarry(row.carry.in, row.carry.pairs)
			if row.want == testvectors.Accept && err != nil {
				t.Errorf("CheckCarry = %v; want the row's accept", err)
			}
			if row.want == testvectors.Refuse && !errors.Is(err, bundle.ErrInvalid) {
				t.Errorf("CheckCarry = %v; want the row's refusal, ErrInvalid", err)
			}
		})
	}
}

func TestEveryCarryRefusalIsRefusedForItsOwnGuard(t *testing.T) {
	for _, row := range []struct {
		id   string
		want string
		plan func(*testing.T, bundle.Plan)
	}{
		{id: "sign-publish-refuse-carry-entry-no-listed-record-holds", want: "no listed record holds it"},
		{id: "sign-publish-refuse-carry-pair-holds-add-and-retire", want: "add and retire"},
		{id: "sign-publish-refuse-carry-record-pair-at-threshold-2", want: "admin_threshold above 1"},
		{id: "sign-publish-refuse-carry-listed-record-no-dropped-signature", want: "is no listed record", plan: func(t *testing.T, p bundle.Plan) {
			if len(p.Records) != 0 {
				t.Errorf("the plan lists %d records; want none, since no dropped key signed the only record", len(p.Records))
			}
		}},
		{id: "sign-publish-refuse-carry-tenant-pair-base-missing", want: "no listed record carries it", plan: func(t *testing.T, p bundle.Plan) {
			if d := p.Records[len(p.Records)-1]; !slices.Equal(d.Unjudged, []string{"web1"}) {
				t.Errorf("the plan leaves %v unjudged; want web1, whose base is missing", d.Unjudged)
			}
		}},
		{id: "sign-publish-refuse-carry-entry-on-principal-bundle-makes-admin", want: "no listed record carries it", plan: func(t *testing.T, p bundle.Plan) {
			if e := p.Records[0].Entries[0]; e.Carried || e.Reason != bundle.ReasonRenderSkips || e.ReasonServer != "db1" {
				t.Errorf("the entry has the verdict %+v; want it not carried, for render's skip on db1", e)
			}
		}},
	} {
		t.Run(row.id, func(t *testing.T) {
			var found *signerRow
			for _, r := range carryRowsJudged(t) {
				if r.id == row.id {
					found = &r
				}
			}
			if found == nil {
				t.Fatalf("no judged row %s", row.id)
			}
			err := bundle.CheckCarry(found.carry.in, found.carry.pairs)
			if err == nil || !strings.Contains(err.Error(), row.want) {
				t.Errorf("CheckCarry = %v; want a refusal that says %q", err, row.want)
			}
			if row.plan != nil {
				plan, err := bundle.PlanCarry(found.carry.in)
				if err != nil {
					t.Fatal(err)
				}
				row.plan(t, plan)
			}
		})
	}
}

func TestTheCheckedInCarryCasesAreWhatTheRowsBuild(t *testing.T) {
	cases, err := testvectors.LoadSigner()
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]testvectors.SignerCase{}
	for _, c := range cases {
		byID[c.ID] = c
	}
	g := &gen{root: ".."}
	rows, err := g.signerRows()
	if err != nil {
		t.Fatal(err)
	}
	carried := 0
	for _, row := range rows {
		if row.bases == nil {
			continue
		}
		carried++
		c, ok := byID[row.id]
		if !ok {
			t.Errorf("the corpus has no case %s", row.id)
			continue
		}
		if !bytes.Equal(c.File("stdin"), row.stdin) || !bytes.Equal(c.File("baseline"), row.baseline) || !bytes.Equal(c.File("bases"), row.bases) {
			t.Errorf("the files of %s are not the bytes that its row builds", row.id)
		}
		if c.Want != row.want || c.Reason != row.reason || c.Answer != row.answer {
			t.Errorf("the verdict of %s is %s/%s/%s; its row says %s/%s/%s", row.id, c.Want, c.Reason, c.Answer, row.want, row.reason, row.answer)
		}
	}
	if carried != 21 {
		t.Errorf("%d rows hold bases; want the 6 accepts and the 15 refusals", carried)
	}
}

func TestTheAcceptRowsPairsAreWhatPackCarryBuilds(t *testing.T) {
	for _, row := range carryRowsJudged(t) {
		if row.want != testvectors.Accept {
			continue
		}
		plan, err := bundle.PlanCarry(row.carry.in)
		if err != nil {
			t.Fatal(err)
		}
		keep := func(id string, retire bool, i int) bool {
			if row.carry.drops != nil && row.carry.drops(id, retire, i) {
				return false
			}
			if retire {
				return plan.Find(id).Retires[i].Carried
			}
			return plan.Find(id).Entries[i].Carried
		}
		built, err := bundle.PackCarry(signerTenant, plan, keep, carryPairTS, func(string) bool { return false })
		if err != nil {
			t.Fatal(err)
		}
		bytesOf := func(recs []bundle.Revocation) [][]byte {
			var out [][]byte
			for _, r := range recs {
				_, raw, err := bundle.NewRevocationDraft(bundle.KindRevokeOwner, r)
				if err != nil {
					t.Fatal(err)
				}
				out = append(out, raw)
			}
			return out
		}
		if !slices.EqualFunc(bytesOf(built), bytesOf(row.carry.packed()), bytes.Equal) {
			t.Errorf("the row %s holds %d pairs that are not the %d that PackCarry builds from its plan", row.id, len(row.carry.packed()), len(built))
		}
	}
}
