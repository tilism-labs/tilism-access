package publish

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/jsondoc/jsondoctest"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func regainsByRetire(t *testing.T, doc []byte) map[string]string {
	t.Helper()
	var parsed struct {
		Records []struct {
			Retire  string          `json:"retire"`
			Regains json.RawMessage `json:"regains"`
		} `json:"records"`
	}
	if err := json.Unmarshal(doc, &parsed); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, r := range parsed.Records {
		var compact bytes.Buffer
		if len(r.Regains) == 0 {
			out[r.Retire] = "no `regains` key"
			continue
		}
		if err := json.Compact(&compact, r.Regains); err != nil {
			t.Fatalf("the `regains` of a %s record is not JSON: %v", r.Retire, err)
		}
		out[r.Retire] = compact.String()
	}
	return out
}

func TestKeyReviewJSONRegainsMatchTheExampleOfJSONMd(t *testing.T) {
	dw := newDropWorld(t)
	offered := bundle.Revocation{Tenant: tenant, Role: "agent", Scope: names.ScopeTenant, TS: 1, Add: bundle.NewList(
		bundle.Target{Key: dw.botLine}, bundle.Target{CA: dw.caLine, Principal: "deploy@" + botServer, Command: "ls -l"})}
	dw.co.listed = append(dw.co.listed, dw.signedBy(t, bundle.KindRevokeAgent, bundle.NamespaceRevokeAgent, offered, dw.k))
	dw.record(t, "agent", "", dw.k, dw.read)
	dw.drop(t)
	dw.follow(t)
	doc, err := dw.reviewJSON(t, ReviewAnswer{})
	if err != nil {
		t.Fatal(err)
	}
	var printed bytes.Buffer
	if err := doc.Write(&printed); err != nil {
		t.Fatal(err)
	}
	want := regainsByRetire(t, printed.Bytes())
	examples := jsondoctest.Examples(t, "`tilism key review --json [--offer HASH [--retire ID | --retire all]...]`")
	if len(examples) != 1 {
		t.Fatalf("the section holds %d json examples, want 1", len(examples))
	}
	for retire, regains := range regainsByRetire(t, []byte(examples[0])) {
		if want[retire] != regains {
			t.Errorf("the example's %s record has regains %s, and the form prints %s", retire, regains, want[retire])
		}
	}
}
