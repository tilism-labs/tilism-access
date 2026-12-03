package policy

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/testvectors"
)

func sourcesOf(doc policydoc.Doc) Sources {
	return Sources{
		Tenant: doc.Tenant, Version: doc.Version, Previous: doc.Previous, Expires: doc.Expires,
		AdminKeys: doc.AdminKeys, AdminThreshold: doc.AdminThreshold, ReadKeys: doc.ReadKeys,
		RoutineCA: doc.RoutineCA, RoutineCAOperator: doc.RoutineCAOperator, CAHost: doc.CAHost,
		NarrowingKey: doc.NarrowingKey, SyncKeys: doc.SyncKeys, Services: doc.Services, Carried: carriedFrom(doc),
		HeadGrants: doc.Grants,
	}
}

const everyField = `hosts:
  web1:
    names: [www, web]
    addrs: ["192.0.2.10"]
    strict: true
    target: ops@web1.example.test
    sudo: true
    roles:
      deploy:
        account: deploy
        groups: [adm]
roles:
  deploy:
    account: deploy
    sudo: ["/usr/bin/id -un"]
delegations:
  web1-ca:
    host: web1
    keys: [<k10>]
    quorum: 1
    expires: 2027-03-01T00:00:00Z
    scope: {hosts: [web1], kinds: [cert]}
`

func TestRenderGivesBackEveryAcceptedPolicy(t *testing.T) {
	docs := map[string]policydoc.Doc{}
	cases, err := testvectors.Load("policydoc")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		if c.Want != testvectors.Accept {
			continue
		}
		draft, err := policydoc.ParseDraft(c.File("msg"))
		if err != nil {
			t.Fatalf("%s: %v", c.ID, err)
		}
		docs[c.ID] = draft.DraftDoc()
	}
	_, docs["the example"] = compileFile(t, readExample(t), nil)
	_, docs["a file that sets every other field"] = compileFile(t, everyField, nil)
	for name, doc := range docs {
		t.Run(name, func(t *testing.T) {
			out, err := Render(doc)
			if err != nil {
				t.Fatalf("Render: %v", err)
			}
			f, found := Decode(out)
			if len(found) > 0 {
				t.Fatalf("the file does not read: %v\n%s", strs(found), out)
			}
			_, got, err := Compile(f, sourcesOf(doc))
			if err != nil {
				t.Fatalf("Compile: %v", err)
			}
			if want, err := policydoc.Encode(&doc); err != nil || !bytes.Equal(got, want) {
				t.Errorf("the rendered file compiles to %s, want %s (%v)\n%s", got, want, err, out)
			}
		})
	}
}

func TestRenderRefusesATimeThatTheFileCantSpell(t *testing.T) {
	_, example := compileFile(t, readExample(t), nil)
	delegated := func(expires int64) policydoc.Doc {
		doc := example
		d, _ := doc.Delegations.Get("ci")
		d.Expires = expires
		doc.Delegations = ents(t, policydoc.Entry[policydoc.Delegation]{Name: "ci", Value: d})
		return doc
	}
	lapsed := example
	lapsed.Expires = policydoc.MaxExpires + 1
	tests := []struct {
		name string
		doc  policydoc.Doc
		says string
	}{
		{"a delegation that expires in year 10000", delegated(policydoc.MaxExpires + 1), `delegations["ci"].expires`},
		{"a policy that expires in year 10000", lapsed, "expires is the Unix time"},
		{"the last second of 9999", delegated(policydoc.MaxExpires), ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, err := Render(tc.doc)
			switch {
			case tc.says == "" && err != nil:
				t.Errorf("Render = %v, want the file", err)
			case tc.says != "" && (!errors.Is(err, ErrNotRenderable) || !strings.Contains(err.Error(), tc.says) || !strings.Contains(err.Error(), "a tool other than Tilism Access")):
				t.Errorf("Render = %v, want %v naming %q and the tool", err, ErrNotRenderable, tc.says)
			case tc.says != "" && out != nil:
				t.Errorf("Render wrote a file with the refusal: %s", out)
			}
		})
	}
}
