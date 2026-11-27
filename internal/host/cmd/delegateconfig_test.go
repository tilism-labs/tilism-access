//go:build unix

package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/host/delegateconf"
	"github.com/tilism-labs/tilism-access/internal/host/state"
	"github.com/tilism-labs/tilism-access/internal/hostanswer"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

const (
	completeRule = `{"account":"deploy","agent":"agent-m","host":"s1","max_ttl":"1h"}`
	oneRuleFile  = `{"rules":[` + completeRule + `]}`
	twoRuleFile  = `{"rules":[` + completeRule + `,` + completeRule + `],"window_hours":"08-17"}`
	noAccount    = `{"rules":[{"agent":"agent-m","host":"s1","max_ttl":"1h"}]}`
)

func TestWriteDelegateConfigWritesWhatItReadsBackAndNothingElse(t *testing.T) {
	r := newRig(t)
	file := filepath.Join(r.paths.Etc, delegateconf.Name)
	for _, c := range []struct {
		name  string
		stdin string
		code  int
		rules uint64
		file  string
	}{
		{"a first file makes etc and the file", oneRuleFile, exitOK, 1, oneRuleFile},
		{"a second file replaces the first", twoRuleFile, exitOK, 2, twoRuleFile},
		{"a rule with no account writes nothing", noAccount, exitFail, 0, twoRuleFile},
	} {
		t.Run(c.name, func(t *testing.T) {
			code := r.run(c.stdin, "write-delegate-config")
			got, err := hostanswer.DecodeDelegateConfig(r.out.Bytes())
			switch {
			case code != c.code:
				t.Errorf("exited %d (%s), want %d", code, r.errOut.String(), c.code)
			case c.code == exitOK && (err != nil || got != hostanswer.DelegateConfig{Rules: c.rules, V: 1}):
				t.Errorf("printed %q, which decodes to %+v, %v; want %d rules", r.out.String(), got, err, c.rules)
			case c.code != exitOK && r.out.Len() != 0:
				t.Errorf("a refused input printed %q, want no answer", r.out.String())
			}
			b, err := os.ReadFile(file) //nolint:gosec // G304: a path of the test's own fixture
			if err != nil || string(b) != c.file {
				t.Errorf("delegate.json is %.80q, %v; want %.80q", b, err, c.file)
			}
		})
	}
}

func (r *rig) heldKey() string {
	r.t.Helper()
	st, err := state.Open(r.paths.State(), r.fake, nil)
	if err != nil {
		r.t.Fatal(err)
	}
	set, _, err := st.DelegateKeys(r.t.Context())
	if err != nil || len(set.Keys) != 1 {
		r.t.Fatalf("the host holds %d delegate keys, %v; want 1", len(set.Keys), err)
	}
	return set.Keys[0].Pub
}

func delegatingTo(t *testing.T, key string) func(*bundle.Grants) {
	return func(g *bundle.Grants) {
		d := bundle.Delegation{Keys: bundle.NewList(key), Quorum: 1, Expires: 2_000_000_000,
			Scope: bundle.DelegationScope{Hosts: bundle.NewList(testServer), Kinds: bundle.NewList("cert")}}
		ents, err := bundle.NewEntries(bundle.Entry[bundle.Delegation]{Name: "ci", Value: d})
		if err != nil {
			t.Fatal(err)
		}
		g.Delegations = ents
	}
}

func TestStatusNotesAMissingDelegateConfigOnlyWhereTheAppliedDocumentDelegatesToAHeldKey(t *testing.T) {
	const missing = "delegate.json is missing on web1, so web1 signs no agent certificates. Run tilism host add web1 to write it."
	otherKey := keyLine(pubKey(t, "another delegate"))
	for _, c := range []struct {
		name   string
		to     string
		file   func(r *rig)
		note   string
		damage bool
	}{
		{name: "a held key that the document names and no file", to: "held", note: missing},
		{name: "a held key that the document names and a file that the group may write", to: "held",
			file: func(r *rig) {
				path := filepath.Join(r.paths.Etc, delegateconf.Name)
				r.write(path, oneRuleFile)
				if err := os.Chmod(path, 0o664); err != nil { //nolint:gosec // G302: a file that the group may write is what the row refuses
					r.t.Fatal(err)
				}
			},
			note: "delegate.json on web1 cannot be used ("},
		{name: "a held key that the document names and a usable file", to: "held",
			file: func(r *rig) {
				if err := delegateconf.Write(r.fake, r.paths.Etc, []byte(oneRuleFile)); err != nil {
					r.t.Fatal(err)
				}
			}},
		{name: "a held key that no delegation of the document names", to: "other"},
		{name: "a document with no delegation", to: ""},
		{name: "a key set that cannot be read", to: "held", damage: true, note: "could not tell whether delegate.json is usable"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			if c.to != "" {
				r.grants = func(g *bundle.Grants) {
					key := otherKey
					if c.to == "held" {
						key = r.heldKey()
					}
					delegatingTo(t, key)(g)
				}
			}
			r.withApplied()
			if c.file != nil {
				c.file(r)
			}
			if c.damage {
				r.write(r.path("state", "delegate-keys.json"), "not a key set")
			}
			code := r.run("", "status")
			noted := strings.Contains(r.errOut.String(), "delegate")
			switch {
			case code != exitOK:
				t.Errorf("status exited %d (%s), want 0 and the report", code, r.errOut.String())
			case c.note == "" && noted:
				t.Errorf("status said %q, want no note about delegate.json", r.errOut.String())
			case c.note != "" && !strings.Contains(r.errOut.String(), c.note):
				t.Errorf("status said %q, want it to say %q", r.errOut.String(), c.note)
			}
		})
	}
}
