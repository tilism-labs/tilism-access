package sshconfig

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func TestHopChainsThatBreakARuleSkipOnlyTheirHosts(t *testing.T) {
	rows := []struct {
		name    string
		hops    string
		without string
		skipped map[string]string
		written map[string]string
	}{
		{
			name: "a host that lists itself", hops: `{"version":1,"hops":{"web1":["web1"]}}`,
			skipped: map[string]string{"web1": "loops back"},
		},
		{
			name: "a chain that returns to its start", hops: `{"version":1,"hops":{"web1":["web2"],"web2":["web1"]}}`,
			skipped: map[string]string{"web1": "loops back", "web2": "loops back"},
		},
		{
			name: "a hop that a host lists twice", hops: `{"version":1,"hops":{"web1":["bastion","bastion"]}}`,
			skipped: map[string]string{"web1": "loops back"},
		},
		{
			name: "a hop that is not a host of the policy", hops: `{"version":1,"hops":{"web1":["nowhere"]}}`,
			skipped: map[string]string{"web1": "not a host of the policy"},
		},
		{
			name: "a hop that has no block", hops: `{"version":1,"hops":{"web1":["bare"]}}`, without: "bare",
			skipped: map[string]string{"web1": "has no block", "bare": "no target"},
		},
		{
			name: "3 hops in all", hops: `{"version":1,"hops":{"web1":["bastion"],"web2":["web1"],"web3":["web2"]}}`,
			skipped: map[string]string{"web3": "longer than 2 hops"},
			written: map[string]string{"web1": "bastion", "web2": "web1"},
		},
		{
			name: "2 hops, each with a hop of its own", hops: `{"version":1,"hops":{"web1":["bastion","edge"],"edge":["bastion"]}}`,
			skipped: map[string]string{"web1": "longer than 2 hops"},
			written: map[string]string{"edge": "bastion"},
		},
		{
			name: "a host behind a host that is skipped", hops: `{"version":1,"hops":{"web1":["web1"],"web2":["web1"]}}`,
			skipped: map[string]string{"web1": "loops back", "web2": "loops back"},
		},
		{
			name: "2 hops that have none of their own", hops: `{"version":1,"hops":{"web1":["bastion","edge"]}}`,
			written: map[string]string{"web1": "bastion,edge"},
		},
		{
			name: "a key that is no host of the policy", hops: `{"version":1,"hops":{"removed":["bastion"],"web1":["bastion"]}}`,
			skipped: map[string]string{"removed": "no host of the policy"},
			written: map[string]string{"web1": "bastion"},
		},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			for _, name := range []string{"bastion", "edge", "web1", "web2", "web3"} {
				f.add(name, targetOf("ops@"+name+".example.test"))
			}
			if tc.without != "" {
				f.add(tc.without, policydoc.Host{})
			}
			f.hops = tc.hops
			skipped, err := f.write()
			if err != nil {
				t.Fatalf("Write: %v", err)
			}
			got := map[string]string{}
			for _, s := range skipped {
				got[s.Name] = s.Reason
			}
			if len(got) != len(tc.skipped) {
				t.Errorf("the result names %v, want the hosts %v", got, tc.skipped)
			}
			for name, part := range tc.skipped {
				if !strings.Contains(got[name], part) {
					t.Errorf("the reason for %s is %q, want it to hold %q", name, got[name], part)
				}
				if tc.without != name && !strings.Contains(got[name], HopsFile) {
					t.Errorf("the reason for %s is %q, want it to name %s", name, got[name], HopsFile)
				}
			}
			blocks := blocksOf(f.config())
			for _, name := range []string{"bastion", "edge"} {
				if _, ok := blocks[name]; !ok {
					t.Errorf("%s has no block, and no rule of its own takes it away", name)
				}
			}
			for name, block := range blocks {
				jump, _ := option(block, "ProxyJump")
				if jump != tc.written[name] {
					t.Errorf("%s has ProxyJump %q, want %q", name, jump, tc.written[name])
				}
			}
			for name := range tc.skipped {
				if _, ok := blocks[name]; ok {
					t.Errorf("%s has a block and is in the result", name)
				}
			}
		})
	}
}

func TestLoadHopsReadsOnlyAVersion1ListOfHostNames(t *testing.T) {
	big := `{"version":1,"hops":{}}` + strings.Repeat(" ", maxHopsFile)
	rows := []struct {
		name string
		file string
		want Hops
		err  error
	}{
		{name: "no file", want: Hops{}},
		{name: "an empty list", file: `{"version":1,"hops":{}}`, want: Hops{}},
		{name: "1 hop", file: `{"version":1,"hops":{"web2":["bastion"]}}`, want: Hops{"web2": {"bastion"}}},
		{name: "2 hops, in order", file: `{"hops":{"web2":["bastion","edge"]},"version":1}`, want: Hops{"web2": {"bastion", "edge"}}},
		{name: "another version", file: `{"version":2,"hops":{}}`, err: ErrHops},
		{name: "no version", file: `{"hops":{}}`, err: ErrHops},
		{name: "an unknown field", file: `{"version":1,"hops":{},"via":{}}`, err: ErrHops},
		{name: "data after the value", file: `{"version":1,"hops":{}} {}`, err: ErrHops},
		{name: "3 hops", file: `{"version":1,"hops":{"web2":["a","b","c"]}}`, err: ErrHops},
		{name: "no hop", file: `{"version":1,"hops":{"web2":[]}}`, err: ErrHops},
		{name: "a host in upper case", file: `{"version":1,"hops":{"Web2":["bastion"]}}`, err: ErrHops},
		{name: "a hop in upper case", file: `{"version":1,"hops":{"web2":["Bastion"]}}`, err: ErrHops},
		{name: "a hop given as an address", file: `{"version":1,"hops":{"web2":["10.0.0.9"]}}`, err: ErrHops},
		{name: "a hop with a user", file: `{"version":1,"hops":{"web2":["root@bastion"]}}`, err: ErrHops},
		{name: "not JSON", file: `hops`, err: ErrHops},
		{name: "over the cap", file: big, err: localstate.ErrTooLarge},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			state := t.TempDir()
			if tc.file != "" {
				if err := os.WriteFile(filepath.Join(state, HopsFile), []byte(tc.file), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := LoadHops(state)
			if tc.err != nil {
				if !errors.Is(err, tc.err) || !errors.Is(err, ErrHops) {
					t.Fatalf("LoadHops = %v, %v; want %v and %v", got, err, ErrHops, tc.err)
				}
				return
			}
			if err != nil || len(got) != len(tc.want) {
				t.Fatalf("LoadHops = %v, %v; want %v", got, err, tc.want)
			}
			for host, list := range tc.want {
				if strings.Join(got[host], ",") != strings.Join(list, ",") {
					t.Errorf("the hops of %s are %v, want %v", host, got[host], list)
				}
			}
		})
	}
}
