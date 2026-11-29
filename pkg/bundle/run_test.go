package bundle

import (
	"errors"
	"testing"
)

func runDocs(t *testing.T, edit func(owner, delegated *Grants)) (owner, delegated Parsed) {
	t.Helper()
	g := delegatedApplied()
	d := delegatedApplied()
	if edit != nil {
		edit(&g, &d)
	}
	owner = signedGrants(t, NamespaceGrants, g, 1, 2)
	d.Version, d.Previous = g.Version+1, owner.Hash()
	d.Accounts = put(d.Accounts, "deploy", Account{Bounded: mustAccount(&d, "deploy").Bounded})
	return owner, signedGrants(t, NamespaceGrantsDelegated, d, 8, 9)
}

func TestCheckRunRefusesARunWhoseFirstDocumentIsDelegated(t *testing.T) {
	_, delegated := runDocs(t, nil)
	if _, err := CheckRun(tenantA, pubs(1, 2), 2, []Parsed{delegated}); !errors.Is(err, ErrInvalid) {
		t.Errorf("CheckRun = %v; want ErrInvalid", err)
	}
}

func TestCheckRunRefusesAFirstDocumentShortOfTheQuorum(t *testing.T) {
	g := delegatedApplied()
	short := signedGrants(t, NamespaceGrants, g, 1)
	if _, err := CheckRun(tenantA, pubs(1, 2), 2, []Parsed{short}); !errors.Is(err, ErrQuorum) {
		t.Errorf("CheckRun = %v; want ErrQuorum", err)
	}
}

func TestCheckRunRefusesALaterDocumentThatDoesNotStepFromTheOneBefore(t *testing.T) {
	owner, _ := runDocs(t, nil)
	d := delegatedApplied()
	d.Version, d.Previous = 3, "sha256:"+zeros(63)+"1"
	d.Accounts = put(d.Accounts, "deploy", Account{Bounded: mustAccount(&d, "deploy").Bounded})
	forked := signedGrants(t, NamespaceGrantsDelegated, d, 8, 9)
	if _, err := CheckRun(tenantA, pubs(1, 2), 2, []Parsed{owner, forked}); !errors.Is(err, ErrChain) {
		t.Errorf("CheckRun = %v; want ErrChain", err)
	}
}

func TestCheckRunPassesARunWhoseDelegationHasLapsed(t *testing.T) {
	owner, delegated := runDocs(t, func(owner, delegated *Grants) {
		for _, g := range []*Grants{owner, delegated} {
			d, _ := g.Delegations.Get("ci")
			d.Expires = 1_000_000_000
			g.Delegations = put(g.Delegations, "ci", d)
		}
	})
	cur := owner.Current()
	if _, err := CheckNext(cur, delegated, nil, delegatedNow); err == nil {
		t.Fatal("CheckNext accepted a document of a lapsed delegation, which the row needs refused")
	}
	base, err := CheckRun(tenantA, pubs(1, 2), 2, []Parsed{owner, delegated})
	if err != nil {
		t.Fatalf("CheckRun = %v; want a pass, since CheckStep reads no time", err)
	}
	if want, _ := delegated.Grants(); base.Version != want.Version {
		t.Errorf("the base is version %d; want the run's last document, version %d", base.Version, want.Version)
	}
}

func TestCheckRunHoldsEachDelegatedDocumentToTheOwnerDocumentThatStartedTheRun(t *testing.T) {
	owner, first := runDocs(t, nil)
	g, _ := first.Grants()
	g.Version, g.Previous = g.Version+1, first.Hash()
	second := signedGrants(t, NamespaceGrantsDelegated, g, 8, 9)
	base, err := CheckRun(tenantA, pubs(1, 2), 2, []Parsed{owner, first, second})
	if err != nil {
		t.Fatalf("CheckRun = %v; want a pass for a second delegated document, whose check needs the owner version of the run", err)
	}
	if base.Version != g.Version {
		t.Errorf("the base is version %d; want the run's last document, version %d", base.Version, g.Version)
	}
}

func TestCheckRunRefusesInputThatIsNoRun(t *testing.T) {
	owner, _ := runDocs(t, nil)
	later, _ := runDocs(t, nil)
	long := make([]Parsed, maxRun+1)
	other := delegatedApplied()
	other.Tenant = tenantB
	foreign := signedGrants(t, NamespaceGrants, other, 1, 2)
	for _, row := range []struct {
		name string
		run  []Parsed
		want error
	}{
		{"an empty run", nil, ErrInvalid},
		{"a run past a follow request's entries", long, ErrLimit},
		{"a zero document", []Parsed{{}}, ErrInvalid},
		{"an owner document after the first, which starts a run of its own", []Parsed{owner, later}, ErrInvalid},
		{"a first document of another tenant", []Parsed{foreign}, ErrScope},
	} {
		t.Run(row.name, func(t *testing.T) {
			if _, err := CheckRun(tenantA, pubs(1, 2), 2, row.run); !errors.Is(err, row.want) {
				t.Errorf("CheckRun = %v; want %v", err, row.want)
			}
		})
	}
	t.Run("a threshold that no quorum meets", func(t *testing.T) {
		if _, err := CheckRun(tenantA, pubs(1, 2), 0, []Parsed{owner}); !errors.Is(err, ErrInvalid) {
			t.Errorf("CheckRun = %v; want ErrInvalid", err)
		}
	})
}
