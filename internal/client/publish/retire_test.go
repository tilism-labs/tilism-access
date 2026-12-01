package publish

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func retireTargets(scope string, n int) []retireTarget {
	var out []retireTarget
	for i := range n {
		out = append(out, retireTarget{Scope: scope, Raw: []byte(scope + " record " + strconv.Itoa(i))})
	}
	return out
}

func (w *world) inRevocation(t *testing.T, fn func(ctx context.Context, r revocation) error) error {
	t.Helper()
	p := w.publisher()
	return p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		r, err := p.openRevocation(t.Context(), paths, s, "")
		if err != nil {
			return err
		}
		return fn(t.Context(), r)
	})
}

func TestRetiresAreGroupedByScopeInTheGroupsOfPackRetires(t *testing.T) {
	t.Parallel()
	groups, err := retireGroups(slices.Concat(retireTargets("tenant", 257), retireTargets("server:"+botServer, 2)))
	if err != nil {
		t.Fatal(err)
	}
	var scopes []string
	var sizes []int
	for _, g := range groups {
		scopes, sizes = append(scopes, g.scope), append(sizes, len(g.ids))
		if !slices.IsSorted(g.ids) {
			t.Errorf("the group of scope %s is not in ascending ID order", g.scope)
		}
		for i, id := range g.ids {
			if bundle.RecordID(g.named[i]) != id {
				t.Fatalf("the group of scope %s holds other bytes than its ID %d names", g.scope, i)
			}
		}
	}
	if want := []string{"server:" + botServer, "tenant", "tenant"}; !slices.Equal(scopes, want) || !slices.Equal(sizes, []int{2, 256, 1}) {
		t.Errorf("the groups are of scopes %v and sizes %v, want %v and [2 256 1]", scopes, sizes, want)
	}
}

func TestEachGroupOfRetiresIsSignedThroughSignRecordAndPosted(t *testing.T) {
	t.Parallel()
	w := newRevokeWorld(t)
	before := len(w.asked(t))
	post := func(ctx context.Context, r revocation) error {
		_, err := r.postRetires(ctx, retireTargets("tenant", 257))
		return err
	}
	if err := w.inRevocation(t, post); err != nil {
		t.Fatalf("postRetires: %v", err)
	}
	if got, want := w.signedSince(t, before), []string{"sign-record", "sign-record"}; !slices.Equal(got, want) {
		t.Errorf("the helper was asked %v, want %v: 1 call for each group and no sign", got, want)
	}
	var sizes []int
	for i := range w.co.posted {
		if ns := w.postedNamespace(t, i); ns != bundle.NamespaceRevokeOwner {
			t.Fatalf("the posted record %d is in %q, want the owner namespace", i, ns)
		}
		sizes = append(sizes, w.postedRevocation(t, i, bundle.KindRevokeOwner).Retire.Len())
	}
	if !slices.Equal(sizes, []int{256, 1}) {
		t.Errorf("the posted records retire %v records, want [256 1]", sizes)
	}
}

func TestARetireThatCannotBeShownIsNeitherSignedNorPosted(t *testing.T) {
	t.Parallel()
	for _, row := range []struct {
		name  string
		setUp func(t *testing.T, w *revokeWorld)
		do    func(ctx context.Context, r revocation) error
		want  error
		asked []string
	}{
		{"a helper that has no sign-record and a named record that does not read", func(t *testing.T, w *revokeWorld) { w.helper.set(t, signertest.FaultEnv, signertest.FaultNoRecord) },
			func(ctx context.Context, r revocation) error {
				_, err := r.postRetires(ctx, retireTargets("tenant", 2))
				return err
			},
			errNotDescribed, []string{"sign-record"}},
		{"a target of a server's scope, which the record check drops", func(*testing.T, *revokeWorld) {},
			func(ctx context.Context, r revocation) error {
				_, err := r.postRetires(ctx, retireTargets("server:"+botServer, 1))
				return err
			}, errRetireScope, nil},
	} {
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			w := newRevokeWorld(t)
			row.setUp(t, w)
			before := len(w.asked(t))
			if err := w.inRevocation(t, row.do); !errors.Is(err, row.want) {
				t.Fatalf("got %v, want %v", err, row.want)
			}
			if got := w.signedSince(t, before); !slices.Equal(got, row.asked) {
				t.Errorf("the helper was asked %v, want %v", got, row.asked)
			}
			if len(w.co.posted) != 0 {
				t.Errorf("%d records were posted", len(w.co.posted))
			}
		})
	}
}
