package cahosted

import (
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func pendingTenant(t *testing.T, docs func(key string) []policydoc.Signed, calls *int) (*tenantRun, *Store, PendingKey) {
	t.Helper()
	s, _ := openStore(t, nil)
	p, err := s.Bind(tenantN(1), policydoc.Anchor{Keys: []string{lineN(adminA)}, Threshold: 1}, epoch)
	if err != nil {
		t.Fatal(err)
	}
	return &tenantRun{tenant: tenantN(1), store: s, fetch: fetchOf(docs(lineOf(p.Signer.PublicKey())), calls), verifier: newVerifier(t),
		vendor: signerN(vendorRelay).PublicKey(), now: func() time.Time { return epoch }, log: quiet, obs: nopObserver{}}, s, p
}

func TestHeadNamedTriesAPendingKeyOnlyWhenTheHeadsVersionChanged(t *testing.T) {
	calls := 0
	docs := func(key string) []policydoc.Signed {
		return chain(t, version{ca: otherCA}, version{ca: otherCA}, version{caLine: key})
	}
	tn, s, p := pendingTenant(t, docs, &calls)
	for _, step := range []struct {
		version  uint64
		promoted bool
		fetched  bool
	}{
		{2, false, true},
		{2, false, false},
		{3, true, true},
	} {
		before := calls
		promoted, err := tn.HeadNamed(t.Context(), step.version)
		if err != nil || promoted != step.promoted || (calls > before) != step.fetched {
			t.Fatalf("HeadNamed(%d) = %v, %v with %d fetches; want promoted: %v, fetched: %v", step.version, promoted, err, calls-before, step.promoted, step.fetched)
		}
	}
	if cur, ok := s.Current(tenantN(1)); !ok || cur.ID != p.ID {
		t.Errorf("the current key is %v, want the key that was pending (%v)", cur.ID, p.ID)
	}
}
