package publish

import (
	"fmt"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/kept"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func TestAHostThatHoldsItsBoundOfRecordsByIDKeepsNoNewOneAndCantRun(t *testing.T) {
	t.Parallel()
	set, err := kept.Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for i := range maxIDOnly {
		set.Put(kept.Record{ID: bundle.RecordID(fmt.Appendf(nil, "held %d", i)), Scope: names.ScopeTenant}, []string{"web1"})
	}
	flood := bundle.RecordID([]byte("a new record past every room"))
	set.Put(kept.Record{ID: flood, Scope: names.ScopeTenant, Namespace: bundle.NamespaceRevokeNarrowing, Object: []byte("a new record past every room")}, []string{"web1"})
	rc := newRecordsCheck(set, nil, nil, tenant, nil, 0, time.Unix(1_700_000_000, 0), time.Now, nil)
	rc.fresh[flood] = true
	h := &hostRun{name: "web1", past: map[string]bool{flood: true}}
	if rc.byID(h) {
		t.Error("a host past its bound of records kept by their ID can run")
	}
	if _, ok := set.Get(flood); ok || set.Len() != maxIDOnly {
		t.Errorf("the kept set holds %d records and the new one is kept %v, want the %d held and not the new one", set.Len(), ok, maxIDOnly)
	}
}
