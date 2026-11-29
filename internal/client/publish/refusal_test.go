package publish

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

func (w *world) keptPair(t *testing.T) changes.Change {
	t.Helper()
	kept, err := changes.Read(t.Context(), filepath.Join(w.paths.Owner, localstate.PendingPublishFile))
	if err != nil {
		t.Fatal(err)
	}
	return kept
}

func TestStatusNamesTheKeptPairFromThisDevicesFilesAlone(t *testing.T) {
	t.Parallel()
	w := newWorld(t, "", nil)
	w.co.downPublish.Store(true)
	if err := w.publish(t); err == nil {
		t.Fatal("a publish to a coordination service that is down succeeded")
	}
	w.co.downPublish.Store(false)
	pair := w.keptPair(t)
	st, err := w.publisher().Status(t.Context(), StatusAsk{Kept: true})
	want := KeptChange{ID: pair.ID(), Version: 1, Hash: policydoc.Hash(pair.Pair.GetPolicy().GetObject()), Refused: changes.NotRefused}
	if err != nil || st.Kept == nil || *st.Kept != want {
		t.Errorf("Status = %+v, %v, want the kept pair %+v", st.Kept, err, want)
	}
	if st, err := w.publisher().Status(t.Context(), StatusAsk{}); err != nil || st.Kept != nil {
		t.Errorf("Status of a caller that did not ask for the pair = %+v, %v, want none", st.Kept, err)
	}
}

func TestAPairThatIsCancelledTakesItsRefusalWithIt(t *testing.T) {
	t.Parallel()
	w, _ := serverWorld(t, "")
	w.co.refusal.Store(int32(ownerv1.Refusal_REFUSAL_UNKNOWN_FIELD))
	w.co.refuse.Store(true)
	if err := w.publish(t); err == nil {
		t.Fatal("a publish that the coordination service refuses succeeded")
	}
	st, err := w.publisher().Status(t.Context(), StatusAsk{Kept: true})
	if err != nil || st.Kept == nil || st.Kept.Refused != changes.RefusedRetrying {
		t.Fatalf("Status = %+v, %v, want the kept pair with its refusal %q", st.Kept, err, changes.RefusedRetrying)
	}
	digits, err := changes.ParseID(st.Kept.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.publisher().CancelChange(t.Context(), digits); err != nil {
		t.Fatal(err)
	}
	w.co.refuse.Store(false)
	w.co.deny.Store(true)
	w.admin.In = strings.NewReader("y\n")
	if err := w.publish(t); err == nil {
		t.Fatal("a publish whose call token is refused succeeded")
	}
	w.co.deny.Store(false)
	if st, err := w.publisher().Status(t.Context(), StatusAsk{Kept: true}); err != nil || st.Kept == nil || st.Kept.Refused != changes.NotRefused {
		t.Errorf("Status = %+v, %v, want a new pair that no refusal has reached", st.Kept, err)
	}
}
