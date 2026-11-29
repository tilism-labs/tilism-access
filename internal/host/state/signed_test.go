package state

import (
	"reflect"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/host/signedjournal"
)

func TestTheSignedJournalReadsBackAsItWasWritten(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	if j, err := e.store.Signed(ctx); err != nil || len(j.Entries) != 0 {
		t.Fatalf("Signed on a host with none: %+v, %v; want the empty journal", j, err)
	}
	want := signedjournal.Journal{Entries: []signedjournal.Entry{{Cert: []byte("cert"), ID: "00112233445566778899aabbccddeeff", TS: 1700000000}}}
	e.must(e.store.SetSigned(ctx, want))
	got, err := e.open().Signed(ctx)
	file := `{"entries":[{"cert":"Y2VydA==","id":"00112233445566778899aabbccddeeff","ts":1700000000}],"v":1}`
	if err != nil || !reflect.DeepEqual(got, want) || string(e.read(signedName)) != file {
		t.Errorf("after writing %+v: read %+v, error %v, file %s; want it back as %s", want, got, err, e.read(signedName), file)
	}
	e.must(e.store.SetSigned(ctx, signedjournal.Journal{}))
	if j, err := e.open().Signed(ctx); err != nil || len(j.Entries) != 0 || string(e.read(signedName)) != `{"entries":[],"v":1}` {
		t.Errorf("after writing the empty journal: read %+v, error %v, file %s; want the empty journal and {\"entries\":[],\"v\":1}", j, err, e.read(signedName))
	}
	e.must(e.store.DropSigned(ctx))
	if j, err := e.open().Signed(ctx); err != nil || len(j.Entries) != 0 {
		t.Errorf("Signed after the drop: %+v, %v; want the empty journal", j, err)
	}
	e.must(e.store.DropSigned(ctx))
}
