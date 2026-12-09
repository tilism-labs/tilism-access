package state

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

func TestTheCARecordReadsBackAndRefusesAFaultThatNoReportCanCarry(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	if _, ok, err := e.store.CAKeys(ctx); err != nil || ok {
		t.Fatalf("CAKeys on a host with none = ok %v, %v; want false and no error", ok, err)
	}
	var pair [2]ssh.PublicKey
	for i := range pair {
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pair[i], err = ssh.NewPublicKey(&k.PublicKey)
		e.must(err)
	}
	want := CAKeys{Pair: hostreport.CAKeys{Custody: hostreport.CustodyFile, Pub: pair[0], RelayPub: pair[1]},
		Fault: hostreport.Refusal{Kind: hostreport.KindCAStart, Text: "the start failed"}, Retry: 1_900_000_000, Tries: 2,
		Started: "sha256:" + strings.Repeat("ab", 32)}
	e.must(e.store.SetCAKeys(ctx, want))
	got, ok, err := e.store.CAKeys(ctx)
	_, gotPub, _ := got.Pair.Lines()
	_, wantPub, _ := want.Pair.Lines()
	if err != nil || !ok || gotPub != wantPub || got.Fault != want.Fault || got.Retry != want.Retry || got.Tries != want.Tries || got.Started != want.Started {
		t.Errorf("CAKeys = %+v, %v, %v; want %+v", got, ok, err, want)
	}
	if err := e.store.SetCAKeys(ctx, CAKeys{Started: "not a hash"}); !errors.Is(err, errCAKeys) {
		t.Errorf("SetCAKeys of a started that is no hash = %v, want errCAKeys", err)
	}
	for _, fault := range []hostreport.Refusal{
		{Kind: hostreport.KindCAStart, Text: "a fault\nover 2 lines"},
		{Kind: "render", Text: "a kind that is not the CA's"},
		{Kind: hostreport.KindCAStart, Subject: "x", Text: "a subject"},
	} {
		if err := e.store.SetCAKeys(ctx, CAKeys{Fault: fault}); !errors.Is(err, errCAKeys) {
			t.Errorf("SetCAKeys of the fault %+v = %v, want errCAKeys", fault, err)
		}
	}
}
