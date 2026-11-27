package signer

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func namedRecords(n, size int) (named [][]byte, ids []string) {
	named, ids = make([][]byte, 0, n), make([]string, 0, n)
	for i := range n {
		raw := bytes.Repeat([]byte{'r'}, size)
		copy(raw, strconv.Itoa(i))
		named, ids = append(named, raw), append(ids, bundle.RecordID(raw))
	}
	return named, ids
}

func retireRecord(t testing.TB, ids ...string) Document {
	t.Helper()
	_, raw, err := bundle.NewRevocationDraft(bundle.KindRevokeOwner, bundle.Revocation{
		Tenant: tenantA, Role: "owner", Scope: "tenant", TS: 1_700_000_000, Retire: bundle.NewList(ids...)})
	if err != nil {
		t.Fatal(err)
	}
	return document(bundle.NamespaceRevokeOwner, raw)
}

func TestARecordIsSignedThroughTheHelperAndTheLimitsAreThoseOfPackRetires(t *testing.T) {
	most, mostIDs := namedRecords(maxNamedRecords+1, 8)
	packed := make([]bundle.RetireTarget, len(mostIDs))
	for i, id := range mostIDs {
		packed[i] = bundle.RetireTarget{ID: id, Bytes: len(most[i])}
	}
	groups, err := bundle.PackRetires(packed)
	if err != nil || len(groups) != 2 || len(groups[0]) != maxNamedRecords || len(groups[1]) != 1 {
		t.Fatalf("PackRetires gave %d groups of sizes %v, %v, want 256 and then 1: the limits of SignRecord are not its own", len(groups), groups, err)
	}
	full, fullIDs := namedRecords(maxNamedRecords, 65_536)
	bytesPacked := make([]bundle.RetireTarget, len(fullIDs))
	for i, id := range fullIDs {
		bytesPacked[i] = bundle.RetireTarget{ID: id, Bytes: len(full[i])}
	}
	if g, err := bundle.PackRetires(bytesPacked); err != nil || len(g) != 1 {
		t.Fatalf("PackRetires gave %d groups for 256 records of 65,536 bytes, %v, want 1: the byte cap is not the floor", len(g), err)
	}
	if err := checkRecord(retireRecord(t, fullIDs...), full); err != nil {
		t.Errorf("256 records of 65,536 bytes, which are 16,777,216: %v", err)
	}

	s, logPath := loadHelper(t, "")
	record := retireRecord(t, groups[0]...)
	rawOf := map[string][]byte{}
	for i, id := range mostIDs {
		rawOf[id] = most[i]
	}
	inGroup := make([][]byte, len(groups[0]))
	for i, id := range groups[0] {
		inGroup[i] = rawOf[id]
	}
	sig, err := SignRecord(s, record, inGroup)
	if err != nil {
		t.Fatal(err)
	}
	verifyDoc(t, s, bundle.NamespaceRevokeOwner, record, sig)
	if c := batchCalls(t, logPath); !slices.Equal(c, []string{"sign-record"}) {
		t.Errorf("the helper was asked %q, want 1 sign-record for the whole group", c)
	}
}

// A record that is not what `sign-record` signs is refused before the helper runs, so that no touch is asked for it.
func TestSignRecordRefusesARequestThatIsNotWhatItsOperationSigns(t *testing.T) {
	named, ids := namedRecords(3, 10)
	tooMany, tooManyIDs := namedRecords(maxNamedRecords+1, 8)
	heavy, heavyIDs := namedRecords(17, 1<<20)
	for _, row := range []struct {
		name   string
		record Document
		named  [][]byte
		text   string
	}{
		{"a record of another namespace's preimage", document(policydoc.Namespace, retireRecord(t, ids...).Msg), named, "not the SSHSIG preimage"},
		{"a preimage of another message", Document{Data: sshsig.Preimage(bundle.NamespaceRevokeOwner, []byte("another")), Msg: retireRecord(t, ids...).Msg}, named, "not the SSHSIG preimage"},
		{"a message that is no record", document(bundle.NamespaceRevokeOwner, []byte(`{"tenant":"x"}`)), nil, "the record"},
		{"a named record that is missing", retireRecord(t, ids...), named[:2], "the record retires 3 records, and 2 are named"},
		{"a named record too many", retireRecord(t, ids[:2]...), named, "the record retires 2 records, and 3 are named"},
		{"a retire that names 1 ID twice, with its record named twice", retireRecord(t, ids[0], ids[0], ids[1]), [][]byte{named[0], named[0], named[1]}, "the record retires 2 records, and 3 are named"},
		{"the named records out of order", retireRecord(t, ids...), [][]byte{named[1], named[0], named[2]}, "named record 0"},
		{"a named record that does not hash to its ID", retireRecord(t, ids...), [][]byte{named[0], named[1], []byte("another")}, "named record 2"},
		{"257 named records", retireRecord(t, tooManyIDs...), tooMany, "257 named records"},
		{"more than 16,777,216 bytes of named records", retireRecord(t, heavyIDs...), heavy, "17825792 bytes"},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, logPath := loadHelper(t, "")
			sig, err := SignRecord(s, row.record, row.named)
			if !errors.Is(err, ErrShape) || !strings.Contains(fmt.Sprint(err), row.text) || sig != nil {
				t.Errorf("got %v and %v, want %v and the text %q", sig, err, ErrShape, row.text)
			}
			if c := batchCalls(t, logPath); len(c) != 0 {
				t.Errorf("the helper was asked %q, and it should not have been run", c)
			}
		})
	}
}

func TestSignRecordAnswersAreErrorsThatSendNothingElseToTheHelper(t *testing.T) {
	named, ids := namedRecords(2, 10)
	record := retireRecord(t, ids...)
	for _, row := range []struct {
		name  string
		fault string
		want  error
	}{
		{"bad sign-record framing", signertest.FaultBadFraming, ErrRecordFraming},
		{"refusing to sign this record", signertest.FaultRefuseRecord, ErrRecordRefused},
		{"refusing to sign: unconfirmed baseline", signertest.FaultUnconfirmedBaseline, ErrUnconfirmedBaseline},
		{"unknown command", signertest.FaultNoRecord, ErrRecordUnsupported},
		{"a failure that is none of the answers", signertest.FaultFail, ErrHelper},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, logPath := loadHelper(t, row.fault)
			sig, err := SignRecord(s, record, named)
			if !errors.Is(err, row.want) || !errors.Is(err, ErrHelper) || sig != nil {
				t.Fatalf("got %v and %v, want %v from the helper", sig, err, row.want)
			}
			for _, other := range []error{ErrRecordFraming, ErrRecordRefused, ErrUnconfirmedBaseline, ErrRecordUnsupported} {
				if !errors.Is(row.want, other) && errors.Is(err, other) {
					t.Errorf("got %v, which is %v, and want only %v", err, other, row.want)
				}
			}
			if strings.Contains(err.Error(), string(record.Msg)) {
				t.Errorf("the error holds the record: %v", err)
			}
			if c := batchCalls(t, logPath); !slices.Equal(c, []string{"sign-record"}) {
				t.Errorf("the helper was asked %q, want 1 sign-record and no sign of the record on its own", c)
			}
		})
	}
}

func TestASignerThatIsNotAnExecHelperSignsNoRecord(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	named, ids := namedRecords(1, 10)
	if _, err := SignRecord(s, retireRecord(t, ids...), named); !errors.Is(err, ErrRecordUnsupported) {
		t.Errorf("got %v, want %v", err, ErrRecordUnsupported)
	}
}
