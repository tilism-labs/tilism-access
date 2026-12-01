package bundle

import (
	"errors"
	"iter"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

var retireDrops = []DroppedKey{{Role: "agent", Key: pub(30)}, {Role: "delegated:gone", Key: pub(31)}, {Role: "owner", Key: pub(33)}}

func listDropped(recs ...Stored) (ids []string, sizes []int, cosigned []string, skipped []SkippedRecord, err error) {
	err = ListDroppedRecords(revGrants(), retireDrops, seq(recs...), hostNow, func(l ListedRecord) bool {
		ids, sizes = append(ids, l.ID), append(sizes, l.Bytes)
		if l.Cosigned {
			cosigned = append(cosigned, l.ID)
		}
		return true
	}, func(s SkippedRecord) { skipped = append(skipped, s) })
	return ids, sizes, cosigned, skipped, err
}

func TestDroppedKeysSignedCountsOnlyAKeyDroppedFromTheRecordsRole(t *testing.T) {
	d := NewDroppedKeys(retireDrops)
	for _, tt := range []struct {
		name    string
		d       DroppedKeys
		role    string
		signers []ssh.PublicKey
		want    bool
	}{
		{name: "a key dropped from the record's role", d: d, role: "agent", signers: []ssh.PublicKey{pub(29), pub(30)}, want: true},
		{name: "a key dropped from another role", d: d, role: "delegated:gone", signers: []ssh.PublicKey{pub(30)}},
		{name: "no dropped key", d: d, role: "agent", signers: []ssh.PublicKey{pub(29)}},
		{name: "the zero value", role: "agent", signers: []ssh.PublicKey{pub(30)}},
		{name: "a nil dropped key and a nil signer", d: NewDroppedKeys([]DroppedKey{{Role: "agent"}}), role: "agent", signers: []ssh.PublicKey{nil}},
	} {
		if got := tt.d.Signed(tt.role, tt.signers); got != tt.want {
			t.Errorf("%s: Signed is %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestListDroppedRecordsListsWhatOnlyADroppedKeyOfItsRoleSigned(t *testing.T) {
	agent := record("agent", Target{Key: testKey(4)})
	delegated := func(role string) Revocation { return record(role, Target{CA: testKey(5), Serial: 1}) }
	week := int64(7 * 24 * 3600)
	brokenOwner := stored(t, record("owner", Target{CA: testKey(5), Serial: 3}), 1)
	brokenOwner.Load = func() ([]byte, error) { return nil, errors.New("disk") }
	for _, row := range []struct {
		name             string
		rec              Stored
		listed, cosigned bool
	}{
		{"an agent record that only the dropped read key signed", stored(t, agent, 30), true, false},
		{"an agent record that a read key of the head also signed", stored(t, agent, 30, 3), true, true},
		{"an agent record that no dropped key signed", stored(t, agent, 32), false, false},
		{"an owner record that only the dropped admin key signed", stored(t, record("owner", Target{CA: testKey(5), Serial: 4}), 33), true, false},
		{"a delegated record that only the dropped delegate key signed", stored(t, delegated("delegated:gone"), 31), true, false},
		{"a record of another delegation that the dropped delegate key signed", stored(t, delegated("delegated:dev"), 31), false, false},
		{"a delegated record that a key of another delegation of the head also signed", stored(t, delegated("delegated:gone"), 31, 11), true, false},
		{"an agent record that the clock spends", stored(t, record("agent", Target{CA: testKey(5), Serial: 2, NotAfter: hostNow.Unix() - week - 1}), 30), false, false},
		{"an owner record that does not load and that no dropped key signed, which the listing does not read", brokenOwner, false, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			ids, sizes, cosigned, skipped, err := listDropped(row.rec)
			if err != nil || skipped != nil {
				t.Fatalf("skipped %v, error %v; want neither", skipped, err)
			}
			if got := len(ids) == 1; got != row.listed || (len(cosigned) == 1) != row.cosigned {
				t.Fatalf("listed %v with %v cosigned; want listed %v, cosigned %v", ids, cosigned, row.listed, row.cosigned)
			}
			if raw, _ := row.rec.Load(); row.listed && (ids[0] != row.rec.ID || sizes[0] != len(raw)) {
				t.Errorf("listed %s of %d bytes; want %s of %d", ids[0], sizes[0], row.rec.ID, len(raw))
			}
		})
	}
}

func TestListDroppedRecordsSkipsARecordItCannotJudgeAndGoesOn(t *testing.T) {
	listable := stored(t, record("agent", Target{Key: testKey(4)}), 30)
	undecodable := Stored{ID: RecordID([]byte(`{}`)), Namespace: NamespaceRevokeAgent, Signers: pubs(30), Load: func() ([]byte, error) { return []byte(`{}`), nil }}
	otherTenant := record("agent", Target{Key: testKey(6)})
	otherTenant.Tenant = tenantB
	for _, row := range []struct {
		name string
		bad  Stored
		want error
	}{
		{"a record that does not decode", undecodable, ErrMissingField},
		{"a record of another tenant", stored(t, otherTenant, 30), ErrScope},
		{"a record served again after it was listed", listable, ErrDuplicateID},
	} {
		t.Run(row.name, func(t *testing.T) {
			ids, _, _, skipped, err := listDropped(row.bad, listable)
			if err != nil || !slices.Equal(ids, []string{listable.ID}) {
				t.Fatalf("listed %v, error %v; want %s listed", ids, err, listable.ID)
			}
			if len(skipped) != 1 || skipped[0].ID != row.bad.ID || !errors.Is(skipped[0].Err, row.want) {
				t.Errorf("skipped %v; want %s skipped for %v", skipped, row.bad.ID, row.want)
			}
		})
	}
}

func TestListDroppedRecordsRefuses(t *testing.T) {
	recs := seq(stored(t, record("agent", Target{Key: testKey(4)}), 30))
	errStream := errors.New("the stream broke")
	ignore := func(SkippedRecord) {}
	for _, row := range []struct {
		name    string
		dropped []DroppedKey
		clock   time.Time
		recs    iter.Seq2[Stored, error]
		skip    func(SkippedRecord)
		want    error
	}{
		{"no dropped key", nil, hostNow, recs, ignore, ErrInvalid},
		{"a dropped key of a role that signs no records", []DroppedKey{{Role: "sync", Key: pub(1)}}, hostNow, recs, ignore, ErrInvalid},
		{"a nil dropped key", []DroppedKey{{Role: "agent"}}, hostNow, recs, ignore, ErrKey},
		{"no clock", retireDrops, time.Time{}, recs, ignore, ErrInvalid},
		{"no skip callback", retireDrops, hostNow, recs, nil, ErrInvalid},
		{"a stream that breaks", retireDrops, hostNow, func(yield func(Stored, error) bool) { yield(Stored{}, errStream) }, ignore, errStream},
	} {
		t.Run(row.name, func(t *testing.T) {
			var listed []string
			err := ListDroppedRecords(revGrants(), row.dropped, row.recs, row.clock, func(l ListedRecord) bool {
				listed = append(listed, l.ID)
				return true
			}, row.skip)
			if !errors.Is(err, row.want) || !slices.Equal(listed, nil) {
				t.Errorf("listed %v, error %v; want nothing listed and %v", listed, err, row.want)
			}
		})
	}
}
