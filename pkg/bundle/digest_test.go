package bundle

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"iter"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

// emptyDigest is the SHA-256 of 8 zero bytes, written out so that the test does not use the code's own formula.
const emptyDigest = "sha256:af5570f5a1810b7af78caf4bc70a660f0df51e42baf91d4de5b2328de0e83dfc"

// digestOfIDs is the digest written independently of [DigestOf]: the raw IDs sorted, joined, and followed by their
// count as 8 big-endian bytes.
func digestOfIDs(ids ...string) string {
	var raw [][]byte
	for _, id := range ids {
		b, err := hex.DecodeString(strings.TrimPrefix(id, "sha256:"))
		if err != nil {
			panic(err)
		}
		raw = append(raw, b)
	}
	slices.SortFunc(raw, bytes.Compare)
	h := sha256.New()
	for _, b := range raw {
		h.Write(b)
	}
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(raw)))
	h.Write(n[:])
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

func namespaceOf(role string) string {
	switch role {
	case "owner":
		return NamespaceRevokeOwner
	case "narrowing":
		return NamespaceRevokeNarrowing
	case "agent":
		return NamespaceRevokeAgent
	}
	return NamespaceRevokeDelegated
}

func stored(t testing.TB, rev Revocation, signers ...int) Stored {
	t.Helper()
	raw, err := canon.Encode(&rev)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	return Stored{ID: RecordID(raw), Namespace: namespaceOf(rev.Role), Signers: pubs(signers...), Load: func() ([]byte, error) { return raw, nil }}
}

func seq(recs ...Stored) iter.Seq2[Stored, error] {
	return func(yield func(Stored, error) bool) {
		for _, r := range recs {
			if !yield(r, nil) {
				return
			}
		}
	}
}

func reversed(recs []Stored) []Stored {
	out := slices.Clone(recs)
	slices.Reverse(out)
	return out
}

func idsOf(recs ...Stored) []string {
	var out []string
	for _, r := range recs {
		out = append(out, r.ID)
	}
	return out
}

func TestDigestOfCoversTheRecordsTheDocumentTrusts(t *testing.T) {
	const week = 7 * 24 * 3600
	serial := func(n uint64, notAfter int64) Target { return Target{CA: testKey(5), Serial: n, NotAfter: notAfter} }
	owner := stored(t, record("owner", serial(1, 0)), 1)
	narrowing := stored(t, record("narrowing", serial(2, 2_000_000_000)), 6)
	byAnAdminKeyAsNarrowing := stored(t, record("narrowing", serial(3, 2_000_000_000)), 1)
	otherServer := record("owner", serial(4, 0))
	otherServer.Scope = "server:s3"
	tenantWide := record("owner", serial(5, 0))
	tenantWide.Scope = "tenant"
	twoSigners := stored(t, record("owner", serial(6, 0)), 1, 99)
	quorumEntry := stored(t, record("owner", Target{CA: testKey(1), Serial: 7}), 1)
	spent := stored(t, record("narrowing", serial(8, hostNow.Unix()-week-1)), 6)
	notSpent := stored(t, record("narrowing", serial(9, hostNow.Unix()-week)), 6)
	garbage := []byte(`{"not":"a record"}`)
	unreadable := Stored{ID: RecordID(garbage), Namespace: NamespaceRevokeOwner, Signers: pubs(1), Load: func() ([]byte, error) { return garbage, nil }}
	retires := func(signers int, ids ...string) Stored {
		rev := Revocation{Tenant: tenantA, Role: "owner", Scope: "server:s2", TS: 1, Retire: NewList(ids...)}
		return stored(t, rev, []int{1, 2}[:signers]...)
	}
	rotated := func(g *Grants) { g.AdminKeys = NewList(testKey(2), testKey(20)) }
	lying, failing := owner, owner
	lying.Load = func() ([]byte, error) { return []byte(`{}`), nil }
	failing.Load = func() ([]byte, error) { return nil, errors.New("disk") }
	spentByARotatedKey := stored(t, record("narrowing", serial(12, hostNow.Unix()-week-1)), 6)
	narrowingRotated := func(g *Grants) { g.NarrowingKey = testKey(21) }
	retireOfOwner := retires(1, owner.ID)
	flaggedRetire := retireOfOwner
	flaggedRetire.Refused = true
	unsupportedRetire := stored(t, Revocation{Tenant: tenantA, Role: "owner", Scope: "server:s2", TS: 5,
		Add: NewList(Target{CA: testKey(1), Serial: 14}), Retire: NewList(owner.ID)}, 1)
	unknownCARetire := stored(t, Revocation{Tenant: tenantA, Role: "owner", Scope: "server:s2", TS: 6,
		Add: NewList(Target{CA: testKey(77), Serial: 16}), Retire: NewList(owner.ID)}, 1)
	narrowingFlagged := stored(t, record("narrowing", serial(15, 2_000_000_000)), 6)
	narrowingFlagged.Refused = true
	retireOfQuorum := retires(1, quorumEntry.ID)
	retireOfRetire := retires(1, retireOfOwner.ID)
	ownerBy2 := stored(t, record("owner", serial(10, 0)), 2)
	retireOfOwnerBy2 := retires(1, ownerBy2.ID)
	for _, row := range []struct {
		name        string
		edit        func(*Grants)
		recs        []Stored
		want        []Stored
		spent       []Stored
		retired     []Stored
		quarantined []Stored
		unparsable  []Stored
	}{
		{name: "no record", want: nil},
		{name: "an owner record and a narrowing record", recs: []Stored{owner, narrowing}, want: []Stored{owner, narrowing}},
		{name: "a record for the whole tenant", recs: []Stored{stored(t, tenantWide, 1)}, want: []Stored{stored(t, tenantWide, 1)}},
		{name: "a record for another server", recs: []Stored{stored(t, otherServer, 1)}},
		{name: "a record whose signer is a key of another role", recs: []Stored{byAnAdminKeyAsNarrowing}},
		{name: "a record whose only signer has left the document", edit: rotated, recs: []Stored{owner}},
		{name: "a record with 1 signer that the document trusts and 1 it does not", recs: []Stored{twoSigners}, want: []Stored{twoSigners}},
		{name: "a record that the host refused for its signatures", recs: []Stored{quorumEntry}, want: []Stored{quorumEntry}},
		{name: "a record more than 7 days past its only expiry", recs: []Stored{spent, notSpent}, want: []Stored{notSpent}, spent: []Stored{spent}},
		{name: "a record that is spent and whose only signer has left the document", edit: narrowingRotated, recs: []Stored{spentByARotatedKey}, spent: []Stored{spentByARotatedKey}},
		{name: "a record whose bytes do not hash to its ID", recs: []Stored{lying, narrowing}, want: []Stored{narrowing}, quarantined: []Stored{lying}},
		{name: "a record that does not load", recs: []Stored{failing, narrowing}, want: []Stored{narrowing}, quarantined: []Stored{failing}},
		{name: "a narrowing record that the host refused for its cap", recs: []Stored{narrowingFlagged}, want: []Stored{narrowingFlagged}},
		{name: "a record that does not parse", recs: []Stored{unreadable, owner}, want: []Stored{owner}, unparsable: []Stored{unreadable}},
		{name: "a retire of a record that 1 key may retire", recs: []Stored{owner, retireOfOwner}, want: []Stored{retireOfOwner}, retired: []Stored{owner}},
		{name: "a retire by a record that its signatures do not support", recs: []Stored{owner, unsupportedRetire}, want: []Stored{owner, unsupportedRetire}},
		{name: "a retire by a record with an entry that no admission accepts", recs: []Stored{owner, unknownCARetire}, want: []Stored{owner, unknownCARetire}},
		{name: "a retire by a record that the host flagged and its signatures support", recs: []Stored{owner, flaggedRetire}, want: []Stored{flaggedRetire},
			retired: []Stored{owner}},
		{name: "a retire of a record that needs the quorum, signed by 1 key", recs: []Stored{quorumEntry, retireOfQuorum}, want: []Stored{quorumEntry, retireOfQuorum}},
		{name: "a retire whose signer has left the document", edit: rotated, recs: []Stored{ownerBy2, retireOfOwnerBy2}, want: []Stored{ownerBy2}},
		{name: "a retire of a record that retires", recs: []Stored{owner, retireOfOwner, retireOfRetire}, want: []Stored{retireOfOwner, retireOfRetire}, retired: []Stored{owner}},
	} {
		t.Run(row.name, func(t *testing.T) {
			g := revGrants()
			if row.edit != nil {
				row.edit(&g)
			}
			ids := func(recs []Stored) []string { return idsOf(recs...) }
			for _, order := range [][]Stored{row.recs, reversed(row.recs)} {
				set, err := DigestOf(g, seq(order...), hostNow)
				if err != nil {
					t.Fatalf("DigestOf: %v", err)
				}
				if want := digestOfIDs(ids(row.want)...); set.Digest() != want || set.Len() != len(row.want) {
					t.Errorf("digest %s of %d records; want %s of %d", set.Digest(), set.Len(), want, len(row.want))
				}
				for name, got := range map[string]iter.Seq[string]{"retired": set.Retired(), "spent": set.Spent(), "quarantined": set.Quarantined(), "unparsable": set.Unparsable()} {
					want := map[string][]Stored{"retired": row.retired, "spent": row.spent, "quarantined": row.quarantined, "unparsable": row.unparsable}[name]
					if g := slices.Sorted(got); !slices.Equal(g, slices.Sorted(slices.Values(ids(want)))) {
						t.Errorf("%s = %v; want %v", name, g, ids(want))
					}
				}
			}
		})
	}
	t.Run("the empty set hashes 8 zero bytes", func(t *testing.T) {
		if set, _ := DigestOf(revGrants(), seq(), hostNow); set.Digest() != emptyDigest {
			t.Errorf("digest of nothing = %s; want %s", set.Digest(), emptyDigest)
		}
	})
}

func TestDigestOfRefusesAStoreThatRepeatsAnID(t *testing.T) {
	owner := stored(t, record("owner", Target{CA: testKey(5), Serial: 1}), 1)
	if _, err := DigestOf(revGrants(), seq(owner, owner), hostNow); !errors.Is(err, ErrDuplicateID) {
		t.Errorf("DigestOf = %v; want ErrDuplicateID", err)
	}
	broken := func(yield func(Stored, error) bool) { yield(Stored{}, errors.New("disk")) }
	if _, err := DigestOf(revGrants(), broken, hostNow); err == nil || !strings.Contains(err.Error(), "disk") {
		t.Errorf("DigestOf of a store that cannot list its records = %v; want its error", err)
	}
}

func TestTheStrictWalkStopsOnARecordThatDoesNotLoad(t *testing.T) {
	owner := stored(t, record("owner", Target{CA: testKey(5), Serial: 1}), 1)
	lying, failing := owner, owner
	lying.Load = func() ([]byte, error) { return []byte(`{}`), nil }
	failing.Load = func() ([]byte, error) { return nil, errors.New("disk") }
	for name, broken := range map[string]Stored{"bytes that do not hash to the ID": lying, "bytes that cannot be read": failing} {
		t.Run(name, func(t *testing.T) {
			if _, err := RevokeFrom(revGrants(), seq(broken), hostNow); !errors.Is(err, ErrUnloadable) {
				t.Errorf("RevokeFrom = %v; want ErrUnloadable", err)
			}
		})
	}
}

func TestRevokeAroundRendersTheRecordsThatLoadAndThePriorSetWhileOneDoesNot(t *testing.T) {
	loads := stored(t, record("owner", Target{CA: testKey(5), Serial: 1}), 1)
	quorum := stored(t, record("owner", Target{CA: testKey(5), Serial: 3}), 1, 2)
	unsupported := stored(t, record("owner", Target{CA: testKey(5), Serial: 4}, Target{CA: testKey(1), Principal: "ops@s2", Command: "/bin/x"}), 1, 2)
	broken := stored(t, record("owner", Target{CA: testKey(5), Serial: 2}), 1)
	broken.Load = func() ([]byte, error) { return nil, errors.New("disk") }
	refused := stored(t, record("agent", Target{Key: testKey(4)}), 3)
	refused.Refused, refused.Load = true, func() ([]byte, error) { return []byte("{"), nil }
	unreadable := errors.New("the live generation's set does not read")
	key := func(k ssh.PublicKey, marked bool) []Thing {
		return []Thing{{thingOf(item{kind: tKey, key: k}), marked}}
	}
	underAdmin := func(marked bool) []Thing {
		return []Thing{{thingOf(item{kind: tSerial, ca: pub(1), serial: 7}), marked}}
	}
	priorSerial := []Thing{{thingOf(item{kind: tSerial, ca: pub(5), serial: 2}), false}}
	passed, future := hostNow.Unix()-expiryGrace-1, hostNow.Unix()+3600
	priorSerialUntil := func(serial uint64, notAfter int64) []Thing {
		return []Thing{{thingOf(item{kind: tSerial, ca: pub(5), serial: serial, notAfter: notAfter}), false}}
	}
	untilLater := stored(t, record("owner", Target{CA: testKey(5), Serial: 9, NotAfter: future}), 1)
	untilLatest := stored(t, record("owner", Target{CA: testKey(5), Serial: 9, NotAfter: future + 3600}), 1)
	untilNever := stored(t, record("owner", Target{CA: testKey(5), Serial: 9}), 1)
	for _, row := range []struct {
		name     string
		recs     []Stored
		prior    []Thing
		priorErr error
		serials  []uint64
		set      map[uint64]bool
		key      ssh.PublicKey
		kept     ssh.PublicKey
		until    map[uint64]int64
		recovery string
	}{
		{"a record that loads beside one that does not, with the prior set's serial", []Stored{loads, broken}, priorSerial, nil,
			[]uint64{1, 2}, map[uint64]bool{1: false, 2: false}, nil, nil, nil, ""},
		{"a refused record that does not load, whose share is empty", []Stored{loads, refused}, priorSerial, nil,
			[]uint64{1, 2}, map[uint64]bool{1: false, 2: false}, nil, nil, nil, ""},
		{"a serial that a supported owner record at admin_threshold revoked, which the set marks", []Stored{quorum}, nil, nil,
			[]uint64{3}, map[uint64]bool{3: true}, nil, nil, nil, ""},
		{"a serial that an unsupported owner record at admin_threshold revoked, which the set does not mark", []Stored{unsupported}, nil, nil,
			[]uint64{4}, map[uint64]bool{4: false}, nil, nil, nil, ""},
		{"a key of the prior set that the document does not make privileged", []Stored{broken}, key(pub(3), false), nil, nil, nil, pub(3), nil, nil, ""},
		{"an unmarked key of the prior set that the document makes an admin key", []Stored{broken}, key(pub(1), false), nil, nil, nil, nil, pub(1), nil, ""},
		{"a marked key of the prior set that the document makes an admin key", []Stored{broken}, key(pub(1), true), nil, nil, nil, pub(1), nil, nil, ""},
		{"an unmarked serial of the prior set under an admin key, which is skipped and stays in the set", []Stored{broken}, underAdmin(false), nil,
			nil, map[uint64]bool{7: false}, nil, nil, nil, ""},
		{"a marked serial of the prior set under an admin key, which no skip judges", []Stored{broken}, underAdmin(true), nil,
			[]uint64{7}, map[uint64]bool{7: true}, nil, nil, nil, ""},
		{"no record that does not load, which reads no prior set", []Stored{loads}, nil, unreadable, []uint64{1}, map[uint64]bool{1: false}, nil, nil, nil, ""},
		{"a prior set that cannot be read, which gives what the records that load revoke", []Stored{loads, broken}, nil, unreadable,
			[]uint64{1}, map[uint64]bool{1: false}, nil, nil, nil, ""},
		{"a prior set that fails after its things, as at a digest at its end, which gives none of them", []Stored{loads, broken},
			append(key(pub(3), true), priorSerial...), unreadable, []uint64{1}, map[uint64]bool{1: false}, nil, nil, nil, ""},
		{"a marked key of the prior set that the document makes a recovery key, which is skipped and stays in the set", []Stored{broken},
			key(pub(2), true), nil, nil, nil, nil, pub(2), nil, testKey(2)},
		{"a serial of the prior set whose not_after has passed, which leaves the set", []Stored{broken}, priorSerialUntil(8, passed), nil,
			nil, nil, nil, nil, nil, ""},
		{"a serial that the prior set gives no not_after and a record names until later, which keeps none", []Stored{untilLater, broken},
			priorSerialUntil(9, 0), nil, []uint64{9}, map[uint64]bool{9: false}, nil, nil, nil, ""},
		{"a serial that the prior set gives a not_after and a record names until later, which keeps the later", []Stored{untilLatest, broken},
			priorSerialUntil(9, future), nil, []uint64{9}, map[uint64]bool{9: false}, nil, nil, map[uint64]int64{9: future + 3600}, ""},
		{"a serial that the prior set gives a not_after and a record names for good, which keeps none", []Stored{untilNever, broken},
			priorSerialUntil(9, future), nil, []uint64{9}, map[uint64]bool{9: false}, nil, nil, nil, ""},
	} {
		t.Run(row.name, func(t *testing.T) {
			var asked []string
			g := revGrants()
			if row.recovery != "" {
				g.RecoveryKeys = NewList(row.recovery)
			}
			got, err := RevokeAround(g, seq(row.recs...), hostNow, func(q []string) RevokedSet {
				asked = q
				return func(yield func(Thing, error) bool) {
					for _, th := range row.prior {
						if !yield(th, nil) {
							return
						}
					}
					if row.priorErr != nil {
						yield(Thing{}, row.priorErr)
					}
				}
			})
			var want []string
			for _, st := range row.recs {
				if st.Unloadable() {
					want = append(want, st.ID)
				}
			}
			if wantErr := want != nil && row.priorErr != nil; wantErr != errors.Is(err, unreadable) || !wantErr && err != nil {
				t.Fatalf("RevokeAround = %v; want the set's error %v", err, wantErr)
			}
			if !slices.Equal(asked, want) || !slices.Equal(got.Quarantined(), want) {
				t.Errorf("the set was asked for %v and Quarantined is %v; want %v", asked, got.Quarantined(), want)
			}
			if s := serialsOf(got); !slices.Equal(s, row.serials) {
				t.Errorf("RevokeAround revokes the serials %v; want %v", s, row.serials)
			}
			set, until := map[uint64]bool{}, map[uint64]int64{}
			var inSet []KeyPrint
			for th := range got.Things() {
				switch th.t.kind {
				case tSerial:
					set[th.t.serial] = th.Marked()
					if th.t.notAfter != 0 {
						until[th.t.serial] = th.t.notAfter
					}
				case tKey:
					inSet = append(inSet, th.t.print)
				case tID, tPrincipal, tLine:
				}
			}
			if !maps.Equal(set, row.set) || !maps.Equal(until, row.until) {
				t.Errorf("the result's set holds the serials and marks %v, and the not_afters %v; want %v and %v", set, until, row.set, row.until)
			}
			has := func(prints []KeyPrint, k ssh.PublicKey) bool {
				return k != nil && slices.Contains(prints, PrintOf(k))
			}
			var revoked []KeyPrint
			for _, f := range got.Keys() {
				revoked = append(revoked, f.Print)
			}
			if (row.key == nil) != (len(got.Keys()) == 0) || row.key != nil && !has(revoked, row.key) || (row.kept != nil) != has(inSet, row.kept) {
				t.Errorf("RevokeAround revokes the keys %v and its set holds %v; want %v revoked and %v kept", got.Keys(), inSet, row.key, row.kept)
			}
		})
	}
}

func TestARenderThatStopsSkippingAKeyRevokesTheTwinTheSetKeptBesideIt(t *testing.T) {
	rev := record("owner", Target{Key: testKey(20)})
	d1 := revGrants()
	d1.AdminKeys = NewList(testKey(1), testKey(2), testKey(20))
	first := Revoke(d1, []Record{mustAdmit(t, revGrants(), nil, rev, 1)}, hostNow)
	if len(first.Skipped()) != 1 {
		t.Fatalf("the render under D1 skips %d entries; want the key's", len(first.Skipped()))
	}
	quarantined := stored(t, rev, 1)
	quarantined.Load = func() ([]byte, error) { return nil, errors.New("disk") }
	got, err := RevokeAround(revGrants(), seq(quarantined), hostNow, func([]string) RevokedSet {
		return func(yield func(Thing, error) bool) {
			for th := range first.Things() {
				if !yield(th, nil) {
					return
				}
			}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	var listed []KeyPrint
	for _, f := range got.Keys() {
		listed = append(listed, f.Print)
	}
	want := []KeyPrint{PrintOf(pub(20)), PrintOf(twin(20))}
	slices.SortFunc(want, KeyPrint.compare)
	if !slices.Equal(listed, want) {
		t.Errorf("the render under D2 lists the keys %v; want the key and its twin %v", listed, want)
	}
}

func TestRevokeAroundRefusesASetPastTheMostThingsQuarantineOrNot(t *testing.T) {
	loads := stored(t, record("owner", Target{CA: testKey(5), Serial: 1}), 1)
	second := stored(t, record("owner", Target{CA: testKey(5), Serial: 2}), 1)
	broken := second
	broken.Load = func() ([]byte, error) { return nil, errors.New("disk") }
	prior := func([]string) RevokedSet {
		return func(yield func(Thing, error) bool) {
			yield(Thing{thingOf(item{kind: tSerial, ca: pub(5), serial: 2}), false}, nil)
		}
	}
	for _, tc := range []struct {
		name              string
		held              Stored
		most              int
		full, quarantined bool
	}{
		{"a set of the most things", broken, 2, false, false},
		{"a set past the most things while a record is quarantined", broken, 1, true, true},
		{"a set past the most things with no record quarantined", second, 1, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := revokeAround(revGrants(), seq(loads, tc.held), hostNow, prior, tc.most)
			var full *RevokedFullError
			if errors.As(err, &full) != tc.full || !tc.full && err != nil || tc.full && full.Quarantined != tc.quarantined ||
				!slices.Equal(serialsOf(got), []uint64{1, 2}) {
				t.Errorf("revokeAround = %v revoking the serials %v; want ErrRevokedFull %v, quarantined %v, and the serials 1 and 2", err,
					serialsOf(got), tc.full, tc.quarantined)
			}
		})
	}
}

func TestTheStreamAndTheSliceAgreeOnWhatIsInForce(t *testing.T) {
	g := revGrants()
	both := func(rev Revocation, signers ...int) (Record, Stored) {
		return mustAdmit(t, g, nil, rev, signers...), stored(t, rev, signers...)
	}
	retire := func(id string) Revocation {
		return Revocation{Tenant: tenantA, Role: "owner", Scope: "server:s2", TS: 1, Retire: NewList(id)}
	}
	routine, routineS := both(record("owner", Target{CA: testKey(5), Serial: 1}, Target{CA: testKey(5), Serial: 2}), 1)
	admin, adminS := both(record("owner", Target{CA: testKey(1), Serial: 7}), 1, 2)
	retireRoutine, retireRoutineS := both(retire(routine.ID()), 1)
	retireAdminByOne, retireAdminByOneS := both(retire(admin.ID()), 1)
	flaggedRoutineS := routineS
	flaggedRoutineS.Refused = true
	refusedCopy := stored(t, record("narrowing", Target{CA: testKey(5), Serial: 21, NotAfter: 2_000_000_000}), 6)
	refusedCopy.Refused = true
	unsupported, unsupportedS := both(record("owner", Target{CA: testKey(1), Serial: 31}), 1, 2)
	oneAdminLeft := revGrants()
	oneAdminLeft.AdminKeys = NewList(testKey(1), testKey(20))
	for _, row := range []struct {
		name string
		now  *Grants
		recs []Record
		kept []Stored
		want []uint64
	}{
		{"a record that the host refused for its cap, which renders nothing", nil, nil, []Stored{refusedCopy}, nil},
		{"an owner record that the host flagged, whose signatures support it", nil, []Record{routine}, []Stored{flaggedRoutineS}, []uint64{1, 2}},
		{"an admin record that its signatures no longer support", &oneAdminLeft, []Record{unsupported}, []Stored{unsupportedS}, nil},
		{"a retire of a record", nil, []Record{routine, retireRoutine}, []Stored{routineS, retireRoutineS}, nil},
		{"a retire of an admin record by 1 key", nil, []Record{admin, retireAdminByOne}, []Stored{adminS, retireAdminByOneS}, []uint64{7}},
	} {
		t.Run(row.name, func(t *testing.T) {
			at := g
			if row.now != nil {
				at = *row.now
			}
			if got := serialsOf(Revoke(at, row.recs, hostNow)); !slices.Equal(got, row.want) {
				t.Errorf("Revoke = %v; want %v", got, row.want)
			}
			for _, order := range [][]Stored{row.kept, reversed(row.kept)} {
				r, err := RevokeFrom(at, seq(order...), hostNow)
				if err != nil {
					t.Fatalf("RevokeFrom: %v", err)
				}
				if got := serialsOf(r); !slices.Equal(got, row.want) {
					t.Errorf("RevokeFrom = %v; want %v", got, row.want)
				}
			}
		})
	}
}

func TestRevokeFromAdmittedAgreesWithAHostThatAdmitsTheRecords(t *testing.T) {
	v := testVerifier(t)
	g := revGrants()
	for _, row := range []struct {
		name    string
		held    []Stored
		rev     Revocation
		signers []int
		q       CertQuery
		host    bool
		capped  bool
	}{
		{"a delegate's record of an ID under the routine CA, outside its delegation", nil,
			record("delegated:ci", Target{CA: testKey(5), ID: "bot2"}), []int{8}, CertQuery{CA: pub(5), Key: pub(40), ID: "bot2"}, false, false},
		{"a read key's record of an agent's ID", nil,
			record("agent", Target{CA: testKey(5), ID: "agent-m"}), []int{3}, CertQuery{CA: pub(5), Key: pub(40), ID: "agent-m"}, true, false},
		{"an owner record that 1 admin key signed, with an entry under an admin CA that it does not support", nil,
			record("owner", Target{CA: testKey(1), Serial: 7}, Target{CA: testKey(5), Serial: 51}), []int{1}, CertQuery{CA: pub(5), Key: pub(40), Serial: 51}, true, false},
		{"a delegate's record that takes its role past its cap on the host", ciRoom(t, capDelegate),
			record("delegated:ci", Target{CA: testKey(8), ID: "bot3"}), []int{8}, CertQuery{CA: pub(8), Key: pub(40), ID: "bot3"}, false, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			out, err := AdmitFrom(g, seq(row.held...), []Parsed{signedBy(t, v, namespaceOf(row.rev.Role), revocationBytes(t, row.rev), row.signers...)}, hostNow, nil)
			if err != nil {
				t.Fatalf("AdmitFrom: %v", err)
			}
			if capped := errors.Is(out[0].Err, ErrCap); capped != row.capped {
				t.Fatalf("AdmitFrom = %v; want a cap refusal %v", out[0].Err, row.capped)
			}
			st := stored(t, row.rev, row.signers...)
			coordinator, err := RevokeFromAdmitted(g, seq(append(slices.Clone(row.held), st)...), hostNow)
			if err != nil {
				t.Fatalf("RevokeFromAdmitted: %v", err)
			}
			st.Refused = out[0].Err != nil
			host, err := RevokeFrom(g, seq(append(slices.Clone(row.held), st)...), hostNow)
			if err != nil {
				t.Fatalf("RevokeFrom: %v", err)
			}
			if got := host.RevokesCert(row.q); got != row.host {
				t.Errorf("the host revokes the record's certificate %v; want %v", got, row.host)
			}
			if got := coordinator.RevokesCert(row.q); got != (row.host || row.capped) {
				t.Errorf("the coordinator revokes the record's certificate %v; want %v", got, row.host || row.capped)
			}
			if !row.capped && !reflect.DeepEqual(coordinator, host) {
				t.Errorf("RevokeFromAdmitted = %+v; want RevokeFrom's %+v", coordinator, host)
			}
		})
	}
}

func TestBetterCopyNeedsMoreOfTheRolesKeys(t *testing.T) {
	g := revGrants()
	for _, row := range []struct {
		name      string
		role      string
		held, new []int
		want      bool
	}{
		{"the quorum copy over a 1-signature copy", "owner", []int{1}, []int{1, 2}, true},
		{"a 1-signature copy over the quorum copy", "owner", []int{1, 2}, []int{1}, false},
		{"a copy with the same count", "owner", []int{1}, []int{2}, false},
		{"more signatures, but not the role's keys", "owner", []int{1}, []int{3, 4, 5}, false},
		{"a held copy that no key of the role signs", "narrowing", []int{1}, []int{6}, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			if got := BetterCopy(g, row.role, pubs(row.held...), pubs(row.new...)); got != row.want {
				t.Errorf("BetterCopy = %v; want %v", got, row.want)
			}
		})
	}
}

func TestReadStoredAdmitsAKeptRecordAgainUnderANewDocument(t *testing.T) {
	g := revGrants()
	quorum := stored(t, record("owner", Target{CA: testKey(1), Serial: 7}), 1, 2)
	oneKey := quorum
	oneKey.Signers = pubs(1)
	for _, row := range []struct {
		name    string
		st      Stored
		refused bool
	}{
		{"a record with the signatures its entry needs", quorum, false},
		{"a copy with too few of them, which is kept with its verdict", oneKey, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			if rec, err := ReadStored(g, row.st, nil, hostNow); err != nil || rec.Refused() != row.refused {
				t.Errorf("ReadStored = %v, refused %v; want none, refused %v", err, rec.Refused(), row.refused)
			}
		})
	}
}

func TestKeptOfReadsAStoredCopyAsTheStoredCapsCountIt(t *testing.T) {
	good := stored(t, record("owner", Target{CA: testKey(5), Serial: 1}), 1, 2)
	raw, err := good.Load()
	if err != nil {
		t.Fatal(err)
	}
	lying := good
	lying.Load = func() ([]byte, error) { return []byte(`{}`), nil }
	garbled := []byte("not a record")
	unparsable := Stored{ID: RecordID(garbled), Namespace: NamespaceRevokeOwner, Load: func() ([]byte, error) { return garbled, nil }}

	k, err := KeptOf(good)
	if err != nil || k.ID != good.ID || k.Rev.Role != "owner" || k.Bytes != len(raw) || k.Signers != 2 {
		t.Errorf("KeptOf = %+v, %v; want %s, an owner record of %d bytes with 2 signers", k, err, good.ID, len(raw))
	}
	for _, row := range []struct {
		name       string
		st         Stored
		unloadable bool
	}{
		{"bytes that do not hash to the ID", lying, true},
		{"bytes that hash to the ID and do not decode", unparsable, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			k, err := KeptOf(row.st)
			if err == nil || errors.Is(err, ErrUnloadable) != row.unloadable || !reflect.DeepEqual(k, Kept{}) {
				t.Errorf("KeptOf = %+v, %v; want no Kept, and ErrUnloadable %v", k, err, row.unloadable)
			}
		})
	}
}

func TestInertKeptForPlacesACopyInTheRoomItsNamespaceAndSignersSelect(t *testing.T) {
	garbled := []byte("not a record")
	copyIn := func(namespace string, signers ...int) Stored {
		return Stored{ID: RecordID(garbled), Namespace: namespace, Signers: pubs(signers...), Load: func() ([]byte, error) { return garbled, nil }}
	}
	lying := copyIn(NamespaceRevokeOwner, 1)
	lying.ID = RecordID([]byte("another record"))
	for _, row := range []struct {
		name    string
		st      Stored
		role    string
		signers int
		err     error
	}{
		{"an owner copy", copyIn(NamespaceRevokeOwner, 1, 2), "owner", 2, nil},
		{"a delegate copy signed by the keys of 1 delegation", copyIn(NamespaceRevokeDelegated, 8, 9), "delegated:ci", 2, nil},
		{"a delegate copy signed by the keys of 2 delegations", copyIn(NamespaceRevokeDelegated, 8, 11), "delegated:", 2, nil},
		{"a delegate copy signed by a key of no delegation", copyIn(NamespaceRevokeDelegated, 99), "delegated:", 1, nil},
		{"bytes that do not hash to the ID", lying, "", 0, ErrUnloadable},
		{"a namespace that holds no revocation record", copyIn(NamespaceGrants, 1), "", 0, ErrInvalid},
	} {
		t.Run(row.name, func(t *testing.T) {
			k, err := InertKeptFor(revGrants())(row.st)
			if !errors.Is(err, row.err) {
				t.Fatalf("InertKeptFor = %+v, %v; want the error %v", k, err, row.err)
			}
			want := Kept{}
			if row.err == nil {
				want = Kept{ID: row.st.ID, Rev: Revocation{Tenant: tenantA, Role: row.role, Scope: "tenant"}, Bytes: len(garbled), Signers: row.signers}
			}
			if !reflect.DeepEqual(k, want) {
				t.Errorf("InertKeptFor = %+v; want %+v", k, want)
			}
		})
	}
}

func TestReadStoredKeepsItsOwnCopyOfTheSigners(t *testing.T) {
	st := stored(t, record("owner", Target{CA: testKey(5), Serial: 1}), 1)
	rec, err := ReadStored(revGrants(), st, nil, hostNow)
	if err != nil {
		t.Fatal(err)
	}
	want := rec.keys[0]
	st.Signers[0] = pub(99)
	if !bytes.Equal(rec.keys[0].Marshal(), want.Marshal()) {
		t.Error("the record's keys changed when the store reused its buffer")
	}
}

func TestReadmitStoredAdmitsABatchInIDOrderAndGivesEachRecordItsOwnVerdict(t *testing.T) {
	var low, high Stored
	for ts := uint64(1); low.ID == "" || low.ID > high.ID; ts++ {
		mk := func(ts uint64) Stored {
			rev := record("delegated:ci", Target{CA: testKey(8), ID: "y"})
			rev.TS = ts
			return stored(t, rev, 8)
		}
		low, high = mk(ts), mk(ts+100)
	}
	gone := Stored{ID: RecordID([]byte("gone")), Namespace: NamespaceRevokeDelegated, Load: func() ([]byte, error) { return nil, errors.New("gone") }}
	out, err := ReadmitStored(revGrants(), []Stored{high, gone, low}, seq(ciRoom(t, capDelegate-1)...), hostNow)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []error{ErrCap, ErrUnloadable, nil} {
		if !errors.Is(out[i].Err, want) || out[i].Copy != i {
			t.Errorf("record %d: %v, copy %d; want %v and its own copy", i, out[i].Err, out[i].Copy, want)
		}
	}
	if out[2].Record.ID() != low.ID {
		t.Errorf("admitted %s; want %s", out[2].Record.ID(), low.ID)
	}
}

func TestDigestOfCountsASharedSignerSliceForEachRole(t *testing.T) {
	owner := stored(t, record("owner", Target{CA: testKey(5), Serial: 1}), 1)
	narrowing := stored(t, record("narrowing", Target{CA: testKey(5), Serial: 2, NotAfter: 2_000_000_000}), 1)
	narrowing.Signers = owner.Signers
	set, err := DigestOf(revGrants(), seq(owner, narrowing), hostNow)
	if err != nil {
		t.Fatal(err)
	}
	if want := digestOfIDs(owner.ID); set.Digest() != want {
		t.Errorf("digest %s; want %s, the owner record alone", set.Digest(), want)
	}
}

func TestAWalkCountsTheSignersOfEachRecordWhenAStoreReusesOneBuffer(t *testing.T) {
	trusted := stored(t, record("narrowing", Target{CA: testKey(5), Serial: 1, NotAfter: 2_000_000_000}), 6)
	stranger := stored(t, record("narrowing", Target{CA: testKey(5), Serial: 2, NotAfter: 2_000_000_000}), 99)
	reuse := func(recs ...Stored) iter.Seq2[Stored, error] {
		return func(yield func(Stored, error) bool) {
			buf := make([]ssh.PublicKey, 1)
			for _, r := range recs {
				buf[0] = r.Signers[0]
				r.Signers = buf
				if !yield(r, nil) {
					return
				}
			}
		}
	}
	set, err := DigestOf(revGrants(), reuse(trusted, stranger), hostNow)
	if err != nil {
		t.Fatal(err)
	}
	if want := digestOfIDs(trusted.ID); set.Digest() != want {
		t.Errorf("digest %s; want %s, the record of the trusted key alone", set.Digest(), want)
	}
}

func TestAStoreThatHoldsNothingOrABrokenRecordDoesNotStopAnAdmission(t *testing.T) {
	const long = 2_000_000_000
	g := revGrants()
	incoming := stored(t, record("narrowing", Target{CA: testKey(5), Serial: 99, NotAfter: long}), 6)
	good := stored(t, record("narrowing", Target{CA: testKey(5), Serial: 1, NotAfter: long}), 6)
	failing, refusedFailing := good, good
	failing.Load = func() ([]byte, error) { return nil, errors.New("disk") }
	refusedFailing.Load, refusedFailing.Refused = failing.Load, true
	brokenIncoming := incoming
	brokenIncoming.Load = failing.Load
	for _, row := range []struct {
		name string
		st   Stored
		held iter.Seq2[Stored, error]
		want error
	}{
		{"a store that is nil", incoming, nil, nil},
		{"a held record that does not load", incoming, seq(failing, good), nil},
		{"a held record that the host refused and that does not load", incoming, seq(refusedFailing), nil},
		{"the record itself, which does not load", brokenIncoming, seq(good), ErrUnloadable},
	} {
		t.Run(row.name, func(t *testing.T) {
			if _, err := ReadStored(g, row.st, row.held, hostNow); !errors.Is(err, row.want) {
				t.Errorf("ReadStored = %v; want %v", err, row.want)
			}
		})
	}
	t.Run("render with a record that the host refused and that does not load", func(t *testing.T) {
		if _, err := RevokeFrom(g, seq(refusedFailing, good), hostNow); err != nil {
			t.Errorf("RevokeFrom = %v; want none, since the host's verdict is read before the bytes", err)
		}
	})
	t.Run("a digest and a render of a nil store", func(t *testing.T) {
		if set, err := DigestOf(g, nil, hostNow); err != nil || set.Digest() != emptyDigest {
			t.Errorf("DigestOf = %s, %v; want the empty digest", set.Digest(), err)
		}
		if r, err := RevokeFrom(g, nil, hostNow); err != nil || len(serialsOf(r)) != 0 {
			t.Errorf("RevokeFrom = %v, %v; want nothing", serialsOf(r), err)
		}
	})
}
