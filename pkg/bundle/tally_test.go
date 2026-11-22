package bundle

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"iter"
	"slices"
	"testing"
)

func kp(id int, role string, signers, size int, add ...Target) Kept {
	rev := Revocation{Tenant: tenantA, Role: role, Scope: "server:s2", TS: 1, Add: NewList(add...)}
	return Kept{ID: kid(id), Rev: rev, Bytes: size, Signers: signers}
}

func kid(n int) string { return fmt.Sprintf("sha256:%064x", n) }

func tgt(serial uint64) Target { return Target{CA: testKey(5), Serial: serial} }

func copyEntry(t Target, id int, index uint64) Target {
	t.Of = Ref{kid(id), index}
	return t
}

func withClears(k Kept, n int) Kept {
	refs := make([]Ref, n)
	for i := range refs {
		refs[i] = Ref{kid(1000 + i), 0}
	}
	k.Rev.Clear = NewList(refs...)
	return k
}

func lookupOf(set map[string]Kept) Lookup {
	return LookupFrom(func(id string) (Kept, bool, error) {
		k, ok := set[id]
		return k, ok, nil
	}, func(role string, of Ref) iter.Seq2[Kept, error] {
		return func(yield func(Kept, error) bool) {
			for _, k := range set {
				if k.Rev.Role != role {
					continue
				}
				for _, e := range k.Rev.Add.All() {
					if e.Of == of {
						if !yield(k, nil) {
							return
						}
						break
					}
				}
			}
		}
	})
}

func step(t testing.TB, tl *Tally, set map[string]Kept, k Kept, add, held bool) {
	t.Helper()
	l := lookupOf(set)
	if add && held {
		set[k.ID] = k
	}
	if !add && !held {
		delete(set, k.ID)
	}
	var err error
	if add {
		err = tl.Add(k, l)
		set[k.ID] = k
	} else {
		err = tl.Remove(k, l)
		delete(set, k.ID)
	}
	if err != nil {
		t.Fatalf("add %v of %s: %v", add, k.ID[:12], err)
	}
}

func fill(t testing.TB, tl *Tally, set map[string]Kept, ks ...Kept) {
	t.Helper()
	for _, k := range ks {
		step(t, tl, set, k, true, false)
	}
}

func entriesOf(t testing.TB, tl *Tally, set map[string]Kept, role string, signers, threshold int) int {
	t.Helper()
	_, _, n, err := tl.room(kp(999, role, signers, 1), threshold, lookupOf(set))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestTallyCountsACopyFreeOnlyWhileItsOriginalSaysTheSame(t *testing.T) {
	original := kp(1, "narrowing", 1, 10, tgt(1), tgt(2))
	same := kp(2, "narrowing", 1, 10, copyEntry(tgt(1), 1, 0))
	different := kp(3, "narrowing", 1, 10, copyEntry(tgt(9), 1, 0))
	second := kp(4, "narrowing", 1, 10, copyEntry(tgt(1), 1, 0))
	ofACopy := kp(5, "narrowing", 1, 10, copyEntry(tgt(1), 2, 0))
	otherRole := kp(6, "agent", 1, 10, copyEntry(tgt(1), 1, 0))
	for _, row := range []struct {
		name string
		add  []Kept
		drop []Kept
		want int
	}{
		{"an original and a copy that says the same", []Kept{original, same}, nil, 2},
		{"the copy before its original", []Kept{same, original}, nil, 2},
		{"a copy that says something else", []Kept{original, different}, nil, 3},
		{"a second copy of 1 original", []Kept{original, same, second}, nil, 3},
		{"a copy of a copy", []Kept{original, same, ofACopy}, nil, 3},
		{"a copy in another role than its original", []Kept{original, otherRole}, nil, 2},
		{"a copy whose original is not held", []Kept{same}, nil, 1},
		{"the original removed, so the copy pays", []Kept{original, same}, []Kept{original}, 1},
		{"the copy removed", []Kept{original, same}, []Kept{same}, 2},
		{"a second copy removed, which leaves the original free", []Kept{original, same, second}, []Kept{second}, 2},
		{"the only equal copy removed, leaving a different one", []Kept{original, same, different}, []Kept{same}, 3},
	} {
		t.Run(row.name, func(t *testing.T) {
			set := map[string]Kept{}
			tl := NewTally(tenantA, "s2")
			fill(t, tl, set, row.add...)
			for _, k := range row.drop {
				step(t, tl, set, k, false, false)
			}
			if got := entriesOf(t, tl, set, "narrowing", 1, 2); got != row.want {
				t.Errorf("entries = %d; want %d", got, row.want)
			}
		})
	}
	t.Run("a row of the owner by threshold", func(t *testing.T) {
		orig := kp(1, "owner", 1, 10, tgt(1), tgt(2))
		copied := kp(2, "owner", 2, 10, copyEntry(tgt(1), 1, 0))
		for _, row := range []struct {
			threshold, signers, want int
		}{
			{1, 2, 2},
			{2, 2, 1},
			{2, 1, 2},
		} {
			set := map[string]Kept{}
			tl := NewTally(tenantA, "s2")
			fill(t, tl, set, orig, copied)
			if got := entriesOf(t, tl, set, "owner", row.signers, row.threshold); got != row.want {
				t.Errorf("threshold %d, room of %d signers: entries = %d; want %d", row.threshold, row.signers, got, row.want)
			}
		}
	})
}

func heldOneByteShortOfHostTotal() []Kept {
	return []Kept{
		kp(1, "narrowing", 1, netBytes), kp(2, "delegated:a", 1, netBytes),
		kp(3, "delegated:b", 1, netBytes), kp(4, "delegated:c", 1, netBytes-1),
	}
}

func TestTallyCheckSafetyNetAgreesWithTheStreamAtTheEdges(t *testing.T) {
	entries := func(id, n int) Kept { return kp(id, "narrowing", 1, 10, make([]Target, n)...) }
	for _, row := range []struct {
		name string
		held []Kept
		c    Kept
		want error
	}{
		{"a room taken to 4 times its cap", []Kept{entries(1, 79_999)}, kp(2, "narrowing", 1, 10, tgt(1)), nil},
		{"a room taken past 4 times its cap", []Kept{entries(1, 80_000)}, kp(2, "narrowing", 1, 10, tgt(1)), ErrCap},
		{"the host taken to its total", heldOneByteShortOfHostTotal(), kp(5, "delegated:d", 1, 1), nil},
		{"the host taken past its total", heldOneByteShortOfHostTotal(), kp(5, "delegated:d", 1, 2), ErrCap},
	} {
		t.Run(row.name, func(t *testing.T) {
			tl := NewTally(tenantA, "s2")
			fill(t, tl, map[string]Kept{}, row.held...)
			fromTally := tl.CheckSafetyNet(row.c, 2, Lookup{})
			fromStream := CheckSafetyNet(keptSeq(row.held), row.c, "s2", 2)
			if !errors.Is(fromStream, row.want) || fmt.Sprint(fromTally) != fmt.Sprint(fromStream) {
				t.Errorf("Tally.CheckSafetyNet = %v, CheckSafetyNet = %v; want both %v", fromTally, fromStream, row.want)
			}
		})
	}
}

func TestTallyChecksARecordAgainstWhatItHolds(t *testing.T) {
	set := map[string]Kept{}
	tl := NewTally(tenantA, "s2")
	fill(t, tl, set, kp(1, "narrowing", 1, 10, tgt(1)))
	l := lookupOf(set)
	for _, row := range []struct {
		name string
		c    Kept
		want int
	}{
		{"a copy of the held original that says the same", kp(2, "narrowing", 1, 10, copyEntry(tgt(1), 1, 0)), 1},
		{"another entry", kp(2, "narrowing", 1, 10, tgt(7)), 2},
		{"a copy that says something else", kp(2, "narrowing", 1, 10, copyEntry(tgt(7), 1, 0)), 2},
		{"2 copies of the same original, which free it once", kp(2, "narrowing", 1, 10, copyEntry(tgt(1), 1, 0), copyEntry(tgt(1), 1, 0)), 2},
		{"a copy of an original that is not held", kp(2, "narrowing", 1, 10, copyEntry(tgt(1), 8, 0)), 2},
		{"a clear, which is an entry", withClears(kp(2, "narrowing", 1, 10), 3), 4},
	} {
		t.Run(row.name, func(t *testing.T) {
			if _, _, got, err := tl.room(row.c, 2, l); err != nil || got != row.want {
				t.Errorf("entries = %d, %v; want %d", got, err, row.want)
			}
		})
	}
	t.Run("a copy of an original that another copy names is free once", func(t *testing.T) {
		set := map[string]Kept{}
		held := NewTally(tenantA, "s2")
		fill(t, held, set, kp(1, "narrowing", 1, 10, tgt(1)), kp(2, "narrowing", 1, 10, copyEntry(tgt(1), 1, 0)))
		if _, _, got, err := held.room(kp(3, "narrowing", 1, 10, copyEntry(tgt(1), 1, 0)), 2, lookupOf(set)); err != nil || got != 2 {
			t.Errorf("entries = %d, %v; want 2: the original is free already, so the second copy pays", got, err)
		}
	})
	t.Run("a server that is over its total", func(t *testing.T) {
		full := NewTally(tenantA, "s2")
		fill(t, full, map[string]Kept{}, kp(1, "narrowing", 1, serverBytes+1))
		for name, row := range map[string]struct {
			c    Kept
			want error
		}{
			"an owner record that meets the threshold": {kp(2, "owner", 2, 10), nil},
			"an owner record that does not":            {kp(3, "owner", 1, 10, tgt(1)), ErrCap},
			"an owner record with no add":              {kp(6, "owner", 1, 10), nil},
			"a record of another role":                 {kp(4, "delegated:ci", 1, 10), ErrCap},
			"an agent revocation":                      {kp(5, "agent", 1, 10), nil},
		} {
			if err := full.Check(row.c, 2, 2, Lookup{}); !errors.Is(err, row.want) {
				t.Errorf("%s: Check = %v; want %v", name, err, row.want)
			}
		}
	})
	t.Run("a host that is at its total", func(t *testing.T) {
		full := NewTally(tenantA, "s2")
		fill(t, full, map[string]Kept{}, heldOneByteShortOfHostTotal()...)
		for name, row := range map[string]struct {
			c    Kept
			want error
		}{
			"a record that takes the host to exactly the total":          {kp(10, "delegated:d", 1, 1, tgt(1)), nil},
			"a record that takes the host past the total":                {kp(11, "delegated:d", 1, 2, tgt(1)), ErrCap},
			"an owner record with no add, which the host's total counts": {kp(12, "owner", 1, 2), ErrCap},
		} {
			if err := full.CheckSafetyNet(row.c, 2, Lookup{}); !errors.Is(err, row.want) {
				t.Errorf("%s: CheckSafetyNet = %v; want %v", name, err, row.want)
			}
		}
	})
	for _, row := range []struct {
		name  string
		c     Kept
		times int
		want  error
	}{
		{"a record for another tenant", func() Kept { k := kp(2, "narrowing", 1, 10); k.Rev.Tenant = tenantB; return k }(), 1, ErrScope},
		{"a record for another server", func() Kept { k := kp(2, "narrowing", 1, 10); k.Rev.Scope = "server:s3"; return k }(), 1, ErrScope},
		{"a record for the whole tenant", func() Kept { k := kp(2, "narrowing", 1, 10); k.Rev.Scope = "tenant"; return k }(), 1, nil},
		{"a record that takes the room past times its cap", kp(2, "narrowing", 1, 10, tgt(7)), 0, ErrCap},
		{"an owner record, held to the narrowing key's numbers", kp(2, "owner", 1, 10, tgt(7)), 0, ErrCap},
	} {
		t.Run(row.name, func(t *testing.T) {
			if err := tl.Check(row.c, 2, row.times, l); !errors.Is(err, row.want) {
				t.Errorf("Check = %v; want %v", err, row.want)
			}
		})
	}
}

func TestTallyCountsTheOwnerByTheThresholdItIsAskedWith(t *testing.T) {
	tl := NewTally(tenantA, "s2")
	set := map[string]Kept{}
	fill(t, tl, set, kp(1, "owner", 1, 100, tgt(1)), kp(2, "owner", 2, 200, tgt(2)), kp(3, "owner", 3, 400, tgt(3)), kp(4, "narrowing", 1, 1000),
		kp(6, "agent", 1, 7), withClears(kp(8, "owner", 1, 30), 1))
	other := kp(5, "owner", 1, 5)
	other.Rev.Scope = "server:s3"
	fill(t, tl, set, other)
	for _, row := range []struct {
		name                     string
		c                        Kept
		threshold, records, size int
	}{
		{"a threshold of 1: every owner record meets it", kp(9, "delegated:ci", 1, 1), 1, 2, 1001},
		{"a threshold of 2: the record of 1 signer counts", kp(9, "delegated:ci", 1, 1), 2, 3, 1101},
		{"a threshold of 3: the records of 1 and 2 signers count", kp(9, "delegated:ci", 1, 1), 3, 4, 1301},
		{"an owner record that meets the threshold is not counted", kp(9, "owner", 2, 50), 2, 2, 1100},
		{"an owner record below the threshold is", kp(9, "owner", 1, 50, tgt(9)), 2, 3, 1150},
		{"an owner record with no add is not", kp(9, "owner", 1, 50), 2, 2, 1100},
		{"an agent revocation is not", kp(9, "agent", 1, 50), 2, 2, 1100},
	} {
		t.Run(row.name, func(t *testing.T) {
			if r, s := tl.totals(row.c, row.threshold, true); r != row.records || s != row.size {
				t.Errorf("totals = %d records, %d bytes; want %d, %d", r, s, row.records, row.size)
			}
		})
	}
	t.Run("the owner's room is the records that meet the threshold, or the ones that do not", func(t *testing.T) {
		for _, row := range []struct {
			signers, threshold, records, size int
		}{
			{1, 2, 3, 135}, {2, 2, 3, 605}, {3, 2, 3, 605}, {1, 1, 5, 735},
		} {
			if r, s, _, err := tl.room(kp(9, "owner", row.signers, 5), row.threshold, lookupOf(set)); err != nil || r != row.records || s != row.size {
				t.Errorf("a record of %d signers at threshold %d: room of %d records and %d bytes, %v; want %d and %d", row.signers, row.threshold, r, s, err, row.records, row.size)
			}
		}
	})
}

func TestTallyAddAndRemoveLeaveTheTallyAsItWasWhenTheLookupFails(t *testing.T) {
	boom := errors.New("table")
	set := map[string]Kept{}
	tl := NewTally(tenantA, "s2")
	fill(t, tl, set, kp(1, "narrowing", 1, 10, tgt(1)))
	good := lookupOf(set)
	failing := map[string]Lookup{
		"byID": LookupFrom(func(string) (Kept, bool, error) { return Kept{}, false, boom }, good.byOf),
		"byOf": LookupFrom(good.byID, func(string, Ref) iter.Seq2[Kept, error] {
			return func(yield func(Kept, error) bool) { yield(Kept{}, boom) }
		}),
	}
	for name, l := range failing {
		for what, run := range map[string]func(*Tally, Kept) error{
			"Add":    func(x *Tally, k Kept) error { return x.Add(k, l) },
			"Remove": func(x *Tally, k Kept) error { return x.Remove(k, l) },
			"Check":  func(x *Tally, k Kept) error { return x.Check(k, 2, 2, l) },
		} {
			before, _ := tl.MarshalBinary()
			err := run(tl, kp(2, "narrowing", 1, 10, copyEntry(tgt(1), 1, 0), tgt(5)))
			after, _ := tl.MarshalBinary()
			if !errors.Is(err, boom) || !bytes.Equal(before, after) {
				t.Errorf("%s with a failing %s = %v, changed %v; want the table's error and no change", what, name, err, !bytes.Equal(before, after))
			}
		}
	}
}

func TestLookupAnswersOnlyForAnEntryThatCanBeAnOriginal(t *testing.T) {
	copyOfOther := kp(3, "narrowing", 1, 1, copyEntry(tgt(1), 1, 0))
	set := map[string]Kept{}
	for _, k := range []Kept{kp(1, "narrowing", 1, 1, tgt(1), tgt(2)), kp(2, "agent", 1, 1, tgt(1)), copyOfOther} {
		set[k.ID] = k
	}
	tl := NewTally(tenantA, "s2")
	l := lookupOf(set)
	for _, row := range []struct {
		name string
		role string
		of   Ref
		want bool
	}{
		{"an add entry of the role", "narrowing", Ref{kid(1), 1}, true},
		{"an entry of another role", "narrowing", Ref{kid(2), 0}, false},
		{"an entry past the entries of the record", "narrowing", Ref{kid(1), 2}, false},
		{"an entry that is a copy itself", "narrowing", Ref{kid(3), 0}, false},
		{"a record that is not in the set", "narrowing", Ref{kid(7), 0}, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			_, h, ok, err := l.original(row.role, row.of)
			if err != nil || ok != row.want || (ok && h != targetHash(tgt(2))) {
				t.Errorf("original = %x, %v, %v; want ok %v", h[:4], ok, err, row.want)
			}
		})
	}
	t.Run("a store that answers for another ID than it was asked", func(t *testing.T) {
		wrong := LookupFrom(func(string) (Kept, bool, error) { return kp(1, "narrowing", 1, 1, tgt(2)), true, nil }, nil)
		if _, _, ok, _ := wrong.original("narrowing", Ref{kid(9), 0}); ok {
			t.Error("original accepted a record whose ID is not the one asked for")
		}
	})
	for _, row := range []struct {
		name string
		of   Ref
		hash [32]byte
		skip string
		role string
		want bool
	}{
		{"a copy that says the same", Ref{kid(1), 0}, targetHash(tgt(1)), "", "narrowing", true},
		{"a copy that says something else", Ref{kid(1), 0}, targetHash(tgt(2)), "", "narrowing", false},
		{"the record that is being added", Ref{kid(1), 0}, targetHash(tgt(1)), kid(3), "narrowing", false},
		{"a store that yields a record of another role", Ref{kid(1), 0}, targetHash(tgt(1)), "", "agent", false},
	} {
		t.Run(row.name, func(t *testing.T) {
			sp, err := tl.copies(LookupFrom(l.byID, func(_ string, of Ref) iter.Seq2[Kept, error] { return l.byOf("narrowing", of) }), row.role, row.of, row.hash, row.skip)
			if err != nil || sp.any != row.want {
				t.Errorf("copies = %v, %v; want %v", sp.any, err, row.want)
			}
		})
	}
}

func TestTallyBinaryFormRefusesWhatMarshalBinaryDoesNotWrite(t *testing.T) {
	build := func() *Tally {
		set := map[string]Kept{}
		tl := NewTally(tenantA, "s2")
		fill(t, tl, set, kp(1, "narrowing", 1, 10, tgt(1)), kp(2, "narrowing", 1, 10, copyEntry(tgt(1), 1, 0)),
			kp(3, "owner", 2, 5, tgt(1)), kp(4, "owner", 1, 5, copyEntry(tgt(1), 3, 0)))
		return tl
	}
	good, err := build().MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	var back Tally
	if err := back.UnmarshalBinary(good); err != nil {
		t.Fatalf("UnmarshalBinary of its own form: %v", err)
	}
	if again, _ := back.MarshalBinary(); !bytes.Equal(again, good) {
		t.Errorf("the form does not survive a round trip")
	}
	for _, row := range []struct {
		name string
		edit func([]byte) []byte
	}{
		{"nothing", func([]byte) []byte { return nil }},
		{"a bucket that holds nothing", func([]byte) []byte { return []byte{tallyVersion, 2, 'a', '1', 2, 's', '2', 1, 0, 0, 0, 0, 0, 0, 0, 0} }},
		{"a count written in 2 bytes", func([]byte) []byte { return []byte{tallyVersion, 2, 'a', '1', 2, 's', '2', 0x80, 0, 0, 0} }},
		{"another version", func(b []byte) []byte { c := slices.Clone(b); c[0] = 2; return c }},
		{"a byte too many", func(b []byte) []byte { return append(slices.Clone(b), 0) }},
		{"a byte too few", func(b []byte) []byte { return slices.Clone(b)[:len(b)-1] }},
		{"a count that the input cannot hold", func(b []byte) []byte { c := slices.Clone(b); c[len(c)-1] = 0xff; return append(c, 0x7f) }},
		{"an owner bucket that does not exist", func([]byte) []byte {
			return []byte{tallyVersion, 2, 'a', '1', 2, 's', '2', 1, ownerBuckets, 1, 1, 1, 0, 0, 0, 0}
		}},
		{"a bucket with more cleanup records than records", func([]byte) []byte {
			return []byte{tallyVersion, 2, 'a', '1', 2, 's', '2', 1, 0, 1, 5, 0, 2, 0, 0, 0}
		}},
		{"a bucket with more cleanup bytes than bytes", func([]byte) []byte {
			return []byte{tallyVersion, 2, 'a', '1', 2, 's', '2', 1, 0, 1, 5, 0, 1, 9, 0, 0}
		}},
		{"a count of 2^39 rows, which must not be read as rows", func([]byte) []byte {
			return binary.AppendUvarint([]byte{tallyVersion, 2, 'a', '1', 2, 's', '2'}, 1<<39)
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			var got Tally
			if err := got.UnmarshalBinary(row.edit(good)); !errors.Is(err, errTally) {
				t.Errorf("UnmarshalBinary = %v; want errTally", err)
			}
		})
	}
	for name, edit := range map[string]func(*Tally){
		"a role with no record":                  func(x *Tally) { x.roles["agent"] = &roleTally{} },
		"the owner as a role":                    func(x *Tally) { x.roles["owner"] = &roleTally{records: 1} },
		"more free originals than entries":       func(x *Tally) { x.roles["narrowing"].free = 9 },
		"an owner original free at no threshold": func(x *Tally) { x.ownerFree[0][1] = 1 },
		"more free owner originals than entries": func(x *Tally) { x.ownerFree[2][0] = 9 },
	} {
		t.Run(name, func(t *testing.T) {
			bad := build()
			edit(bad)
			raw, err := bad.MarshalBinary()
			if err != nil {
				return
			}
			var got Tally
			if err := got.UnmarshalBinary(raw); !errors.Is(err, errTally) {
				t.Errorf("UnmarshalBinary = %v; want errTally", err)
			}
		})
	}
}

func TestTallyAddAsksNothingOfARecordWithNoCopies(t *testing.T) {
	calls := 0
	l := LookupFrom(func(string) (Kept, bool, error) { calls++; return Kept{}, false, nil }, nil)
	if err := NewTally(tenantA, "s2").Add(kp(1, "narrowing", 1, 10, tgt(1), tgt(2), tgt(3)), l); err != nil || calls != 0 {
		t.Errorf("Add = %v after %d lookups by ID; want none", err, calls)
	}
}

func TestTallyHoldsTheOwnerToTheBucketsOfItsSigners(t *testing.T) {
	t.Run("a record of more signers than there are buckets meets every threshold", func(t *testing.T) {
		set := map[string]Kept{}
		tl := NewTally(tenantA, "s2")
		fill(t, tl, set, kp(1, "owner", 40, 10))
		if r, _, _, err := tl.room(kp(9, "owner", MaxThreshold, 5), MaxThreshold, lookupOf(set)); err != nil || r != 2 {
			t.Errorf("room of %d records, %v; want 2, the record of 40 signers and the candidate", r, err)
		}
	})
	t.Run("a copy is free at the largest threshold", func(t *testing.T) {
		set := map[string]Kept{}
		tl := NewTally(tenantA, "s2")
		fill(t, tl, set, kp(1, "owner", MaxThreshold-1, 10, tgt(1), tgt(2)), kp(2, "owner", MaxThreshold-1, 10, copyEntry(tgt(1), 1, 0)))
		if got := entriesOf(t, tl, set, "owner", MaxThreshold-1, MaxThreshold); got != 2 {
			t.Errorf("entries = %d; want 2, with the original free", got)
		}
	})
}

func TestTallyCheckAgreesWithCheckStoredAtEachLimit(t *testing.T) {
	const times, threshold = 1, 2
	room := func(role string, n, signers, size int) []Kept {
		out := make([]Kept, n)
		for i := range out {
			out[i] = kp(2000+i, role, signers, size)
			out[i].Rev.Scope = scopeTenant
		}
		return out
	}
	var spread []Kept
	for i := range 40 {
		spread = append(spread, room(fmt.Sprintf("delegated:r%d", i), 5_000, 1, 1)...)
	}
	var heavy []Kept
	for i := range 12 {
		heavy = append(heavy, room(fmt.Sprintf("delegated:h%d", i), 1, 1, times*netBytes/netTimes)...)
	}
	var many []Target
	for i := range capNarrowing + 1 {
		many = append(many, tgt(uint64(i)))
	}
	for _, row := range []struct {
		name string
		held []Kept
		c    Kept
		want error
	}{
		{"nothing held", nil, kp(1, "narrowing", 1, 10, tgt(1)), nil},
		{"entries of its room", nil, kp(1, "narrowing", 1, 10, many...), ErrCap},
		{"records of its room", room("owner", times*capNarrowing, 1, 1), kp(1, "owner", 1, 1), ErrCap},
		{"records of the room that the quorum has", room("owner", times*capNarrowing, 1, 1), kp(1, "owner", 2, 1), nil},
		{"bytes of its room", nil, kp(1, "narrowing", 1, times*netBytes/netTimes+1), ErrCap},
		{"records of the server", spread, kp(1, "delegated:ci", 1, 1), ErrCap},
		{"records of the server, for an agent", spread, kp(1, "agent", 1, 1), nil},
		{"records of the server, for an owner record with no add", spread, kp(1, "owner", 1, 1), nil},
		{"records of the server, for an owner record with an add", spread, kp(1, "owner", 1, 1, tgt(1)), ErrCap},
		{"owner records with no add held at the total, which are not counted", room("owner", serverRecords, 1, 1), kp(1, "delegated:ci", 1, 1), nil},
		{"bytes of the server", heavy, kp(1, "delegated:ci", 1, 1), ErrCap},
	} {
		t.Run(row.name, func(t *testing.T) {
			tl := NewTally(tenantA, "s2")
			for _, k := range row.held {
				if err := tl.Add(k, Lookup{}); err != nil {
					t.Fatal(err)
				}
			}
			gotTally := tl.Check(row.c, threshold, times, Lookup{})
			gotWalk := CheckStored(keptSeq(row.held), row.c, "s2", threshold, times, nil)
			if !errors.Is(gotTally, row.want) || !errors.Is(gotWalk, row.want) {
				t.Errorf("Tally.Check = %v, CheckStored = %v; want %v from both", gotTally, gotWalk, row.want)
			}
		})
	}
}

type prng uint64

func (p *prng) next() uint64 {
	*p += 0x9e3779b97f4a7c15
	z := uint64(*p)
	z = (z ^ z>>30) * 0xbf58476d1ce4e5b9
	z = (z ^ z>>27) * 0x94d049bb133111eb
	return z ^ z>>31
}

func (p *prng) intn(n int) int { return int(p.next() % uint64(n)) } //nolint:gosec // n is small and positive

func tallyPool(rng *prng, n int) []Kept {
	roles := []string{"narrowing", "narrowing", "delegated:ci", "delegated:ci", "agent", "owner", "owner", "owner"}
	pool := make([]Kept, 0, n)
	for i := range n {
		role := roles[rng.intn(len(roles))]
		var add []Target
		for range 1 + rng.intn(4) {
			e := tgt(uint64(1 + rng.intn(6))) //nolint:gosec // small and not negative
			if len(pool) > 0 && rng.intn(5) < 2 {
				from := pool[rng.intn(len(pool))]
				if from.Rev.Add.Len() > 0 {
					idx := rng.intn(from.Rev.Add.Len())
					for j, o := range from.Rev.Add.All() {
						if j == idx {
							e = o
						}
					}
					e.Of = Ref{from.ID, uint64(idx)} //nolint:gosec // not negative
					if rng.intn(4) == 0 {
						e.Serial += 100
					}
				}
			}
			add = append(add, e)
		}
		if role == "owner" && rng.intn(4) == 0 {
			add = nil
		}
		k := kp(i+1, role, rng.intn(4), 1+rng.intn(100), add...)
		if rng.intn(4) == 0 {
			k = withClears(k, 1+rng.intn(3))
		}
		switch rng.intn(8) {
		case 0:
			k.Rev.Scope = "server:s3"
		case 1:
			k.Rev.Scope = "tenant"
		}
		pool = append(pool, k)
	}
	return pool
}

func TestTallyKeptByAddAndRemoveIsTheTallyOfTheSet(t *testing.T) {
	for seed := uint64(1); seed <= 30; seed++ {
		rng := prng(seed)
		pool := tallyPool(&rng, 30)
		set := map[string]Kept{}
		tl := NewTally(tenantA, "s2")
		for n := range 250 {
			k := pool[rng.intn(len(pool))]
			_, in := set[k.ID]
			step(t, tl, set, k, !in, rng.intn(2) == 0)
			var held []Kept
			for _, h := range set {
				held = append(held, h)
			}
			for range 4 {
				c := pool[rng.intn(len(pool))]
				if _, in := set[c.ID]; in || !c.forServer(tenantA, "s2") {
					continue
				}
				threshold := 1 + rng.intn(3)
				inRoom := func(h Kept) bool {
					return h.forServer(tenantA, "s2") && h.Rev.Role == c.Rev.Role && h.meetsQuorum(threshold) == c.meetsQuorum(threshold)
				}
				wantEntries, err := storedEntries(keptSeq(held), inRoom, c.Rev, true)
				if err != nil {
					t.Fatal(err)
				}
				wantRecords, wantSize := 1, c.Bytes
				for _, h := range held {
					if inRoom(h) {
						wantRecords++
						wantSize += h.Bytes
					}
				}
				r, s, e, err := tl.room(c, threshold, lookupOf(set))
				if err != nil || r != wantRecords || s != wantSize || e != wantEntries {
					t.Fatalf("seed %d step %d: room of %s at threshold %d = %d records, %d bytes, %d entries, %v; the walk counts %d, %d, %d",
						seed, n, c.Rev.Role, threshold, r, s, e, err, wantRecords, wantSize, wantEntries)
				}
				for _, cleanups := range []bool{true, false} {
					wantTotal, wantTotalSize := 0, 0
					if !exemptFromTotal(c, threshold, cleanups) {
						wantTotal, wantTotalSize = 1, c.Bytes
					}
					for _, h := range held {
						if h.forServer(tenantA, "s2") && !exemptFromTotal(h, threshold, cleanups) {
							wantTotal++
							wantTotalSize += h.Bytes
						}
					}
					if r, s := tl.totals(c, threshold, cleanups); r != wantTotal || s != wantTotalSize {
						t.Fatalf("seed %d step %d: totals with cleanups %v = %d, %d; the walk counts %d, %d", seed, n, cleanups, r, s, wantTotal, wantTotalSize)
					}
				}
			}
			fresh, grown := NewTally(tenantA, "s2"), map[string]Kept{}
			rng2 := rng
			order := slices.Clone(held)
			for i := len(order) - 1; i > 0; i-- {
				j := rng2.intn(i + 1)
				order[i], order[j] = order[j], order[i]
			}
			fill(t, fresh, grown, order...)
			a, _ := tl.MarshalBinary()
			b, _ := fresh.MarshalBinary()
			if !bytes.Equal(a, b) {
				t.Fatalf("seed %d step %d: the kept Tally and the Tally of the set differ in form", seed, n)
			}
			var back Tally
			if err := back.UnmarshalBinary(a); err != nil {
				t.Fatalf("seed %d step %d: UnmarshalBinary: %v", seed, n, err)
			}
		}
	}
}

func TestTallyMarshalBinaryRefusesACountBelowZero(t *testing.T) {
	tl := NewTally(tenantA, "s2")
	if err := tl.Remove(kp(1, "owner", 1, 10, tgt(1)), Lookup{}); err != nil {
		t.Fatal(err)
	}
	if _, err := tl.MarshalBinary(); !errors.Is(err, errTally) {
		t.Errorf("MarshalBinary = %v; want errTally", err)
	}
}
