package bundle

import (
	"errors"
	"iter"
	"strconv"
	"strings"
	"testing"
)

func keptRoom(n int, mk func(i int) Kept) iter.Seq2[Kept, error] {
	return func(yield func(Kept, error) bool) {
		for i := range n {
			if !yield(mk(i), nil) {
				return
			}
		}
	}
}

func withRetire(k Kept) Kept {
	k.Rev.Retire = NewList("sha256:" + strings.Repeat("0", 64))
	return k
}

func addsOne(k Kept) Kept {
	k.Rev.Add = NewList(Target{CA: testKey(5), Serial: 1})
	return k
}

func bare(id, role string, signers, size int) Kept {
	return Kept{ID: id, Signers: signers, Bytes: size, Rev: Revocation{Tenant: tenantA, Role: role, Scope: "server:s2"}}
}

func spread(i int) string { return "delegated:d" + strconv.Itoa(i%25) }

func TestCheckStoredStopsAServerAtItsTotalWhateverTheRole(t *testing.T) {
	const records, size = serverRecords, serverBytes
	each := size / 25
	spreadRoom := func(i int) Kept { return bare(strconv.Itoa(i), spread(i), 0, 1) }
	rooms := func(n int, first func(int) Kept, second func(int) Kept) func(int) Kept {
		return func(i int) Kept {
			if i < n {
				return first(i)
			}
			return second(i)
		}
	}
	nonQuorumOwner := func(i int) Kept { return addsOne(bare(strconv.Itoa(i), "owner", 1, 1)) }
	cleanups := func(i int) Kept { return bare(strconv.Itoa(i), "owner", 1, 1) }
	for _, row := range []struct {
		name     string
		n        int
		mk       func(i int) Kept
		rec      Kept
		inDigest func(string) bool
		want     error
	}{
		{"a record that takes the server to exactly 6,000 records", records - 1, spreadRoom, bare("new", "delegated:d0", 0, 1), nil, nil},
		{"a record that takes the server past 6,000 records, though no role is at its room", records, spreadRoom, bare("new", "delegated:d0", 0, 1), nil, ErrCap},
		{"a non-quorum owner record, which counts like the rest, with the total past and the owner's room not", records, rooms(records-(2*capNarrowing-1), spreadRoom, nonQuorumOwner),
			addsOne(bare("new", "owner", 1, 1)), nil, ErrCap},
		{"a quorum owner record when the server is at the total, which is exempt", records, spreadRoom, bare("new", "owner", 2, 1), nil, nil},
		{"an owner record with no add when the server is at the total, so that 1 key can clean up", records, spreadRoom, withRetire(bare("new", "owner", 1, 1)), nil, nil},
		{"records of the owner with no add, which are not counted", records, cleanups, bare("new", "delegated:d0", 0, 1), nil, nil},
		{"an agent record when the server is at the total, which is exempt", records, spreadRoom, bare("new", "agent", 0, 1), nil, nil},
		{"records of another server, which are not counted", records, func(i int) Kept {
			k := spreadRoom(i)
			k.Rev.Scope = "server:s3"
			return k
		}, bare("new", "delegated:d0", 0, 1), nil, nil},
		{"records that are retired or spent, which the caller leaves out", records, spreadRoom, bare("new", "delegated:d0", 0, 1), func(string) bool { return false }, nil},
		{"a record that takes the server to exactly 5,760 KiB", 25, func(i int) Kept { return bare(strconv.Itoa(i), spread(i), 0, each) },
			bare("new", "delegated:d0", 0, size-25*each), nil, nil},
		{"a record that takes the server past 5,760 KiB", 25, func(i int) Kept { return bare(strconv.Itoa(i), spread(i), 0, each) },
			bare("new", "delegated:d0", 0, size-25*each+1), nil, ErrCap},
	} {
		t.Run(row.name, func(t *testing.T) {
			if err := CheckStored(keptRoom(row.n, row.mk), row.rec, "s2", 2, 2, row.inDigest); !errors.Is(err, row.want) {
				t.Errorf("CheckStored = %v; want %v", err, row.want)
			}
		})
	}
}

func TestCheckStoredAndTallyCheckHoldEachRoomToItsStoredLimits(t *testing.T) {
	const s2 = "server:s2"
	_, _, storedBytes := StoredRoom("narrowing")
	of := func(role string, signers, records, entries, size int) []Kept {
		out := make([]Kept, records)
		for i := range out {
			out[i] = Kept{ID: strconv.Itoa(i), Signers: signers, Rev: Revocation{Tenant: tenantA, Role: role, Scope: s2}}
		}
		out[0].Rev.Add, out[0].Bytes = NewList(make([]Target, entries)...), size
		return out
	}
	next := func(role string, signers int) Kept {
		return Kept{ID: "new", Signers: signers, Bytes: 1, Rev: Revocation{Tenant: tenantA, Role: role, Scope: s2, Add: NewList(Target{})}}
	}
	for _, row := range []struct {
		name string
		held []Kept
		rec  Kept
		want error
	}{
		{"a narrowing record that takes the key to exactly 1,200 records", of("narrowing", 0, 2*capNarrowing-1, 0, 0), next("narrowing", 0), nil},
		{"a narrowing record that takes the key past 1,200 records", of("narrowing", 0, 2*capNarrowing, 0, 0), next("narrowing", 0), ErrCap},
		{"a narrowing record that takes the key past 960 KiB", of("narrowing", 0, 1, 0, storedBytes), next("narrowing", 0), ErrCap},
		{"an agent record that takes the read keys to exactly 300 records", of("agent", 0, 2*capAgent-1, 0, 0), next("agent", 0), nil},
		{"an agent record that takes the read keys past 300 records", of("agent", 0, 2*capAgent, 0, 0), next("agent", 0), ErrCap},
		{"an agent record that takes the read keys to exactly 150 entries, 1 times their cap", of("agent", 0, 1, capAgent-1, 0), next("agent", 0), nil},
		{"an agent record that takes the read keys past 150 entries", of("agent", 0, 1, capAgent, 0), next("agent", 0), ErrCap},
		{"a delegated record that takes its delegation past 150 entries", of("delegated:ci", 0, 1, capDelegate, 0), next("delegated:ci", 0), ErrCap},
		{"an agent record that takes the read keys to exactly 960 KiB", of("agent", 0, 1, 0, storedBytes-1), next("agent", 0), nil},
		{"a non-quorum owner record that takes the owner past the narrowing key's 1,200 entries", of("owner", 1, 1, 2*capNarrowing, 0), next("owner", 1), ErrCap},
		{"a quorum owner record when the non-quorum room is full", of("owner", 1, 2*capNarrowing, 0, 0), next("owner", 2), nil},
		{"a non-quorum owner record when the quorum room is full", of("owner", 2, 2*capNarrowing, 0, 0), next("owner", 1), nil},
		{"a quorum owner record that takes the quorum room past 1,200 records", of("owner", 2, 2*capNarrowing, 0, 0), next("owner", 2), ErrCap},
	} {
		t.Run(row.name, func(t *testing.T) {
			tl := NewTally(tenantA, "s2")
			fill(tl, row.held...)
			gotWalk, gotTally := CheckStored(keptSeq(row.held), row.rec, "s2", 2, 2, nil), tl.Check(row.rec, 2, 2)
			if !errors.Is(gotWalk, row.want) || !errors.Is(gotTally, row.want) {
				t.Errorf("CheckStored = %v, Tally.Check = %v; want %v from both", gotWalk, gotTally, row.want)
			}
		})
	}
}

func TestCheckSafetyNetStopsTheHostAtItsTotalOutsideTheQuorumRoom(t *testing.T) {
	const records, size = MaxHostRecords, MaxHostBytes
	each := size / 25
	spreadRoom := func(i int) Kept { return bare(strconv.Itoa(i), spread(i), 0, 1) }
	first := func(n int, kind func(int) Kept) func(int) Kept {
		return func(i int) Kept {
			if i < n {
				return kind(i)
			}
			return spreadRoom(i)
		}
	}
	for _, row := range []struct {
		name string
		n    int
		mk   func(i int) Kept
		rec  Kept
		want error
	}{
		{"a record that takes the host to exactly 7,500 records", records - 1, spreadRoom, bare("new", "delegated:d0", 0, 1), nil},
		{"a record that takes the host past 7,500 records, though no role is at its room", records, spreadRoom, bare("new", "delegated:d0", 0, 1), ErrCap},
		{"a record that takes the host to exactly 7,680 KiB", 25, func(i int) Kept { return bare(strconv.Itoa(i), spread(i), 0, each) },
			bare("new", "delegated:d0", 0, size-25*each), nil},
		{"a record that takes the host past 7,680 KiB", 25, func(i int) Kept { return bare(strconv.Itoa(i), spread(i), 0, each) },
			bare("new", "delegated:d0", 0, size-25*each+1), ErrCap},
		{"a record when the 7,500 held records are for another server", records, func(i int) Kept {
			k := spreadRoom(i)
			k.Rev.Scope = "server:s3"
			return k
		}, bare("new", "delegated:d0", 0, 1), nil},
		{"a record when the quorum room is full and the rest is 1 short of the total", records - 1 + netTimes*capNarrowing,
			first(netTimes*capNarrowing, func(i int) Kept { return bare(strconv.Itoa(i), "owner", 2, 1) }), bare("new", "delegated:d0", 0, 1), nil},
		{"an owner record with no add when the host is at the total, which counts there, bounded by the owner's room", records, spreadRoom, bare("new", "owner", 1, 1), ErrCap},
		{"a record when the owner records with no add fill the host, which count there", records, func(i int) Kept { return bare(strconv.Itoa(i), "owner", 1, 1) },
			bare("new", "delegated:d0", 0, 1), ErrCap},
		{"a record when the agent room is full and the rest is 1 short of the total", records - 1 + netTimes*capAgent - 1,
			first(netTimes*capAgent-1, func(i int) Kept { return bare(strconv.Itoa(i), "agent", 0, 1) }), bare("new", "delegated:d0", 0, 1), nil},
	} {
		t.Run(row.name, func(t *testing.T) {
			if err := CheckSafetyNet(keptRoom(row.n, row.mk), row.rec, "s2", 2); !errors.Is(err, row.want) {
				t.Errorf("CheckSafetyNet = %v; want %v", err, row.want)
			}
		})
	}
}
