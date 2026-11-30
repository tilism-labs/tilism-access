package bundle

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func kp(id int, role string, signers, size int, add ...Target) Kept {
	rev := Revocation{Tenant: tenantA, Role: role, Scope: "server:s2", TS: 1, Add: NewList(add...)}
	return Kept{ID: kid(id), Rev: rev, Bytes: size, Signers: signers}
}

func kid(n int) string { return fmt.Sprintf("sha256:%064x", n) }

func tgt(serial uint64) Target { return Target{CA: testKey(5), Serial: serial} }

func fill(tl *Tally, ks ...Kept) {
	for _, k := range ks {
		tl.Add(k)
	}
}

func heldOneByteShortOfHostTotal() []Kept {
	return []Kept{
		kp(1, "narrowing", 1, netBytes), kp(2, "delegated:a", 1, netBytes),
		kp(3, "delegated:b", 1, netBytes), kp(4, "delegated:c", 1, netBytes-1),
	}
}

func TestTallyCheckSafetyNetAgreesWithTheStreamAtTheEdges(t *testing.T) {
	full := netTimes * capNarrowing
	entries := func(id int, role string, signers, n int) Kept { return kp(id, role, signers, 10, make([]Target, n)...) }
	for _, row := range []struct {
		name  string
		held  []Kept
		c     Kept
		want  error
		names string
	}{
		{"a room taken to 4 times its cap", []Kept{entries(1, "narrowing", 1, full-1)}, kp(2, "narrowing", 1, 10, tgt(1)), nil, ""},
		{"a room taken past 4 times its cap", []Kept{entries(1, "narrowing", 1, full)}, kp(2, "narrowing", 1, 10, tgt(1)), ErrCap,
			`the safety net room of the role "narrowing" is full`},
		{"the owner's room below the threshold taken past its entries", []Kept{entries(1, "owner", 1, full)}, kp(2, "owner", 1, 10, tgt(1)), ErrCap,
			`the safety net room of the role "owner" for records below admin_threshold is full`},
		{"the owner's room that meets the threshold taken past its entries", []Kept{entries(1, "owner", 2, full)}, kp(2, "owner", 2, 10, tgt(1)), ErrCap,
			`the safety net room of the role "owner" for records that meet admin_threshold is full`},
		{"the host taken to its total", heldOneByteShortOfHostTotal(), kp(5, "delegated:d", 1, 1), nil, ""},
		{"the host taken past its total", heldOneByteShortOfHostTotal(), kp(5, "delegated:d", 1, 2), ErrCap,
			`the host total is full for a record of the role "delegated:d"`},
	} {
		t.Run(row.name, func(t *testing.T) {
			tl := NewTally(tenantA, "s2")
			fill(tl, row.held...)
			fromTally := tl.CheckSafetyNet(row.c, 2)
			fromStream := CheckSafetyNet(keptSeq(row.held), row.c, "s2", 2)
			if !errors.Is(fromStream, row.want) || fmt.Sprint(fromTally) != fmt.Sprint(fromStream) {
				t.Errorf("Tally.CheckSafetyNet = %v, CheckSafetyNet = %v; want both %v", fromTally, fromStream, row.want)
			}
			if said := fmt.Sprint(fromStream); row.names != "" && (!strings.Contains(said, row.names) || !strings.Contains(said, netFreed)) {
				t.Errorf("CheckSafetyNet = %v; want it to say that %s and that %s", fromStream, row.names, netFreed)
			}
		})
	}
}

func TestTallyChecksARecordAgainstWhatItHolds(t *testing.T) {
	tl := NewTally(tenantA, "s2")
	fill(tl, kp(1, "narrowing", 1, 10, tgt(1)))
	for _, row := range []struct {
		name string
		c    Kept
		want int
	}{
		{"another entry", kp(2, "narrowing", 1, 10, tgt(7)), 2},
		{"a repeat of the held entry, which counts as any entry", kp(2, "narrowing", 1, 10, tgt(1)), 2},
	} {
		t.Run(row.name, func(t *testing.T) {
			if _, _, got := tl.room(row.c, 2); got != row.want {
				t.Errorf("entries = %d; want %d", got, row.want)
			}
		})
	}
	t.Run("a server that is over its total", func(t *testing.T) {
		full := NewTally(tenantA, "s2")
		fill(full, kp(1, "narrowing", 1, serverBytes+1))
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
			if err := full.Check(row.c, 2, 2); !errors.Is(err, row.want) {
				t.Errorf("%s: Check = %v; want %v", name, err, row.want)
			}
		}
	})
	t.Run("a host that is at its total", func(t *testing.T) {
		full := NewTally(tenantA, "s2")
		fill(full, heldOneByteShortOfHostTotal()...)
		for name, row := range map[string]struct {
			c    Kept
			want error
		}{
			"a record that takes the host to exactly the total":          {kp(10, "delegated:d", 1, 1, tgt(1)), nil},
			"a record that takes the host past the total":                {kp(11, "delegated:d", 1, 2, tgt(1)), ErrCap},
			"an owner record with no add, which the host's total counts": {kp(12, "owner", 1, 2), ErrCap},
		} {
			if err := full.CheckSafetyNet(row.c, 2); !errors.Is(err, row.want) {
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
			if err := tl.Check(row.c, 2, row.times); !errors.Is(err, row.want) {
				t.Errorf("Check = %v; want %v", err, row.want)
			}
		})
	}
}

func TestTallyCountsTheOwnerByTheThresholdItIsAskedWith(t *testing.T) {
	tl := NewTally(tenantA, "s2")
	fill(tl, kp(1, "owner", 1, 100, tgt(1)), kp(2, "owner", 2, 200, tgt(2)), kp(3, "owner", 3, 400, tgt(3)), kp(4, "narrowing", 1, 1000),
		kp(6, "agent", 1, 7), kp(8, "owner", 1, 30))
	other := kp(5, "owner", 1, 5)
	other.Rev.Scope = "server:s3"
	fill(tl, other)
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
			if r, s, _ := tl.room(kp(9, "owner", row.signers, 5), row.threshold); r != row.records || s != row.size {
				t.Errorf("a record of %d signers at threshold %d: room of %d records and %d bytes; want %d and %d", row.signers, row.threshold, r, s, row.records, row.size)
			}
		}
	})
}

func withShare(k Kept, key string) Kept {
	k.Share = key
	return k
}

func tallyForm(t *testing.T) (*Tally, []byte) {
	t.Helper()
	tl := NewTally(tenantA, "s2")
	fill(tl, kp(1, "narrowing", 1, 10, tgt(1)), kp(2, "narrowing", 1, 10, tgt(1)),
		kp(3, "owner", 2, 5, tgt(1)), kp(4, "owner", 1, 5, tgt(1)), withShare(kp(5, "agent", 1, 7, tgt(2)), "SHA256:a"))
	tl.AddRetired(withShare(kp(6, "delegated:ci", 1, 9, tgt(3)), "SHA256:b"))
	form, err := tl.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return tl, form
}

func TestTallyBinaryFormRefusesWhatMarshalBinaryDoesNotWrite(t *testing.T) {
	_, good := tallyForm(t)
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
		{"a bucket that holds nothing", func([]byte) []byte {
			return []byte{tallyVersion, 2, 'a', '1', 2, 's', '2', 1, 0, 0, 0, 0, 0, 0, 0, 0, 0}
		}},
		{"a count written in 2 bytes", func([]byte) []byte { return []byte{tallyVersion, 2, 'a', '1', 2, 's', '2', 0x80, 0, 0, 0, 0} }},
		{"a byte too many", func(b []byte) []byte { return append(slices.Clone(b), 0) }},
		{"a byte too few", func(b []byte) []byte { return slices.Clone(b)[:len(b)-1] }},
		{"a name longer than the input", func([]byte) []byte { return binary.AppendUvarint([]byte{tallyVersion}, 1<<30) }},
		{"an owner bucket that does not exist", func([]byte) []byte {
			return []byte{tallyVersion, 2, 'a', '1', 2, 's', '2', 1, ownerBuckets, 1, 1, 1, 0, 0, 0, 0, 0}
		}},
		{"a bucket with more cleanup records than records", func([]byte) []byte {
			return []byte{tallyVersion, 2, 'a', '1', 2, 's', '2', 1, 0, 1, 5, 0, 2, 0, 0, 0, 0}
		}},
		{"a bucket with more cleanup bytes than bytes", func([]byte) []byte {
			return []byte{tallyVersion, 2, 'a', '1', 2, 's', '2', 1, 0, 1, 5, 0, 1, 9, 0, 0, 0}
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
		"a role with no record":                    func(x *Tally) { x.roles["agent"] = &roleTally{} },
		"the owner as a role":                      func(x *Tally) { x.roles["owner"] = &roleTally{records: 1} },
		"retired records of a role with no shares": func(x *Tally) { x.retired["narrowing"] = &roleTally{records: 1} },
		"a share of a role with no shares":         func(x *Tally) { x.shares[share{"narrowing", "SHA256:a"}] = &roleTally{records: 1} },
		"a share of the key \"\"":                  func(x *Tally) { x.shares[share{"agent", ""}] = &roleTally{records: 1} },
	} {
		t.Run(name, func(t *testing.T) {
			bad, _ := tallyForm(t)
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

func TestLoadTallyRefusesWhatItCannotTrust(t *testing.T) {
	_, form := tallyForm(t)
	for _, row := range []struct {
		name        string
		form        []byte
		tenant, srv string
		want        error
		wantTally   bool
	}{
		{"its own form", form, tenantA, "s2", nil, true},
		{"a form that is damaged", form[:len(form)-1], tenantA, "s2", errTally, false},
		{"the form of this version with the byte of version 2", append([]byte{2}, form[1:]...), tenantA, "s2", errTally, false},
		{"a version byte of the future", append([]byte{tallyVersion + 1}, form[1:]...), tenantA, "s2", errTally, false},
		{"a version byte of 0, which no release wrote", append([]byte{0}, form[1:]...), tenantA, "s2", errTally, false},
		{"the Tally of another server", form, tenantA, "s3", errTally, false},
		{"the Tally of another tenant", form, tenantB, "s2", errTally, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			got, err := LoadTally(row.form, row.tenant, row.srv)
			if !errors.Is(err, row.want) || (got != nil) != row.wantTally {
				t.Errorf("LoadTally = %v, %v; want error %v and a Tally %v", got, err, row.want, row.wantTally)
			}
		})
	}
}

func TestTallyHoldsTheOwnerToTheBucketsOfItsSigners(t *testing.T) {
	tl := NewTally(tenantA, "s2")
	fill(tl, kp(1, "owner", 40, 10))
	if r, _, _ := tl.room(kp(9, "owner", MaxThreshold, 5), MaxThreshold); r != 2 {
		t.Errorf("room of %d records; want 2, the record of 40 signers and the candidate", r)
	}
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
		spread = append(spread, room(fmt.Sprintf("delegated:r%d", i), capDelegate, 1, 1)...)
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
			fill(tl, row.held...)
			gotTally := tl.Check(row.c, threshold, times)
			gotWalk := CheckStored(keptSeq(row.held), row.c, "s2", threshold, times, nil)
			if !errors.Is(gotTally, row.want) || !errors.Is(gotWalk, row.want) {
				t.Errorf("Tally.Check = %v, CheckStored = %v; want %v from both", gotTally, gotWalk, row.want)
			}
		})
	}
}

func TestTallyCheckHoldsAKeyToItsShareOfTheRoom(t *testing.T) {
	const k, k2 = "SHA256:k", "SHA256:k2"
	shareBytes := shareLimits("agent", storedTimes).bytes
	rec := func(id int, role string, entries, size int, key string) Kept {
		return withShare(kp(id, role, 1, size, make([]Target, entries)...), key)
	}
	agent := func(id, entries, size int, key string) Kept { return rec(id, "agent", entries, size, key) }
	for _, row := range []struct {
		name          string
		held, retired []Kept
		c             Kept
		want          error
	}{
		{"K's share taken to 75 entries", []Kept{agent(1, capAgent/2-1, 10, k)}, nil, agent(2, 1, 10, k), nil},
		{"K's share taken past 75 entries", []Kept{agent(1, capAgent/2, 10, k)}, nil, agent(2, 1, 10, k), ErrCap},
		{"K's share taken to 480 KiB", []Kept{agent(1, 1, shareBytes-10, k)}, nil, agent(2, 1, 10, k), nil},
		{"K's share taken past 480 KiB", []Kept{agent(1, 1, shareBytes-10, k)}, nil, agent(2, 1, 11, k), ErrCap},
		{"a retired record of K, which K's share holds", nil, []Kept{agent(1, capAgent/2, 10, k)}, agent(2, 1, 10, k), ErrCap},
		{"another key beside K's full share", []Kept{agent(1, capAgent/2, 10, k)}, nil, agent(2, 1, 10, k2), nil},
		{"records of no share, which fill no share", []Kept{agent(1, capAgent/2, 10, "")}, nil, agent(2, 1, 10, ""), nil},
		{"records of no share, which fill the room", []Kept{agent(1, capAgent, 10, "")}, nil, agent(2, 1, 10, k), ErrCap},
		{"K's full share in another role", []Kept{agent(1, capAgent/2, 10, k)}, nil, rec(2, "delegated:ci", 1, 10, k), nil},
		{"an owner record, which has no share", []Kept{rec(1, "owner", capAgent/2, 10, k)}, nil, rec(2, "owner", 1, 10, k), nil},
	} {
		t.Run(row.name, func(t *testing.T) {
			tl := NewTally(tenantA, "s2")
			fill(tl, row.held...)
			for _, r := range row.retired {
				tl.AddRetired(r)
			}
			if err := tl.Check(row.c, 2, 2); !errors.Is(err, row.want) || (err == nil) != (row.want == nil) {
				t.Errorf("Check = %v; want %v", err, row.want)
			}
		})
	}
}

func TestTallyCountsARetiredRecordInTheStoredRoomAlone(t *testing.T) {
	empty, _ := NewTally(tenantA, "s2").MarshalBinary()
	retired := withShare(kp(1, "agent", 1, 10, make([]Target, netTimes*capAgent)...), "SHA256:k")
	c := kp(2, "agent", 1, 10, tgt(1))
	tl := NewTally(tenantA, "s2")
	tl.AddRetired(retired)
	if err := tl.Check(c, 2, 2); !errors.Is(err, ErrCap) {
		t.Errorf("Check beside a retired record that fills the room = %v; want %v", err, ErrCap)
	}
	if err := tl.CheckSafetyNet(c, 2); err != nil {
		t.Errorf("CheckSafetyNet beside a retired record = %v; want nil, since the host holds no retired record", err)
	}
	delegated := kp(3, "delegated:ci", 1, 1_000, tgt(2))
	tl.AddRetired(delegated)
	if r, s := tl.totals(kp(4, "narrowing", 1, 5), 2, true); r != 1 || s != 5 {
		t.Errorf("totals beside a retired delegated record = %d records, %d bytes; want the candidate's 1 and 5", r, s)
	}
	tl.RemoveRetired(retired)
	tl.RemoveRetired(delegated)
	if form, _ := tl.MarshalBinary(); !bytes.Equal(form, empty) {
		t.Errorf("the Tally after RemoveRetired of each retired record is not the empty Tally")
	}
	tl.AddRetired(kp(5, "narrowing", 1, 10, tgt(3)))
	if form, _ := tl.MarshalBinary(); !bytes.Equal(form, empty) {
		t.Errorf("AddRetired of a narrowing record counted it; want nothing, since only the agent and delegated rooms hold retired records")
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
		k.Share = []string{"", "SHA256:a", "SHA256:b"}[rng.intn(3)]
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
		set := map[string]bool{}
		byID := map[string]Kept{}
		for _, k := range pool {
			byID[k.ID] = k
		}
		tl := NewTally(tenantA, "s2")
		for n := range 250 {
			k := pool[rng.intn(len(pool))]
			switch retired, in := set[k.ID]; {
			case in && retired:
				tl.RemoveRetired(k)
				delete(set, k.ID)
			case in:
				tl.Remove(k)
				delete(set, k.ID)
			case SharedRoom(k.Rev.Role) && rng.intn(3) == 0:
				tl.AddRetired(k)
				set[k.ID] = true
			default:
				tl.Add(k)
				set[k.ID] = false
			}
			var held, retiredHeld []Kept
			for id, retired := range set {
				if retired {
					retiredHeld = append(retiredHeld, byID[id])
				} else {
					held = append(held, byID[id])
				}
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
				wantRecords, wantSize, wantEntries := 1, c.Bytes, c.Rev.Add.Len()
				for _, h := range held {
					if inRoom(h) {
						wantRecords++
						wantSize += h.Bytes
						wantEntries += h.Rev.Add.Len()
					}
				}
				if r, s, e := tl.room(c, threshold); r != wantRecords || s != wantSize || e != wantEntries {
					t.Fatalf("seed %d step %d: room of %s at threshold %d = %d records, %d bytes, %d entries; the walk counts %d, %d, %d",
						seed, n, c.Rev.Role, threshold, r, s, e, wantRecords, wantSize, wantEntries)
				}
				var shareSize, shareEntries int
				for _, h := range append(slices.Clone(held), retiredHeld...) {
					if h.forServer(tenantA, "s2") && h.Rev.Role == c.Rev.Role && h.Share == c.Share {
						shareSize += h.Bytes
						shareEntries += h.Rev.Add.Len()
					}
				}
				if c.Share != "" && SharedRoom(c.Rev.Role) {
					got := cmp.Or(tl.shares[share{c.Rev.Role, c.Share}], &roleTally{})
					if got.bytes != shareSize || got.entries != shareEntries {
						t.Fatalf("seed %d step %d: share %s of %s = %d bytes, %d entries; the walk counts %d, %d",
							seed, n, c.Share, c.Rev.Role, got.bytes, got.entries, shareSize, shareEntries)
					}
				}
				for _, h := range retiredHeld {
					if inRoom(h) {
						wantRecords++
						wantSize += h.Bytes
						wantEntries += h.Rev.Add.Len()
					}
				}
				if r, s, e := tl.storedRoom(c, threshold); r != wantRecords || s != wantSize || e != wantEntries {
					t.Fatalf("seed %d step %d: stored room of %s = %d records, %d bytes, %d entries; the walk counts %d, %d, %d with the retired records",
						seed, n, c.Rev.Role, r, s, e, wantRecords, wantSize, wantEntries)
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
			fresh := NewTally(tenantA, "s2")
			rng2 := rng
			order := slices.Clone(held)
			for i := len(order) - 1; i > 0; i-- {
				j := rng2.intn(i + 1)
				order[i], order[j] = order[j], order[i]
			}
			fill(fresh, order...)
			for _, k := range slices.Backward(retiredHeld) {
				fresh.AddRetired(k)
			}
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
	tl.Remove(kp(1, "owner", 1, 10, tgt(1)))
	if _, err := tl.MarshalBinary(); !errors.Is(err, errTally) {
		t.Errorf("MarshalBinary = %v; want errTally", err)
	}
}
