package krl

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"testing"

	"golang.org/x/crypto/ssh"
)

// meaning is what l revokes, worked out from l as given and not through Canonical, so a fault of Canonical or of the
// merge of ranges shows as a difference.
type meaning struct {
	keys    map[KeyHash]bool
	serials map[string]map[uint64]bool
	ids     map[string]map[string]bool
}

func meaningOf(l List) meaning {
	m := meaning{keys: map[KeyHash]bool{}, serials: map[string]map[uint64]bool{}, ids: map[string]map[string]bool{}}
	for _, h := range l.KeyHashes {
		m.keys[h] = true
	}
	for _, ca := range l.CAs {
		serials, ids := inner(m.serials, blob(ca.Key)), inner(m.ids, blob(ca.Key))
		for _, r := range ca.Serials {
			for s := r.Lo; ; s++ {
				serials[s] = true
				if s == r.Hi {
					break
				}
			}
		}
		for _, id := range ca.IDs {
			ids[id] = true
		}
	}
	for ca, set := range m.serials {
		if len(set) == 0 {
			delete(m.serials, ca)
		}
	}
	for ca, set := range m.ids {
		if len(set) == 0 {
			delete(m.ids, ca)
		}
	}
	return m
}

func inner[K comparable](outer map[string]map[K]bool, key string) map[K]bool {
	set, ok := outer[key]
	if !ok {
		set = map[K]bool{}
		outer[key] = set
	}
	return set
}

func (m meaning) equal(o meaning) bool {
	return equalSets(m.keys, o.keys) && equalNested(m.serials, o.serials) && equalNested(m.ids, o.ids)
}

func equalSets[K comparable](a, b map[K]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

func equalNested[K comparable](a, b map[string]map[K]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for ca, set := range a {
		if !equalSets(set, b[ca]) {
			return false
		}
	}
	return true
}

func roundTrip(t *testing.T, l List) {
	t.Helper()
	data, err := Marshal(l)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	got, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse of what Marshal wrote: %v", err)
	}
	if !got.Equal(l) || got.Version != l.Version || got.Generated != l.Generated || !meaningOf(got).equal(meaningOf(l)) {
		t.Fatalf("the list read back is %+v, not what was written, %+v", got, l)
	}
}

func TestEveryListThatMarshalWritesReadsBackAsItself(t *testing.T) {
	ca1, ca2 := pub(1), pub(2)
	top := uint64(math.MaxUint64)
	for _, row := range []struct {
		name string
		l    List
	}{
		{"no entries", List{Version: 3, Generated: 1_800_000_000}},
		{"a key of each type, one twice", List{KeyHashes: hashes(pub(3), skKey(t), ecdsaSigner(t).PublicKey(), rsaKey(t, 2048), pub(3))}},
		{"IDs, one twice", List{CAs: []CA{{Key: ca1, IDs: []string{"b", "a", "b", ""}}}}},
		{"serials out of order, repeated and abutting", List{CAs: []CA{{Key: ca1, Serials: []Range{{9, 9}, {1, 3}, {2, 2}, {4, 4}, {5, 8}}}}}},
		{"the top serials", List{CAs: []CA{{Key: ca1, Serials: append(alternating(top-40, 20), Range{top - 100, top - 50}, Range{top, top})}}}},
		{"2 CAs, one given twice", List{CAs: []CA{{Key: ca2, Serials: []Range{{7, 7}}}, {Key: ca1, IDs: []string{"x"}}, {Key: ca2, IDs: []string{"y"}}}}},
		{"a CA that revokes nothing", List{CAs: []CA{{Key: ca1}}}},
		{"8,250 alternating serials", List{CAs: []CA{{Key: ca1, Serials: alternating(1, 8250)}}}},
	} {
		t.Run(row.name, func(t *testing.T) { roundTrip(t, row.l) })
	}
	rnd := &stream{seed: "access#1417"}
	cas := [3]ssh.PublicKey{pub(1), pub(2), ecdsaSigner(t).PublicKey()}
	for range 40 {
		roundTrip(t, randomList(rnd, cas))
	}
}

type stream struct {
	seed  string
	count uint64
}

func (s *stream) next() uint64 {
	s.count++
	sum := sha256.Sum256(binary.BigEndian.AppendUint64([]byte(s.seed), s.count))
	return binary.BigEndian.Uint64(sum[:8])
}

func (s *stream) below(n uint64) uint64 { return s.next() % n }

func randomList(rnd *stream, cas [3]ssh.PublicKey) List {
	keys := [10]ssh.PublicKey{}
	for i := range byte(len(keys)) {
		keys[i] = pub(100 + i)
	}
	ids := [5]string{"a", "b", "c", "d", "e"}
	l := List{Version: rnd.next(), Generated: rnd.next()}
	for range rnd.below(4) {
		l.KeyHashes = append(l.KeyHashes, HashOf(keys[rnd.below(10)]))
	}
	for _, ca := range cas[:rnd.below(4)] {
		c := CA{Key: ca}
		for range rnd.below(6) {
			var start uint64
			switch rnd.below(3) {
			case 0:
				start = 1 + rnd.below(40_000)
			case 1:
				start = 1 + rnd.below(math.MaxUint64-1)
			default:
				start = math.MaxUint64 - rnd.below(40_000)
			}
			c.Serials = append(c.Serials, randomRun(rnd, start)...)
		}
		for range rnd.below(4) {
			c.IDs = append(c.IDs, ids[rnd.below(5)])
		}
		l.CAs = append(l.CAs, c)
	}
	return l
}

func randomRun(rnd *stream, start uint64) []Range {
	var rs []Range
	switch rnd.below(3) {
	case 0:
		for s, n := start, rnd.below(20); n > 0 && s >= start; s, n = s+1000+rnd.below(100_000), n-1 {
			rs = append(rs, Range{s, s})
		}
	case 1:
		for s, n := start, rnd.below(6_000); n > 0 && s >= start; s, n = s+2+rnd.below(3), n-1 {
			rs = append(rs, Range{s, s})
		}
	default:
		rs = append(rs, Range{start, start + min(rnd.below(5_000), math.MaxUint64-start)})
	}
	return rs
}

func TestHoldsIsWhetherAListRevokesEveryEntryOfAnother(t *testing.T) {
	ca := pub(1)
	have := List{KeyHashes: hashes(pub(200)), CAs: []CA{{Key: ca, Serials: []Range{{5, 10}, {20, 20}}, IDs: []string{"a"}}}}
	for _, row := range []struct {
		name  string
		want  List
		holds bool
	}{
		{"itself, with another header", List{Version: 9, KeyHashes: have.KeyHashes, CAs: have.CAs}, true},
		{"a certificate of its key, which hashes as the key", List{KeyHashes: hashes(certificate(t, signer(1), 5, "x"))}, true},
		{"serials inside 1 of its ranges", List{CAs: []CA{{Key: ca, Serials: []Range{{6, 8}, {20, 20}}}}}, true},
		{"a range across a gap of its own", List{CAs: []CA{{Key: ca, Serials: []Range{{9, 20}}}}}, false},
		{"a serial below its first", List{CAs: []CA{{Key: ca, Serials: []Range{{4, 4}}}}}, false},
		{"a serial past its last", List{CAs: []CA{{Key: ca, Serials: []Range{{21, 21}}}}}, false},
		{"another key", List{KeyHashes: hashes(pub(6))}, false},
		{"another ID", List{CAs: []CA{{Key: ca, IDs: []string{"b"}}}}, false},
		{"another CA", List{CAs: []CA{{Key: pub(2), IDs: []string{"a"}}}}, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			if got := have.Holds(row.want); got != row.holds {
				t.Errorf("Holds = %v, want %v", got, row.holds)
			}
		})
	}
}

func TestMarshalRefusesAnEntryThatOpenSSHCannotRead(t *testing.T) {
	ca := pub(1)
	cert := certificate(t, signer(1), 5, "x")
	for _, row := range []struct {
		name string
		l    List
	}{
		{"a certificate as a CA", List{CAs: []CA{{Key: cert, IDs: []string{"a"}}}}},
		{"an RSA CA of 1,024 bits", List{CAs: []CA{{Key: rsaKey(t, 1024), IDs: []string{"a"}}}}},
		{"serial 0", List{CAs: []CA{{Key: ca, Serials: []Range{{0, 3}}}}}},
		{"a range that runs downwards", List{CAs: []CA{{Key: ca, Serials: []Range{{5, 3}}}}}},
		{"an ID with a NUL", List{CAs: []CA{{Key: ca, IDs: []string{"a\x00b"}}}}},
	} {
		t.Run(row.name, func(t *testing.T) {
			if data, err := Marshal(row.l); !errors.Is(err, ErrFormat) || data != nil {
				t.Errorf("Marshal = %d bytes, %v; want nothing and ErrFormat", len(data), err)
			}
		})
	}
}
