package bundle

import (
	"bytes"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

type tstDoc struct {
	Tenant   string                `bundle:"tenant"`
	Server   string                `bundle:"server"`
	Version  uint64                `bundle:"version"`
	Previous string                `bundle:"previous,omitempty"`
	Expires  int64                 `bundle:"expires"`
	Keys     []tstKey              `bundle:"admin_keys"`
	Limits   tstLimits             `bundle:"limits"`
	Extra    *tstLimits            `bundle:"extra,omitempty"`
	Inner    tstLimits             `bundle:"inner,omitempty"`
	Names    Entries[tstEntry]     `bundle:"names,omitempty"`
	Nums     []int64               `bundle:"nums,omitempty"`
	Caps     List[string]          `bundle:"caps,omitempty,max=2"`
	Capped   Entries[tstEntry]     `bundle:"capped,omitempty,max=2"`
	Grid     Entries[List[string]] `bundle:"grid,omitempty,max=3,inner=2"`
}

type tstKey struct {
	Key    string `bundle:"key"`
	Serial uint64 `bundle:"serial,omitempty,decimal"`
}

type tstLimits struct {
	Max  int64 `bundle:"max"`
	Open bool  `bundle:"open"`
}

type tstEntry struct {
	A    string   `bundle:"a,omitempty"`
	B    string   `bundle:"b,omitempty"`
	C    string   `bundle:"c,omitempty"`
	Tags []string `bundle:"tags,omitempty"`
}

type tstTree struct {
	Kids []tstTree `bundle:"kids"`
}

type tstLists struct {
	Groups [][]tstEntry `bundle:"groups"`
}

func repeat(open, item, shut string, n int) string {
	var b strings.Builder
	b.Grow(len(open) + len(shut) + n*(len(item)+1))
	b.WriteString(open)
	for i := range n {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(item)
	}
	b.WriteString(shut)
	return b.String()
}

type tstSets struct {
	Sets [][]Entries[tstEntry] `bundle:"sets"`
}

type tstGrid struct {
	Rows [][]int64 `bundle:"rows"`
}

type tstStrings struct {
	Rows [][]string `bundle:"rows"`
}

type tstSmall struct {
	A string `bundle:"a,omitempty"`
	B string `bundle:"b,omitempty"`
}

type tstBig struct {
	S00 string `bundle:"s00,omitempty"`
	S01 string `bundle:"s01,omitempty"`
	S02 string `bundle:"s02,omitempty"`
	S03 string `bundle:"s03,omitempty"`
	S04 string `bundle:"s04,omitempty"`
	S05 string `bundle:"s05,omitempty"`
	S06 string `bundle:"s06,omitempty"`
	S07 string `bundle:"s07,omitempty"`
	S08 string `bundle:"s08,omitempty"`
	S09 string `bundle:"s09,omitempty"`
	S10 string `bundle:"s10,omitempty"`
	S11 string `bundle:"s11,omitempty"`
	S12 string `bundle:"s12,omitempty"`
	S13 string `bundle:"s13,omitempty"`
	S14 string `bundle:"s14,omitempty"`
	S15 string `bundle:"s15,omitempty"`
	S16 string `bundle:"s16,omitempty"`
	S17 string `bundle:"s17,omitempty"`
	S18 string `bundle:"s18,omitempty"`
	S19 string `bundle:"s19,omitempty"`
	S20 string `bundle:"s20,omitempty"`
	S21 string `bundle:"s21,omitempty"`
	S22 string `bundle:"s22,omitempty"`
	S23 string `bundle:"s23,omitempty"`
	S24 string `bundle:"s24,omitempty"`
	S25 string `bundle:"s25,omitempty"`
	S26 string `bundle:"s26,omitempty"`
	S27 string `bundle:"s27,omitempty"`
	S28 string `bundle:"s28,omitempty"`
	S29 string `bundle:"s29,omitempty"`
	S30 string `bundle:"s30,omitempty"`
	S31 string `bundle:"s31,omitempty"`
	S32 string `bundle:"s32,omitempty"`
	S33 string `bundle:"s33,omitempty"`
}

type tstSmalls struct {
	Rows [][]tstSmall `bundle:"rows"`
}

type tstBigs struct {
	Rows [][]tstBig `bundle:"rows"`
}

type tstDeep struct {
	Rows [][][]int64 `bundle:"rows"`
}

type tstNode struct {
	Info *tstEntry `bundle:"info,omitempty"`
	Next *tstNode  `bundle:"next,omitempty"`
}

type tstNodes struct {
	Rows [][]tstNode `bundle:"rows"`
}

func grid(field, item string, per, maxBytes int) string {
	inner := repeat("[", item, "]", per)
	return `{"` + field + `":` + repeat("[", inner, "]", (maxBytes-100)/(len(inner)+1)) + `}`
}

func TestDecodeOfTheCostliestInputsStaysWithinTheTimeAndMemoryItIsGiven(t *testing.T) {
	const (
		timeBudget     = time.Second * raceScale
		runtimeSlack   = 64 << 10
		allocBudget    = 64 << 20
		rulesAllowance = 16 << 20
	)
	lim := limitsFor(KindGrants)
	const wrap = `{"admin_keys":%s,"expires":1,"limits":{"max":1,"open":false},"server":"s","tenant":"t","version":1}`
	megabyte := strings.Repeat("a", 1<<20)
	longKey := strings.Repeat("k", lim.MaxString)
	for _, c := range []struct {
		name   string
		in     string
		dst    func() any
		grants bool
		want   error
		via    string
	}{
		{name: "the largest legal header-shaped document", want: nil,
			in: fmt.Sprintf(wrap, repeat("[", `{"key":"`+longKey+`"}`, "]", lim.MaxBytes/(lim.MaxString+10)))},
		{name: "the most values that fit the byte budget, in many small strings", want: nil,
			in: `{"admin_keys":[],"expires":1,"limits":{"max":1,"open":false},"names":` + namesWithTags(lim) +
				`,"server":"s","tenant":"t","version":1}`},
		{name: "empty objects of optional fields in lists of 4,096, until the byte budget", dst: func() any { return new(tstLists) }, want: ErrLimit, via: "bytes",
			in: grid("groups", "{}", lim.MaxEntries, lim.MaxBytes)},
		{name: "empty objects of optional fields in lists of 136, until the byte budget", dst: func() any { return new(tstLists) }, want: ErrLimit, via: "bytes",
			in: grid("groups", "{}", 136, lim.MaxBytes)},
		{name: "lists of 129 empty structs of 32 bytes, until the byte budget", dst: func() any { return new(tstSmalls) }, want: ErrLimit, via: "bytes",
			in: grid("rows", "{}", 129, lim.MaxBytes)},
		{name: "lists of 129 empty structs of over 512 bytes with pointers, until the byte budget", dst: func() any { return new(tstBigs) }, want: ErrLimit, via: "bytes",
			in: grid("rows", "{}", 129, lim.MaxBytes)},
		{name: "5,100 objects of 1 entry, accepted", dst: func() any { return new(tstSets) }, want: nil,
			in: `{"sets":` + repeat("[", repeat("[", `{"a":{}}`, "]", 1700), "]", 3) + `}`},
		{name: "objects of 1 entry in lists of lists, until the byte budget", dst: func() any { return new(tstSets) }, want: ErrLimit, via: "bytes",
			in: grid("sets", `{"a":{}}`, lim.MaxEntries, lim.MaxBytes)},
		{name: "objects of 15 entries in lists of lists, until the byte budget", dst: func() any { return new(tstSets) }, want: ErrLimit, via: "bytes",
			in: grid("sets", `{"a":{},"b":{},"c":{},"d":{},"e":{},"f":{},"g":{},"h":{},"i":{},"j":{},"k":{},"l":{},"m":{},"n":{},"o":{}}`, lim.MaxEntries, lim.MaxBytes)},
		{name: "strings of 1 byte in lists of lists, until a cap", dst: func() any { return new(tstStrings) }, want: ErrLimit,
			in: grid("rows", `"a"`, lim.MaxEntries, lim.MaxBytes)},
		{name: "strings of 17 bytes in lists of lists, to the size cap", dst: func() any { return new(tstStrings) }, want: nil,
			in: grid("rows", `"`+strings.Repeat("a", 17)+`"`, lim.MaxEntries, lim.MaxBytes)},
		{name: "optional pointers to structs nested 3 deep in lists of lists, to the size cap", dst: func() any { return new(tstNodes) }, want: nil,
			in: grid("rows", `{"info":{},"next":{"info":{},"next":{"info":{},"next":{}}}}`, lim.MaxEntries, lim.MaxBytes)},
		{name: "empty lists in lists of lists of lists, until a cap", dst: func() any { return new(tstDeep) }, want: ErrLimit,
			in: grid("rows", "[]", lim.MaxEntries, lim.MaxBytes)},
		{name: "numbers in lists of lists, until the values cap", dst: func() any { return new(tstGrid) }, want: ErrLimit, via: "values",
			in: grid("rows", "1", lim.MaxEntries, lim.MaxBytes)},
		{name: "nesting 100,000 deep in a type that contains itself", dst: func() any { return new(tstTree) }, want: ErrLimit, via: "nesting",
			in: strings.Repeat(`{"kids":[`, 100_000) + strings.Repeat(`]}`, 100_000)},
		{name: "the most entries a list may hold, and 1 more", want: ErrLimit, via: "entries",
			in: `{"admin_keys":[],"expires":1,"limits":{"max":1,"open":false},"nums":` + repeat("[", "1", "]", lim.MaxEntries+1) +
				`,"server":"s","tenant":"t","version":1}`},
		{name: "a 4 MiB list of the shortest values", want: ErrLimit, via: "entries",
			in: `{"admin_keys":[],"expires":1,"limits":{"max":1,"open":false},"nums":` + repeat("[", "1", "]", lim.MaxBytes/2-100) +
				`,"server":"s","tenant":"t","version":1}`},
		{name: "an object with 1 more key than it may hold", want: ErrLimit, via: "entries",
			in: `{"admin_keys":[],"expires":1,"limits":{"max":1,"open":false},"names":` + objectOf(lim.MaxEntries+1) +
				`,"server":"s","tenant":"t","version":1}`},
		{name: "a key as long as the input", want: ErrLimit, via: "string or key",
			in: `{"` + strings.Repeat("k", lim.MaxBytes-100) + `":1}`},
		{name: "a string as long as the input", want: ErrLimit, via: "string or key",
			in: `{"admin_keys":[],"expires":1,"limits":{"max":1,"open":false},"server":"s","tenant":"` + strings.Repeat(megabyte, 3) + strings.Repeat("a", 1<<20-200) + `","version":1}`},
		{name: "a number as long as the input", want: ErrNotCanonical,
			in: `{"admin_keys":[],"expires":` + strings.Repeat("1", lim.MaxBytes-120) + `,"limits":{"max":1,"open":false},"server":"s","tenant":"t","version":1}`},
		{name: "an unknown field with a 2 MiB value of nested arrays", want: ErrUnknownField,
			in: `{"admin_keys":[],"expires":1,"limits":{"max":1,"open":false},"server":"s","tenant":"t","version":1,"zzz":` +
				strings.Repeat("[", lim.MaxBytes/2-100) + `}`},
		{name: "a known field with a 4 MiB value of the wrong type", want: ErrFieldType,
			in: `{"admin_keys":` + strings.Repeat("{", lim.MaxBytes-100) + `}`},
		{name: "the largest legal grants document, every count at its cap, in the shortest strings", grants: true, want: nil, in: string(maxGrantsBytes(t, false, 100, 0))},
		{name: "the largest legal grants document, in the shortest strings and padded with long key comments to the byte cap", grants: true, want: nil, in: string(paddedMaxGrants(t))},
		{name: "the largest legal grants document with every key an RSA key of the longest line a key may have", grants: true, want: nil,
			in: string(rsaMaxGrantsRaw(t))},
		{name: "a legal grants document in strings of 8 and 9 bytes, which the tiny allocator cannot pack, to the byte cap", grants: true, want: nil, in: string(maxGrantsBytes(t, true, 70, 0))},
	} {
		t.Run(c.name, func(t *testing.T) {
			raw := []byte(c.in)
			if len(raw) > lim.MaxBytes {
				t.Fatalf("the row is %d bytes, over the cap of %d, so it would be refused before it is read", len(raw), lim.MaxBytes)
			}
			newDst := c.dst
			if newDst == nil {
				newDst = func() any { return new(tstDoc) }
			}

			dst := newDst()
			runtime.GC()
			var before, after, live runtime.MemStats
			runtime.ReadMemStats(&before)
			start := time.Now()
			var charged int
			var err error
			if c.grants {
				dst, charged, err = decodeGrantsAny(KindGrants, raw)
			} else {
				charged, err = canon.Decode(raw, lim, dst)
			}
			elapsed := time.Since(start)
			runtime.ReadMemStats(&after)
			if (c.want == nil && err != nil) || (c.want != nil && !errors.Is(err, c.want)) || (err != nil && !strings.Contains(err.Error(), c.via)) {
				t.Fatalf("decode = %v; want %v, with %q", err, c.want, c.via)
			}
			allocated := after.TotalAlloc - before.TotalAlloc
			runtime.GC()
			runtime.ReadMemStats(&live)
			held := max(live.HeapAlloc, before.HeapAlloc) - before.HeapAlloc
			runtime.KeepAlive(dst)
			runtime.KeepAlive(raw) // the input was live when the baseline was taken, so it has to be live in the second reading too

			t.Logf("%d bytes decoded in %v, charged %d KiB, holding %d KiB afterwards and allocating %d KiB in all (race detector: %v)",
				len(raw), elapsed, charged>>10, held>>10, allocated>>10, raceDetector)
			if elapsed > timeBudget {
				t.Errorf("decode took %v, over the budget of %v", elapsed, timeBudget)
			}
			var backup, rules, parseCopy uint64
			if err == nil {
				backup = uint64(len(raw))
			}
			if c.grants {
				parseCopy = uint64(len(raw))
				if err == nil {
					var rb, ra runtime.MemStats
					runtime.ReadMemStats(&rb)
					if rerr := validateGrants(dst.(*Grants)); rerr != nil { //nolint:forcetypeassert // decodeGrantsAny returns a *Grants
						t.Fatalf("the rules refuse the document a second time: %v", rerr)
					}
					runtime.ReadMemStats(&ra)
					rules = ra.TotalAlloc - rb.TotalAlloc
					t.Logf("the rules allocated %d KiB", rules>>10)
					if rules > rulesAllowance {
						t.Errorf("the rules allocated %d bytes, over the allowance of %d", rules, rulesAllowance)
					}
				}
			}
			if allocated > uint64(charged)+backup+rules+runtimeSlack { //nolint:gosec // charged is not negative
				t.Errorf("decode allocated %d bytes in all, was charged %d, the backup adds %d and the rules may add %d, so the bound in charge.go does not hold", allocated, charged, backup, rules)
			}
			if allocated+parseCopy > allocBudget {
				t.Errorf("decode allocated %d MiB and Parse copies %d MiB, over the budget of %d MiB, which bounds what it held at once", allocated>>20, parseCopy>>20, allocBudget>>20)
			}
			if held > uint64(charged)+runtimeSlack { //nolint:gosec // charged is not negative
				t.Errorf("decode holds %d bytes after the collection and was charged %d, so a charge in charge.go is too low", held, charged)
			}
		})
	}
}

func namesWithTags(lim canon.Limits) string {
	perEntry := (lim.MaxValues - 20) / lim.MaxEntries
	tags := min(perEntry-3, 64)
	var b bytes.Buffer
	b.WriteByte('{')
	for i := range lim.MaxEntries {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `"n%04d":{"tags":%s}`, i, repeat("[", `"t"`, "]", tags))
	}
	b.WriteByte('}')
	return b.String()
}

func objectOf(n int) string {
	var b bytes.Buffer
	b.WriteByte('{')
	for i := range n {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `"n%04d":{}`, i)
	}
	b.WriteByte('}')
	return b.String()
}

func TestDecodeOfTheLargestRevocationRecordsStaysInsideTheirBudgets(t *testing.T) {
	lim := limitsFor(KindRevokeOwner)
	fill := func(entry func(i int) Target) []byte {
		var add []Target
		for {
			add = append(add, entry(len(add)))
			raw := revocationBytes(t, Revocation{Tenant: tenantA, Role: "owner", Scope: "tenant", TS: 1, Add: NewList(add...)})
			if len(raw) > lim.MaxBytes {
				return revocationBytes(t, Revocation{Tenant: tenantA, Role: "owner", Scope: "tenant", TS: 1, Add: NewList(add[:len(add)-1]...)})
			}
		}
	}
	clears := func() []byte {
		var refs []Ref
		for {
			refs = append(refs, Ref{validRef.Record, uint64(len(refs) % maxRecordEntries)})
			raw := revocationBytes(t, Revocation{Tenant: tenantA, Role: "owner", Scope: "tenant", TS: 1, Clear: NewList(refs...)})
			if len(raw) > lim.MaxBytes {
				return revocationBytes(t, Revocation{Tenant: tenantA, Role: "owner", Scope: "tenant", TS: 1, Clear: NewList(refs[:len(refs)-1]...)})
			}
		}
	}
	retires := func() []byte {
		var ids []string
		for {
			ids = append(ids, validRef.Record)
			raw := revocationBytes(t, Revocation{Tenant: tenantA, Role: "owner", Scope: "tenant", TS: 1, Retire: NewList(ids...)})
			if len(raw) > lim.MaxBytes {
				return revocationBytes(t, Revocation{Tenant: tenantA, Role: "owner", Scope: "tenant", TS: 1, Retire: NewList(ids[:len(ids)-1]...)})
			}
		}
	}
	for _, row := range []struct {
		name  string
		raw   []byte
		rules bool
	}{
		{"keys", fill(func(i int) Target { return Target{Key: testKey(1000 + i)} }), true},
		{"serials with an expiry that consolidate another entry", fill(func(i int) Target {
			return Target{CA: testKey(5), Serial: uint64(i + 1), NotAfter: 2_000_000_000, Of: validRef} //nolint:gosec // i is not negative
		}), true},
		{"lines, which hold the most strings", fill(func(i int) Target {
			return Target{CA: testKey(5), Principal: fmt.Sprintf("a@s%d", i), Command: "/a"}
		}), true},
		{"clears", clears(), true},
		{"retires", retires(), true},
		{"1,000 empty entries", []byte(`{"add":` + repeat("[", "{}", "]", 1000) + `,"role":"owner","scope":"tenant","tenant":"` + tenantA + `","ts":1}`), false},
	} {
		t.Run(row.name, func(t *testing.T) {
			dst := new(Revocation)
			runtime.GC()
			var before, after, live, rb, ra runtime.MemStats
			runtime.ReadMemStats(&before)
			charged, err := canon.Decode(row.raw, lim, dst)
			runtime.ReadMemStats(&after)
			if err != nil {
				t.Fatalf("the largest legal record of this shape, %d bytes, is refused by the decoder: %v", len(row.raw), err)
			}
			allocated := after.TotalAlloc - before.TotalAlloc
			runtime.GC()
			runtime.ReadMemStats(&live)
			held := max(live.HeapAlloc, before.HeapAlloc) - before.HeapAlloc
			var rules uint64
			if row.rules {
				runtime.ReadMemStats(&rb)
				if err := validateRevocation(KindRevokeOwner, dst); err != nil {
					t.Fatalf("the largest legal record of this shape is refused by the rules: %v", err)
				}
				runtime.ReadMemStats(&ra)
				rules = ra.TotalAlloc - rb.TotalAlloc
			}
			runtime.KeepAlive(dst)
			runtime.KeepAlive(row.raw)
			t.Logf("%d bytes, %d entries, charged %d KiB of %d, holding %d KiB, allocating %d KiB in the decode and %d KiB in the rules (race detector: %v)",
				len(row.raw), dst.Add.Len()+dst.Clear.Len()+dst.Retire.Len(), charged>>10, lim.MaxHeld>>10, held>>10, allocated>>10, rules>>10, raceDetector)
			// What the decode allocates is at most what it charged, and the re-encoding adds 1 buffer of the input's size.
			if limit := uint64(charged) + uint64(len(row.raw)) + 64<<10; allocated > limit { //nolint:gosec // charged is not negative
				t.Errorf("decode allocated %d bytes, over the %d that its charge and the re-encoding allow", allocated, limit)
			}
			if held > uint64(charged)+64<<10 { //nolint:gosec // charged is not negative
				t.Errorf("decode holds %d bytes after the collection and was charged %d, so a charge in charge.go is too low", held, charged)
			}
			if rules > 4*uint64(len(row.raw)) {
				t.Errorf("the rules allocated %d bytes for %d bytes of input", rules, len(row.raw))
			}
		})
	}
}
