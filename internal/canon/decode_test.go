package canon

import (
	"errors"
	"reflect"
	"strings"
	"testing"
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

func tstCaps(f func(*Limits)) Limits {
	l := Limits{MaxBytes: 1 << 10, MaxDepth: 4, MaxKey: 16, MaxString: 16, MaxEntries: 3, MaxValues: 40, MaxHeld: 1 << 20}
	if f != nil {
		f(&l)
	}
	return l
}

const base = `{"admin_keys":[],"expires":1,"limits":{"max":1,"open":false},"server":"s","tenant":"t","version":1}`

func ents[V any](pairs ...Entry[V]) Entries[V] {
	e, err := NewEntries(pairs...)
	if err != nil {
		panic(err)
	}
	return e
}

func withKey(k string) string {
	return strings.Replace(base, `"admin_keys":[]`, `"admin_keys":[{"key":"`+k+`"}]`, 1)
}

func TestDecodeAcceptsTheCanonicalForm(t *testing.T) {
	caps := tstCaps(func(l *Limits) { l.MaxString, l.MaxEntries, l.MaxValues = 64, 8, 100 })
	for _, row := range []struct {
		name string
		in   string
		want tstDoc
	}{
		{"every required field and nothing else", base,
			tstDoc{Tenant: "t", Server: "s", Version: 1, Expires: 1, Keys: []tstKey{}, Limits: tstLimits{Max: 1}}},
		{"every field, an optional object, an object with arbitrary keys, a list and a decimal string",
			`{"admin_keys":[{"key":"k","serial":"1201"},{"key":"l"}],"expires":-5,"extra":{"max":0,"open":true},` +
				`"inner":{"max":3,"open":false},"limits":{"max":9007199254740991,"open":true},"names":{"a":{"a":"x","tags":["p"]},"b":{}},"nums":[1,-2],` +
				`"previous":"sha256:00","server":"s","tenant":"t","version":2}`,
			tstDoc{Tenant: "t", Server: "s", Version: 2, Previous: "sha256:00", Expires: -5,
				Keys:   []tstKey{{Key: "k", Serial: 1201}, {Key: "l"}},
				Limits: tstLimits{Max: MaxSafeInt, Open: true}, Extra: &tstLimits{Open: true}, Inner: tstLimits{Max: 3},
				Names: ents(Entry[tstEntry]{"a", tstEntry{A: "x", Tags: []string{"p"}}}, Entry[tstEntry]{"b", tstEntry{}}), Nums: []int64{1, -2}}},
		{"the escapes RFC 8785 writes, and every other character as it is",
			withKey(`\"\\\b\t\n\f\r\u001f` + "\x7f/\U0001F600\u2028"),
			tstDoc{Tenant: "t", Server: "s", Version: 1, Expires: 1, Limits: tstLimits{Max: 1},
				Keys: []tstKey{{Key: "\"\\\b\t\n\f\r\x1f\x7f/\U0001F600\u2028"}}}},
		{"object keys in UTF-16 order, which puts a character above U+FFFF before U+FF5E",
			strings.Replace(base, `"server"`, "\"names\":{\"\U0001F600\":{},\"\uff5e\":{}},\"server\"", 1),
			tstDoc{Tenant: "t", Server: "s", Version: 1, Expires: 1, Keys: []tstKey{}, Limits: tstLimits{Max: 1},
				Names: ents(Entry[tstEntry]{"\U0001F600", tstEntry{}}, Entry[tstEntry]{"\uff5e", tstEntry{}})}},
		{"a List, an Entries under a cap and a grid of Lists, all written back as read",
			strings.Replace(base, `"expires":1,"limits"`, `"capped":{"a":{},"b":{}},"caps":["a","b"],"expires":1,"grid":{"a":["x","y"],"b":[]},"limits"`, 1),
			tstDoc{Tenant: "t", Server: "s", Version: 1, Expires: 1, Keys: []tstKey{}, Limits: tstLimits{Max: 1},
				Caps: NewList("a", "b"), Capped: ents(Entry[tstEntry]{"a", tstEntry{}}, Entry[tstEntry]{"b", tstEntry{}}),
				Grid: ents(Entry[List[string]]{"a", NewList("x", "y")}, Entry[List[string]]{"b", NewList[string]()})}},
		{"the largest decimal string", strings.Replace(base, `"admin_keys":[]`, `"admin_keys":[{"key":"k","serial":"18446744073709551615"}]`, 1),
			tstDoc{Tenant: "t", Server: "s", Version: 1, Expires: 1, Limits: tstLimits{Max: 1}, Keys: []tstKey{{Key: "k", Serial: 1<<64 - 1}}}},
	} {
		t.Run(row.name, func(t *testing.T) {
			var got tstDoc
			if _, err := Decode([]byte(row.in), caps, &got); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if !reflect.DeepEqual(got, row.want) {
				t.Errorf("decoded %+v, want %+v", got, row.want)
			}
			out, err := Encode(&got)
			if err != nil || string(out) != row.in {
				t.Errorf("encode = %q, %v; want the input back", out, err)
			}
		})
	}
}

func swap(old, repl string) string { return strings.Replace(base, old, repl, 1) }

func TestDecodeRefuses(t *testing.T) {
	newDoc := func() any { return new(tstDoc) }
	for _, row := range []struct {
		name string
		in   string
		want error
		dst  func() any
		caps Limits
	}{
		{name: "whitespace after a colon", in: swap(`"expires":1`, `"expires": 1`), want: ErrNotCanonical},
		{name: "a key out of order", in: swap(`"server":"s"`, `"server":"s","previous":"p"`), want: ErrNotCanonical},
		{name: "object keys in code point order and not UTF-16 order",
			in: swap(`"server"`, "\"names\":{\"～\":{},\"\U0001F600\":{}},\"server\""), want: ErrNotCanonical},
		{name: "an escape of a surrogate, whose last digits read as a control character", in: swap(`"t"`, `"\ud801"`), want: ErrNotCanonical},
		{name: "an escape of a character that is written as it is", in: swap(`"t"`, `"\u0041"`), want: ErrNotCanonical},
		{name: "a \\u escape of a character that has a short form", in: swap(`"t"`, `"\u000a"`), want: ErrNotCanonical},
		{name: "an upper-case hex digit in an escape", in: swap(`"t"`, `"\u001F"`), want: ErrNotCanonical},
		{name: "an escaped slash", in: swap(`"t"`, `"\/"`), want: ErrNotCanonical},
		{name: "a raw control character in a string", in: swap(`"t"`, "\"\n\""), want: ErrNotCanonical},
		{name: "a surrogate written in UTF-8", in: swap(`"t"`, "\"\xed\xa0\x80\""), want: ErrNotCanonical},
		{name: "a number with a leading zero", in: swap(`"version":1`, `"version":01`), want: ErrNotCanonical},
		{name: "minus zero", in: swap(`"expires":1`, `"expires":-0`), want: ErrNotCanonical},
		{name: "a fraction, which reads as 2 entries when a delimiter is not required", in: swap(`"server"`, `"nums":[1.5],"server"`), want: ErrNotCanonical},
		{name: "a number past 2^53-1", in: swap(`"expires":1`, `"expires":9007199254740992`), want: ErrNotCanonical},
		{name: "a misspelt boolean", in: swap(`false`, `fals3`), want: ErrNotCanonical},
		{name: "a token that starts with x, which starts no JSON value", in: swap(`"version":1`, `"version":x`), want: ErrNotCanonical},
		{name: "a number with a plus sign, which starts no JSON value", in: swap(`"version":1`, `"version":+1`), want: ErrNotCanonical},
		{name: "a number with an exponent", in: swap(`"version":1`, `"version":1e3`), want: ErrNotCanonical},
		{name: "a decimal string with a leading zero", in: swap(`"admin_keys":[]`, `"admin_keys":[{"key":"k","serial":"01"}]`), want: ErrNotCanonical},
		{name: "a decimal string past 2^64-1", in: swap(`"admin_keys":[]`, `"admin_keys":[{"key":"k","serial":"18446744073709551616"}]`), want: ErrNotCanonical,
			caps: tstCaps(func(l *Limits) { l.MaxString = 32 })},
		{name: "an optional field written with its empty value", in: swap(`"server"`, `"previous":"","server"`), want: ErrNotCanonical},
		{name: "an optional list written empty", in: swap(`"server"`, `"nums":[],"server"`), want: ErrNotCanonical},
		{name: "an optional object with arbitrary keys written empty", in: swap(`"server"`, `"names":{},"server"`), want: ErrNotCanonical},
		{name: "an optional struct held by value written with its zero value", in: swap(`"limits"`, `"inner":{"max":0,"open":false},"limits"`), want: ErrNotCanonical},
		{name: "an optional decimal written as 0", in: swap(`"admin_keys":[]`, `"admin_keys":[{"key":"k","serial":"0"}]`), want: ErrNotCanonical},
		{name: "a trailing comma, followed by what a missing key check would read as a key", in: swap(`"version":1}`, `"version":1,}":1}`), want: ErrNotCanonical},
		{name: "a missing colon", in: swap(`"server":"s"`, `"server" "s"`), want: ErrNotCanonical},
		{name: "a document that ends inside an object", in: base[:len(base)-1], want: ErrNotCanonical},
		{name: "bytes after the document", in: base + "\n", want: ErrNotCanonical},
		{name: "an empty input", in: "", want: ErrNotCanonical},

		{name: "a key twice", in: swap(`"tenant":"t"`, `"tenant":"t","tenant":"u"`), want: ErrDuplicateKey},
		{name: "an object key twice", in: swap(`"server"`, `"names":{"a":{},"a":{}},"server"`), want: ErrDuplicateKey},
		{name: "a field the type does not have", in: swap(`"server"`, `"quorum":1,"server"`), want: ErrUnknownField},
		{name: "a field name in another case", in: swap(`"tenant"`, `"Tenant"`), want: ErrUnknownField},
		{name: "a required field skipped between 2 present ones", in: swap(`"server":"s",`, ``), want: ErrMissingField},
		{name: "the last required field absent", in: swap(`,"version":1`, ``), want: ErrMissingField},
		{name: "null for a field", in: swap(`"server":"s"`, `"server":null`), want: ErrFieldType},
		{name: "a string where a number belongs", in: swap(`"version":1`, `"version":"1"`), want: ErrFieldType},
		{name: "a word that starts like true in a field that is not a boolean", in: swap(`"server":"s"`, `"server":tru`), want: ErrFieldType},
		{name: "a negative number for an unsigned field", in: swap(`"version":1`, `"version":-1`), want: ErrFieldType},
		{name: "a clipped message for an unknown key of 300 bytes", want: ErrUnknownField,
			in: swap(`"server"`, `"`+strings.Repeat("k", 300)+`":1,"server"`), caps: tstCaps(func(l *Limits) { l.MaxKey = 512 })},

		{name: "an object over the byte cap", in: base, want: ErrLimit, caps: tstCaps(func(l *Limits) { l.MaxBytes = len(base) - 1 })},
		{name: "nesting past the depth cap", dst: func() any { return new(tstTree) }, want: ErrLimit,
			in: `{"kids":[{"kids":[{"kids":[{"kids":[]}]}]}]}`},
		{name: "a key past the key length cap", in: swap(`"server"`, `"`+strings.Repeat("k", 17)+`":1,"server"`), want: ErrLimit},
		{name: "a string past the string length cap", in: swap(`"t"`, `"`+strings.Repeat("a", 17)+`"`), want: ErrLimit},
		{name: "an array past the entries cap", in: swap(`"admin_keys":[]`, `"admin_keys":[{"key":""},{"key":""},{"key":""},{"key":""}]`), want: ErrLimit},
		{name: "a List past the cap of its field, which is under the document's", in: swap(`"expires"`, `"caps":["a","b","c"],"expires"`), want: ErrLimit},
		{name: "an Entries past the cap of its field, which is under the document's", in: swap(`"expires"`, `"capped":{"a":{},"b":{},"c":{}},"expires"`), want: ErrLimit},
		{name: "a List inside an Entries past the inner cap of its field", in: swap(`"limits"`, `"grid":{"a":["x","y","z"]},"limits"`), want: ErrLimit},
		{name: "an object with arbitrary keys past the entries cap", in: swap(`"server"`, `"names":{"a":{},"b":{},"c":{},"d":{}},"server"`), want: ErrLimit},
		{name: "more bytes held than the byte budget, within every other cap",
			in: swap(`"admin_keys":[]`, `"admin_keys":[{"key":""},{"key":""},{"key":""}]`), want: ErrLimit,
			caps: tstCaps(func(l *Limits) { l.MaxHeld = compile(reflect.TypeFor[tstDoc]()).size + 100 })},
		{name: "more values than the values cap", dst: func() any { return new(tstLists) }, want: ErrLimit,
			in:   `{"groups":[[{},{},{}],[{},{},{}],[{},{},{}],[{},{},{}],[{},{},{}],[{},{},{}]]}`,
			caps: tstCaps(func(l *Limits) { l.MaxEntries, l.MaxValues = 6, 20 })},
	} {
		t.Run(row.name, func(t *testing.T) {
			dst, caps := row.dst, row.caps
			if dst == nil {
				dst = newDoc
			}
			if caps == (Limits{}) {
				caps = tstCaps(nil)
			}
			_, err := Decode([]byte(row.in), caps, dst())
			if !errors.Is(err, row.want) {
				t.Fatalf("decode = %v; want %v", err, row.want)
			}
			// Attacker text appears only clipped, so no message is longer than a short fixed bound.
			if len(err.Error()) > 250 {
				t.Errorf("the refusal is %d bytes long: %.300q", len(err.Error()), err)
			}
		})
	}
}

func TestDecodeRefusalsCarryTheirFieldPath(t *testing.T) {
	longKey := strings.Repeat("k", 40)
	for _, row := range []struct {
		name string
		in   string
		caps Limits
		want error
		path string
	}{
		{name: "a field of the document", in: swap(`"version":1`, `"version":"1"`), want: ErrFieldType, path: "version"},
		{name: "a field of a nested struct", in: swap(`"max":1`, `"max":"1"`), want: ErrFieldType, path: "limits.max"},
		{name: "a field of the 2nd element of a list", in: swap(`"admin_keys":[]`, `"admin_keys":[{"key":"k"},{"key":"l","serial":"01"}]`),
			want: ErrNotCanonical, path: "admin_keys[1].serial"},
		{name: "a limit inside a list element", in: swap(`"admin_keys":[]`, `"admin_keys":[{"key":"`+strings.Repeat("a", 17)+`"}]`),
			want: ErrLimit, path: "admin_keys[0].key"},
		{name: "a field of an Entries value under a key that needs quoting", in: swap(`"server"`, `"names":{"a\"b":{"a":1}},"server"`),
			want: ErrFieldType, path: `names["a\"b"].a`},
		{name: "a field of an Entries value under a key that is clipped", in: swap(`"server"`, `"names":{"`+longKey+`":{"a":1}},"server"`),
			caps: tstCaps(func(l *Limits) { l.MaxKey = 64 }), want: ErrFieldType, path: `names["` + longKey[:32] + `"... (40 bytes)].a`},
		{name: "an unknown key, which names the object that holds it", in: swap(`"max":1`, `"extra":1,"max":1`), want: ErrUnknownField, path: "limits"},
		{name: "a missing field, which names the object that lacks it", in: swap(`"max":1,"open":false`, `"max":1`), want: ErrMissingField, path: "limits"},
		{name: "bytes after the document, which no field holds", in: base + "\n", want: ErrNotCanonical},
	} {
		t.Run(row.name, func(t *testing.T) {
			caps := row.caps
			if caps == (Limits{}) {
				caps = tstCaps(nil)
			}
			_, err := Decode([]byte(row.in), caps, new(tstDoc))
			if !errors.Is(err, row.want) {
				t.Fatalf("decode = %v; want %v", err, row.want)
			}
			var fe *FieldError
			switch found := errors.As(err, &fe); {
			case row.path == "" && found:
				t.Errorf("a refusal about the document has the path %q", fe.Path)
			case row.path != "" && (!found || fe.Path != row.path):
				t.Errorf("decode = %v; want the path %q", err, row.path)
			}
		})
	}
}

func TestDecodeCheckedReturnsTheZeroValueOnEitherRefusal(t *testing.T) {
	validateErr := errors.New("validate")
	for _, row := range []struct {
		name   string
		raw    string
		called bool
		want   error
	}{
		{"a document the decoder refuses", swap(`"version":1`, `"version":"1"`), false, ErrFieldType},
		{"a document that validate refuses", base, true, validateErr},
	} {
		t.Run(row.name, func(t *testing.T) {
			called := false
			got, err := DecodeChecked([]byte(row.raw), tstCaps(nil), func(tstDoc) error { called = true; return validateErr })
			if !errors.Is(err, row.want) || !reflect.DeepEqual(got, tstDoc{}) {
				t.Errorf("got %+v and %v, want the zero document and %v", got, err, row.want)
			}
			if called != row.called {
				t.Errorf("validate called = %v, want %v", called, row.called)
			}
		})
	}
}

func TestReencodingRefusesWhatTheDecoderLetsThrough(t *testing.T) {
	var doc tstDoc
	if _, err := Decode([]byte(base), tstCaps(nil), &doc); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		name string
		raw  string
		via  string
	}{
		{"whitespace in the input", swap(`"expires":1`, `"expires": 1`), "not the canonical encoding"},
		{"an input shorter than its encoding", base[:20], "longer than the input"},
	} {
		t.Run(row.name, func(t *testing.T) {
			err := checkReencoding([]byte(row.raw), &doc)
			if !errors.Is(err, ErrNotCanonical) || !strings.Contains(err.Error(), row.via) {
				t.Errorf("checkReencoding = %v; want ErrNotCanonical with %q", err, row.via)
			}
		})
	}
}

func TestEncodeRefuses(t *testing.T) {
	for _, row := range []struct {
		name string
		v    any
		want error
	}{
		{"an int past 2^53-1", &tstLimits{Max: MaxSafeInt + 1}, ErrNotCanonical},
		{"a uint past 2^53-1 written as a number", &struct {
			N uint64 `bundle:"n"`
		}{N: MaxSafeInt + 1}, ErrNotCanonical},
		{"a string that is not UTF-8", &tstDoc{Tenant: "\xff"}, ErrNotCanonical},
		{"a name twice in an object", &tstDoc{Names: Entries[tstEntry]{list: []Entry[tstEntry]{{"a", tstEntry{}}, {"a", tstEntry{}}}}}, ErrDuplicateKey},
		{"names out of order in an object", &tstDoc{Names: Entries[tstEntry]{list: []Entry[tstEntry]{{"b", tstEntry{}}, {"a", tstEntry{}}}}}, ErrNotCanonical},
	} {
		t.Run(row.name, func(t *testing.T) {
			if out, err := Encode(row.v); !errors.Is(err, row.want) {
				t.Errorf("encode = %q, %v; want %v", out, err, row.want)
			}
		})
	}
}

func TestNewEntriesSortsAndGetFindsEachName(t *testing.T) {
	names := []string{"b", "\uff5e", "\U0001F600", "a"}
	var pairs []Entry[tstEntry]
	for _, n := range names {
		pairs = append(pairs, Entry[tstEntry]{Name: n, Value: tstEntry{A: n}})
	}
	entries, err := NewEntries(pairs...)
	if err != nil {
		t.Fatal(err)
	}
	out, err := Encode(&tstDoc{Keys: []tstKey{}, Names: entries})
	if err != nil {
		t.Fatal(err)
	}
	var got tstDoc
	if _, err := Decode(out, tstCaps(func(l *Limits) { l.MaxEntries = 8 }), &got); err != nil {
		t.Fatalf("decode of %q: %v", out, err)
	}
	for _, n := range names {
		if v, ok := got.Names.Get(n); !ok || v.A != n {
			t.Errorf("Get(%q) = %+v, %v", n, v, ok)
		}
	}
	if _, ok := got.Names.Get("c"); ok {
		t.Error("Get found a name that is not there")
	}
}

func TestNewEntriesRefusesWhatHasNoCanonicalForm(t *testing.T) {
	for _, row := range []struct {
		name  string
		pairs []Entry[bool]
		want  error
	}{
		{"a name twice", []Entry[bool]{{"a", true}, {"b", true}, {"a", false}}, ErrDuplicateKey},
		{"a name that is not UTF-8", []Entry[bool]{{"\xff", true}}, ErrNotCanonical},
	} {
		t.Run(row.name, func(t *testing.T) {
			if _, err := NewEntries(row.pairs...); !errors.Is(err, row.want) {
				t.Errorf("NewEntries = %v; want %v", err, row.want)
			}
		})
	}
}

func TestCompilePanicsOnATypeTheDecoderCannotRead(t *testing.T) {
	for _, row := range []struct {
		name string
		v    any
	}{
		{"an unexported field", struct {
			a string `bundle:"a"`
		}{}},
		{"a name that canonical JSON would escape", struct {
			A string `bundle:"a\"b"`
		}{}},
		{"an unknown tag option", struct {
			A string `bundle:"a,string"`
		}{}},
		{"2 fields with 1 name", struct {
			A string `bundle:"a"`
			B string `bundle:"a"`
		}{}},
		{"an int, which has no fixed size", struct {
			A int `bundle:"a"`
		}{}},
		{"an Entries embedded in a struct", struct {
			Entries[tstEntry]
		}{}},
		{"a map, which a document does not have", struct {
			A map[string]string `bundle:"a"`
		}{}},
		{"an optional struct held by value that holds a list", struct {
			A struct {
				L List[string] `bundle:"l"`
			} `bundle:"a,omitempty"`
		}{}},
		{"a pointer that is not omitempty", struct {
			A *tstLimits `bundle:"a"`
		}{}},
		{"decimal on a string", struct {
			A string `bundle:"a,decimal"`
		}{}},
		{"a cap on a string", struct {
			A string `bundle:"a,max=2"`
		}{}},
		{"a cap of 0", struct {
			A List[string] `bundle:"a,max=0"`
		}{}},
		{"a cap written with a sign", struct {
			A List[string] `bundle:"a,max=+2"`
		}{}},
		{"an inner cap on a list of strings", struct {
			A List[string] `bundle:"a,max=2,inner=2"`
		}{}},
		{"a List embedded in a struct", struct {
			List[string]
		}{}},
	} {
		t.Run(row.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r == nil {
					t.Error("no panic")
				} else if msg, _ := r.(string); !strings.HasPrefix(msg, "canon: ") {
					t.Errorf("panic %v, which is not the schema's refusal", r)
				}
			}()
			compile(reflect.TypeOf(row.v))
		})
	}
}
