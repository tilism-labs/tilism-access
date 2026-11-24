package bundle

import (
	"bytes"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
)

var validRef = Ref{Record: "sha256:" + strings.Repeat("ab", 32), Index: 3}

func baseRevocation(kind Kind) Revocation {
	r := Revocation{Tenant: tenantA, Scope: "server:s2", TS: 1_700_000_000}
	switch kind {
	case KindRevokeNarrowing:
		r.Role, r.Add = "narrowing", NewList(Target{CA: testKey(5), Serial: 1201, NotAfter: 2_000_000_000})
	case KindRevokeAgent:
		r.Role, r.Add = "agent", NewList(Target{Key: testKey(4)})
	case KindRevokeDelegated:
		r.Role, r.Add = "delegated:ci", NewList(Target{CA: testKey(8), ID: "agent-m"})
	case KindGrants, KindGrantsDelegated, KindRevokeOwner, KindSync:
		r.Role, r.Add = "owner", NewList(Target{Key: testKey(20)})
	}
	return r
}

func revocationBytes(t testing.TB, r Revocation) []byte {
	t.Helper()
	raw, err := canon.Encode(&r)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	return raw
}

func revocationDoc(t testing.TB, kind Kind) string {
	t.Helper()
	return string(revocationBytes(t, baseRevocation(kind)))
}

func parseRevocation(t testing.TB, kind Kind, r Revocation) error {
	t.Helper()
	_, err := ParseDraft(kind, revocationBytes(t, r))
	return err
}

func TestParseAcceptsALegalRevocation(t *testing.T) {
	for _, row := range []struct {
		name string
		kind Kind
		edit func(*Revocation)
	}{
		{"the base record of each role: owner", KindRevokeOwner, func(*Revocation) {}},
		{"the base record of each role: narrowing", KindRevokeNarrowing, func(*Revocation) {}},
		{"the base record of each role: agent", KindRevokeAgent, func(*Revocation) {}},
		{"the base record of each role: delegated", KindRevokeDelegated, func(*Revocation) {}},
		{"a record for the whole tenant", KindRevokeOwner, func(r *Revocation) { r.Scope = "tenant" }},
		{"every shape of entry", KindRevokeOwner, func(r *Revocation) {
			r.Add = NewList(
				Target{Key: testKey(20)},
				Target{CA: testKey(5), Serial: 1201},
				Target{CA: testKey(5), ID: "agent-m", NotAfter: 2_000_000_000},
				Target{CA: testKey(5), Principal: "deploy@s2"},
				Target{CA: testKey(5), Principal: "deploy@s2", Command: "/usr/local/bin/deploy"},
			)
		}},
		{"an entry that consolidates another", KindRevokeNarrowing, func(r *Revocation) {
			r.Add = NewList(Target{CA: testKey(5), Serial: 1201, NotAfter: 1, Of: validRef}, Target{Key: testKey(20), Of: validRef})
		}},
		{"a clear", KindRevokeOwner, func(r *Revocation) { r.Add, r.Clear = List[Target]{}, NewList(validRef) }},
		{"an add and a clear", KindRevokeOwner, func(r *Revocation) { r.Clear = NewList(validRef, Ref{validRef.Record, 999}) }},
		{"a retire", KindRevokeOwner, func(r *Revocation) { r.Add, r.Retire = List[Target]{}, NewList(validRef.Record) }},
		{"a delegate whose ID has a hyphen", KindRevokeDelegated, func(r *Revocation) { r.Role = "delegated:ci-2" }},
	} {
		t.Run(row.name, func(t *testing.T) {
			r := baseRevocation(row.kind)
			row.edit(&r)
			if err := parseRevocation(t, row.kind, r); err != nil {
				t.Fatalf("ParseDraft = %v", err)
			}
		})
	}
}

func TestParseRefusesARevocationThatBreaksARule(t *testing.T) {
	many := func(n int) List[Target] {
		out := make([]Target, n)
		for i := range out {
			out[i] = Target{ID: "a"}
		}
		return NewList(out...)
	}
	repeatRef := func(n int) List[Ref] {
		out := make([]Ref, n)
		for i := range out {
			out[i] = validRef
		}
		return NewList(out...)
	}
	for _, row := range []struct {
		name string
		kind Kind
		edit func(*Revocation)
		want error
		via  string
	}{
		{"a tenant that is a host name", 0, func(r *Revocation) { r.Tenant = "a1.example.test" }, ErrName, "tenant"},
		{"a role that is another namespace's", 0, func(r *Revocation) { r.Role = "narrowing" }, ErrInvalid, "namespace"},
		{"the reserved role people, which no namespace takes yet", 0, func(r *Revocation) { r.Role = "people" }, ErrInvalid, "namespace"},
		{"a delegated record whose role is not delegated:<id>", KindRevokeDelegated, func(r *Revocation) { r.Role = "owner" }, ErrName, "delegated:<id>"},
		{"a delegated role whose ID is not a delegation ID", KindRevokeDelegated, func(r *Revocation) { r.Role = "delegated:CI" }, ErrName, "delegated:<id>"},
		{"a scope that is neither tenant nor a server", 0, func(r *Revocation) { r.Scope = "everything" }, ErrName, "scope"},
		{"a scope that names a server that is not a host name", 0, func(r *Revocation) { r.Scope = "server:.." }, ErrName, "scope"},
		{"no entries", 0, func(r *Revocation) { r.Add = List[Target]{} }, ErrInvalid, "no entries"},
		{"more entries than a record holds, adds, clears and retires together", 0, func(r *Revocation) {
			r.Add, r.Clear, r.Retire = many(600), repeatRef(300), NewList(slices.Repeat([]string{validRef.Record}, 101)...)
		}, ErrLimit, "1001 entries"},
		{"a clear in a record that is not the owner's", KindRevokeNarrowing, func(r *Revocation) { r.Clear = NewList(validRef) }, ErrInvalid, "only the owner"},
		{"a retire in a record that is not the owner's", KindRevokeNarrowing, func(r *Revocation) { r.Retire = NewList(validRef.Record) }, ErrInvalid, "only the owner"},
		{"a retire that is not a record ID", 0, func(r *Revocation) { r.Retire = NewList("sha256:00") }, ErrInvalid, "retire[0]|is not sha256:"},

		{"a key entry that has a CA", 0, func(r *Revocation) { r.Add = NewList(Target{Key: testKey(20), CA: testKey(5)}) }, ErrInvalid, "holds nothing else"},
		{"an entry that names neither a key nor a CA", 0, func(r *Revocation) { r.Add = NewList(Target{Serial: 1201}) }, ErrInvalid, "neither"},
		{"an entry under a CA that names a serial and an ID", 0, func(r *Revocation) {
			r.Add = NewList(Target{CA: testKey(5), Serial: 1201, ID: "a"})
		}, ErrInvalid, "exactly 1"},
		{"a command with no principal", 0, func(r *Revocation) {
			r.Add = NewList(Target{CA: testKey(5), Serial: 1201, Command: "/a"})
		}, ErrInvalid, "command needs"},
		{"an expiry on a principal entry", 0, func(r *Revocation) {
			r.Add = NewList(Target{CA: testKey(5), Principal: "deploy@s2", NotAfter: 1})
		}, ErrInvalid, "not_after is for"},
		{"an expiry before 1970", 0, func(r *Revocation) {
			r.Add = NewList(Target{CA: testKey(5), Serial: 1201, NotAfter: -1})
		}, ErrInvalid, "not_after -1"},

		{"a key that is not a key", 0, func(r *Revocation) { r.Add = NewList(Target{Key: "junk"}) }, ErrKey, "not a public key"},
		{"a CA that is not a key", 0, func(r *Revocation) { r.Add = NewList(Target{CA: "junk", Serial: 1201}) }, ErrKey, "not a public key"},
		{"a certificate ID with a space", 0, func(r *Revocation) { r.Add = NewList(Target{CA: testKey(5), ID: "a b"}) }, ErrName, "certificate ID"},
		{"a principal that is not account@host", 0, func(r *Revocation) {
			r.Add = NewList(Target{CA: testKey(5), Principal: "deploy"})
		}, ErrName, "principal"},
		{"a forced command with a quote", 0, func(r *Revocation) {
			r.Add = NewList(Target{CA: testKey(5), Principal: "deploy@s2", Command: `/a "b"`})
		}, ErrName, "command"},
		{"an of that names no record ID", 0, func(r *Revocation) {
			r.Add = NewList(Target{Key: testKey(20), Of: Ref{Record: "sha256:00", Index: 0}})
		}, ErrInvalid, "add[0]|is not sha256:"},
		{"a clear of an entry past the 1,000 a record holds", 0, func(r *Revocation) {
			r.Clear = NewList(Ref{validRef.Record, 1000})
		}, ErrInvalid, "clear[0]|past the 1000"},
	} {
		t.Run(row.name, func(t *testing.T) {
			kind := cmpOr(row.kind, KindRevokeOwner)
			r := baseRevocation(kind)
			row.edit(&r)
			err := parseRevocation(t, kind, r)
			if !errors.Is(err, row.want) {
				t.Fatalf("ParseDraft = %v; want %v", err, row.want)
			}
			for _, part := range strings.Split(row.via, "|") {
				if !strings.Contains(err.Error(), part) {
					t.Errorf("the refusal %q does not say %q", err, part)
				}
			}
		})
	}
}

func cmpOr[T comparable](a, b T) T {
	var zero T
	if a != zero {
		return a
	}
	return b
}

func TestParseRefusesARecordPastTheCapsOfItsKind(t *testing.T) {
	list := func(field, entry string) string {
		return `{"` + field + `":` + repeat("[", entry, "]", 1001) + `,"role":"owner","scope":"tenant","tenant":"` + tenantA + `","ts":1}`
	}
	for _, row := range []struct{ name, raw, via string }{
		{"an add list of 1,001 entries", list("add", "{}"), "an array with more than 1000 entries"},
		{"a clear list of 1,001 entries", list("clear", `{"index":0,"record":"x"}`), "an array with more than 1000 entries"},
		{"a record of 64 KiB and 1 byte", strings.Repeat(" ", 64<<10+1), "over the 65536"},
		{"a key of 65 bytes", `{"` + strings.Repeat("k", 65) + `":1}`, "a string or key of more than 64 bytes"},
	} {
		t.Run(row.name, func(t *testing.T) {
			if _, err := ParseDraft(KindRevokeOwner, []byte(row.raw)); !errors.Is(err, ErrLimit) || !strings.Contains(err.Error(), row.via) {
				t.Errorf("ParseDraft = %v; want ErrLimit, with %q", err, row.via)
			}
		})
	}
}

func TestRecordIDIsTheSHA256OfTheBytes(t *testing.T) {
	const want = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	if got := RecordID([]byte("abc")); got != want {
		t.Errorf("RecordID(abc) = %s; want %s", got, want)
	}
	if !names.ValidPreviousHash(RecordID(nil)) {
		t.Error("an ID is not in the form that a reference to it must have")
	}
}

func TestNewWriterDraftRefusesAClearAndAnOf(t *testing.T) {
	plain := baseRevocation(KindRevokeNarrowing)
	plain.Add = NewList(Target{CA: testKey(5), Serial: 1201, NotAfter: 1})
	withOf := plain
	withOf.Add = NewList(Target{CA: testKey(5), Serial: 1202, NotAfter: 1}, Target{CA: testKey(5), Serial: 1201, NotAfter: 1, Of: validRef})
	owner := baseRevocation(KindRevokeOwner)
	owner.Add = NewList(Target{CA: testKey(5), Serial: 1201})
	withClear := owner
	withClear.Clear = NewList(validRef)
	for _, row := range []struct {
		name string
		kind Kind
		in   Revocation
		want error
	}{
		{"a record with neither", KindRevokeNarrowing, plain, nil},
		{"an entry that holds an of", KindRevokeNarrowing, withOf, ErrInvalid},
		{"an owner record that holds a clear", KindRevokeOwner, withClear, ErrInvalid},
	} {
		t.Run(row.name, func(t *testing.T) {
			_, raw, err := NewWriterDraft(row.kind, row.in)
			if !errors.Is(err, row.want) {
				t.Fatalf("NewWriterDraft = %v; want %v", err, row.want)
			}
			if row.want != nil && raw != nil {
				t.Errorf("NewWriterDraft refused the record and still returned %d bytes", len(raw))
			}
			if row.want == nil {
				if _, want, _ := NewRevocationDraft(row.kind, row.in); !bytes.Equal(raw, want) {
					t.Errorf("NewWriterDraft gave other bytes than NewRevocationDraft")
				}
			}
		})
	}
}

func TestNewRevocationDraftReturnsTheBytesParseDraftReads(t *testing.T) {
	good := baseRevocation(KindRevokeNarrowing)
	good.Add = NewList(Target{CA: testKey(5), Serial: 1201, NotAfter: 1, Of: validRef})
	bad := baseRevocation(KindRevokeNarrowing)
	bad.Scope = "everything"
	for _, row := range []struct {
		name string
		kind Kind
		in   Revocation
		want error
	}{
		{"a record with an entry that consolidates another", KindRevokeNarrowing, good, nil},
		{"a kind that is not a revocation", KindGrants, good, ErrUnsupported},
		{"a record that Parse would refuse", KindRevokeNarrowing, bad, ErrName},
	} {
		t.Run(row.name, func(t *testing.T) {
			d, raw, err := NewRevocationDraft(row.kind, row.in)
			if !errors.Is(err, row.want) {
				t.Fatalf("NewRevocationDraft = %v; want %v", err, row.want)
			}
			if err != nil {
				return
			}
			got, ok := d.DraftRevocation()
			if !ok || d.DraftKind() != row.kind || !reflect.DeepEqual(got, row.in) {
				t.Errorf("the draft is %+v, %v, %v; want %+v", got, ok, d.DraftKind(), row.in)
			}
			again, err := ParseDraft(row.kind, raw)
			if r, ok := again.DraftRevocation(); err != nil || !ok || !reflect.DeepEqual(r, row.in) {
				t.Errorf("ParseDraft of the bytes = %+v, %v; want the record it was built from", r, err)
			}
		})
	}
}
