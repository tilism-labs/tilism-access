package bundle

import "github.com/tilism-labs/tilism-access/internal/canon"

// List is a read-only array of a document. A [Parsed] hands out Lists where a Go slice would let a caller write through a
// copy to the object that was verified.
type List[T any] = canon.List[T]

// NewList returns a List of items. It copies items, so a caller's later writes to the slice do not reach the List.
func NewList[T any](items ...T) List[T] { return canon.NewList(items...) }

// Entry is 1 member of a JSON object whose keys are not fixed by the type, such as an account or a role name.
type Entry[V any] = canon.Entry[V]

// Entries is an object with arbitrary keys: a list of entries in the order RFC 8785 writes them (by UTF-16 code units of
// the name), with no name twice. It stands where a Go map would, and a document has no maps.
type Entries[V any] = canon.Entries[V]

// NewEntries returns the entries for pairs, sorted into canonical order. It refuses a name that appears twice with
// ErrDuplicateKey, and a name that is not valid UTF-8 with ErrNotCanonical. It does not change pairs.
func NewEntries[V any](pairs ...Entry[V]) (Entries[V], error) { return canon.NewEntries(pairs...) }

func listHas[T comparable](l List[T], x T) bool { return canon.ListHas(l, x) }

func listEqual[T comparable](a, b List[T]) bool { return canon.ListEqual(a, b) }

func filterList[T any](l List[T], keep func(T) bool) List[T] { return canon.FilterList(l, keep) }

func mapEntries[V any](e Entries[V], f func(name string, v V) V) Entries[V] {
	return canon.MapEntries(e, f)
}
