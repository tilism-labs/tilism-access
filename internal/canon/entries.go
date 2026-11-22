package canon

import (
	"iter"
	"reflect"
	"slices"
	"sort"
	"unicode/utf8"
)

// Entry is 1 member of a JSON object whose keys are not fixed by the type, such as an account or a role name.
type Entry[V any] struct {
	Name  string
	Value V
}

// Entries is an object with arbitrary keys: a list of entries in RFC 8785 order with no name twice, standing where a Go
// map would, whose memory no budget can model across Go versions. Only the decoder and [NewEntries] make one, so
// [Entries.Get] can search by bisection.
type Entries[V any] struct {
	list []Entry[V]
}

// NewEntries returns the entries for pairs, sorted into canonical order. It refuses a name that appears twice with
// ErrDuplicateKey, and a name that is not valid UTF-8 with ErrNotCanonical. It does not change pairs.
func NewEntries[V any](pairs ...Entry[V]) (Entries[V], error) {
	list := slices.Clone(pairs)
	slices.SortStableFunc(list, func(a, b Entry[V]) int { return compareUTF16(a.Name, b.Name) })
	for i, p := range list {
		if !validName(p.Name) {
			return Entries[V]{}, Refuse(ErrNotCanonical, "a name that is not valid UTF-8: %s", Quote([]byte(p.Name)))
		}
		if i > 0 && list[i-1].Name == p.Name {
			return Entries[V]{}, Refuse(ErrDuplicateKey, "the name %s twice in an object", Quote([]byte(p.Name)))
		}
	}
	return Entries[V]{list: list}, nil
}

func (e Entries[V]) Len() int { return len(e.list) }

func (e Entries[V]) At(i int) Entry[V] { return e.list[i] }

func (e Entries[V]) All() iter.Seq[Entry[V]] {
	return func(yield func(Entry[V]) bool) {
		for _, p := range e.list {
			if !yield(p) {
				return
			}
		}
	}
}

func (e Entries[V]) Get(name string) (V, bool) {
	i := sort.Search(len(e.list), func(i int) bool { return compareUTF16(e.list[i].Name, name) >= 0 })
	if i < len(e.list) && e.list[i].Name == name {
		return e.list[i].Value, true
	}
	var zero V
	return zero, false
}

// MapEntries returns e with each value replaced by f of its name and value. The names and their order stay, so the
// result is as canonical as e is.
func MapEntries[V any](e Entries[V], f func(name string, v V) V) Entries[V] {
	list := make([]Entry[V], len(e.list))
	for i, p := range e.list {
		list[i] = Entry[V]{Name: p.Name, Value: f(p.Name, p.Value)}
	}
	return Entries[V]{list: list}
}

// listView is how the decoder and the encoder reach the unexported list of an Entries through reflection. Only *Entries
// has it.
type listView interface{ listView() reflect.Value }

func (e *Entries[V]) listView() reflect.Value { return reflect.ValueOf(&e.list).Elem() }

func entriesList(v reflect.Value) reflect.Value {
	lv, ok := v.Addr().Interface().(listView)
	if !ok {
		panic("canon: not an Entries")
	}
	return lv.listView()
}

// entriesType reports whether t is exactly an Entries: a struct of 1 unexported field list, a slice of this package's
// Entry. A struct that embeds an Entries or an Entry is not one.
func entriesType(t reflect.Type) bool {
	if t.Kind() != reflect.Struct || t.NumField() != 1 {
		return false
	}
	f := t.Field(0)
	if f.Name != "list" || f.IsExported() || f.Type.Kind() != reflect.Slice || t.PkgPath() != pkgPath {
		return false
	}
	e := f.Type.Elem()
	return e.Kind() == reflect.Struct && e.PkgPath() == pkgPath && e.NumField() == 2 &&
		e.Field(0).Name == "Name" && e.Field(0).Type.Kind() == reflect.String && e.Field(1).Name == "Value" &&
		reflect.PointerTo(t).Implements(reflect.TypeFor[listView]())
}

var pkgPath = reflect.TypeFor[Entry[int]]().PkgPath()

func validName(s string) bool { return utf8.ValidString(s) }
