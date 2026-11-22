package canon

import (
	"iter"
	"reflect"
	"slices"
)

// List is a read-only array of a document, standing where a Go slice would in a type handed out after verifying it, since a copied slice
// shares its array and a write through it would change the verified object. A struct of Lists, [Entries] and scalars is read-only wherever
// it is copied.
type List[T any] struct {
	s []T
}

// NewList returns a List of items. It copies items, so a caller's later writes to the slice do not reach the List. The
// slice is never nil, as the decoder's is not for an array that is written empty.
func NewList[T any](items ...T) List[T] {
	s := make([]T, len(items))
	copy(s, items)
	return List[T]{s: s}
}

func (l List[T]) Len() int { return len(l.s) }

// At returns the i-th element. A T that holds a List or an Entries is itself read-only.
func (l List[T]) At(i int) T { return l.s[i] }

func (l List[T]) All() iter.Seq2[int, T] {
	return func(yield func(int, T) bool) {
		for i, v := range l.s {
			if !yield(i, v) {
				return
			}
		}
	}
}

// sliceView is how the decoder and the encoder reach the unexported slice of a List through reflection. Only *List has
// it.
type sliceView interface{ sliceView() reflect.Value }

func (l *List[T]) sliceView() reflect.Value { return reflect.ValueOf(&l.s).Elem() }

func listSlice(v reflect.Value) reflect.Value {
	sv, ok := v.Addr().Interface().(sliceView)
	if !ok {
		panic("canon: not a List")
	}
	return sv.sliceView()
}

// listType reports whether t is exactly a List: a struct of 1 unexported field s, a slice. A struct that embeds a
// List is not one.
func listType(t reflect.Type) bool {
	if t.Kind() != reflect.Struct || t.NumField() != 1 || t.PkgPath() != pkgPath {
		return false
	}
	f := t.Field(0)
	return f.Name == "s" && !f.IsExported() && f.Type.Kind() == reflect.Slice &&
		reflect.PointerTo(t).Implements(reflect.TypeFor[sliceView]())
}

func ListHas[T comparable](l List[T], x T) bool { return slices.Contains(l.s, x) }

func ListEqual[T comparable](a, b List[T]) bool { return slices.Equal(a.s, b.s) }

func FilterList[T any](l List[T], keep func(T) bool) List[T] {
	s := make([]T, 0, len(l.s))
	for _, v := range l.s {
		if keep(v) {
			s = append(s, v)
		}
	}
	return List[T]{s: s}
}
