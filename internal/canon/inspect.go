package canon

import (
	"fmt"
	"reflect"
)

// Caps returns the cap of every list and every [Entries] that a document of type t holds, at any depth, by its path. A
// cap is the field's `max=`, and 0 for a field with none, so a test can check that every list is capped.
func Caps(t reflect.Type) map[string]int {
	caps := map[string]int{}
	onPath := map[*node]bool{}
	var walk func(path string, n *node)
	walk = func(path string, n *node) {
		//nolint:exhaustive // the scalar kinds have nothing to walk
		switch n.kind {
		case nList, nEntries:
			caps[path] = n.max
			walk(path+"[]", n.elem)
		case nStruct:
			// A type that contains itself is bounded by the depth cap, so a walk stops where it comes round.
			if onPath[n] {
				return
			}
			onPath[n] = true
			for _, f := range n.fields {
				walk(path+"."+f.name, f.node)
			}
			delete(onPath, n)
		}
	}
	walk("", compile(t))
	return caps
}

// Shared returns, one line each, what a copy of a value of type t shares with the original: a slice, a map, a pointer
// or an interface. A type that Shared finds nothing in is read-only wherever it is copied.
func Shared(name string, t reflect.Type) []string {
	var found []string
	seen := map[reflect.Type]bool{}
	var walk func(path string, ty reflect.Type)
	walk = func(path string, ty reflect.Type) {
		if seen[ty] {
			return
		}
		seen[ty] = true
		switch {
		case listType(ty):
			walk(path+"[]", ty.Field(0).Type.Elem())
		case entriesType(ty):
			walk(path+"{}", ty.Field(0).Type.Elem().Field(1).Type)
		case ty.Kind() == reflect.Struct:
			for i := range ty.NumField() {
				walk(path+"."+ty.Field(i).Name, ty.Field(i).Type)
			}
		case ty.Kind() == reflect.Slice, ty.Kind() == reflect.Map, ty.Kind() == reflect.Pointer, ty.Kind() == reflect.Interface:
			found = append(found, fmt.Sprintf("%s is a %v", path, ty))
		}
	}
	walk(name, t)
	return found
}
