package canon

import (
	"cmp"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

// The schema of a document is its Go type, read from `bundle:"name,omitempty,decimal,max=N"` tags. The tag key is `bundle` and not `json` so that encoding/json, which would read these types leniently, cannot
// read them.

type nodeKind uint8

const (
	nString nodeKind = iota + 1
	nBool
	nInt
	nUint
	nDecimal
	nStruct
	nList
	nEntries
)

func (k nodeKind) String() string {
	switch k {
	case nString:
		return "a string"
	case nBool:
		return "true or false"
	case nInt:
		return "an integer"
	case nUint:
		return "a non-negative integer"
	case nDecimal:
		return "a decimal string"
	case nStruct:
		return "an object"
	case nList:
		return "an array"
	case nEntries:
		return "an object"
	}
	return "a value"
}

type node struct {
	kind nodeKind
	typ  reflect.Type
	// size is the size in bytes of a value of the type, which the decoder charges against its byte budget.
	size int
	// fields of a struct, in the order RFC 8785 writes their keys, which is the order the decoder requires.
	fields  []field
	byName  map[string]int
	elem    *node
	wrapped bool
	// max is the most elements of a list or entries of an object that the field allows, and 0 for no cap of its own.
	max int
}

type field struct {
	name      string
	index     int
	node      *node
	omitempty bool
	// ptr is a pointer to the struct that node describes; the pointer is nil when the key is absent.
	ptr bool
}

// compiled holds the schema of every type that compile has built. Nothing writes to a node once compileType returns it, so
// 1 schema per type serves every Encode and Decode.
var compiled = struct {
	sync.RWMutex
	byType map[reflect.Type]*node
}{byType: map[reflect.Type]*node{}}

// compileType memoises on the type within 1 build so that a type that contains itself compiles, and the depth cap is
// what bounds a document of such a type. A type that panics in compileType is never stored, so it panics on every call.
func compile(t reflect.Type) *node {
	compiled.RLock()
	n, ok := compiled.byType[t]
	compiled.RUnlock()
	if ok {
		return n
	}
	n = compileType(t, false, map[reflect.Type]*node{})
	compiled.Lock()
	defer compiled.Unlock()
	// 2 callers can build the same type at once; the first to store wins, so every caller gets the same schema.
	if first, ok := compiled.byType[t]; ok {
		return first
	}
	compiled.byType[t] = n
	return n
}

func compileType(t reflect.Type, decimal bool, memo map[reflect.Type]*node) *node {
	if decimal && t.Kind() != reflect.Uint64 {
		panic(fmt.Sprintf("canon: decimal needs a uint64, not %s", t))
	}
	if n, ok := memo[t]; ok {
		return n
	}
	n := &node{typ: t, size: int(t.Size())}
	if t.Kind() == reflect.Struct {
		memo[t] = n
	}
	//nolint:exhaustive // reflect.Kind has 27 members, and every one outside the supported set is a bug that panics below
	switch t.Kind() {
	case reflect.String:
		n.kind = nString
	case reflect.Bool:
		n.kind = nBool
	case reflect.Int64:
		n.kind = nInt
	case reflect.Uint64:
		n.kind = nUint
		if decimal {
			n.kind = nDecimal
		}
	case reflect.Slice:
		n.kind, n.elem = nList, compileType(t.Elem(), false, memo)
	case reflect.Map:
		panic(fmt.Sprintf("canon: %s is a map, and a document has no maps: use Entries", t))
	case reflect.Struct:
		if listType(t) {
			n.kind, n.wrapped, n.elem = nList, true, compileType(t.Field(0).Type.Elem(), false, memo)
			break
		}
		if entriesType(t) {
			n.kind, n.elem = nEntries, compileType(t.Field(0).Type.Elem().Field(1).Type, false, memo)
			break
		}
		n.kind = nStruct
		compileFields(n, t, memo)
	default:
		panic(fmt.Sprintf("canon: %s is not a type a document field can have", t))
	}
	return n
}

func compileFields(n *node, t reflect.Type, memo map[reflect.Type]*node) {
	for i := range t.NumField() {
		sf := t.Field(i)
		tag, ok := sf.Tag.Lookup("bundle")
		if !ok || !sf.IsExported() {
			panic(fmt.Sprintf("canon: field %s.%s needs a bundle tag and must be exported", t, sf.Name))
		}
		name, opts, _ := strings.Cut(tag, ",")
		if !plainName(name) {
			panic(fmt.Sprintf("canon: field %s.%s has the name %q, which canonical JSON would not write as it is", t, sf.Name, name))
		}
		f := field{name: name, index: i}
		decimal, capN, innerN := false, 0, 0
		for _, o := range strings.Split(opts, ",") {
			maxNum, isMax := strings.CutPrefix(o, "max=")
			innerNum, isInner := strings.CutPrefix(o, "inner=")
			switch {
			case o == "":
			case o == "omitempty":
				f.omitempty = true
			case o == "decimal":
				decimal = true
			case isMax, isInner:
				num := maxNum
				if isInner {
					num = innerNum
				}
				v, err := strconv.Atoi(num)
				if err != nil || v < 1 || strconv.Itoa(v) != num {
					panic(fmt.Sprintf("canon: field %s.%s has the bad cap %q", t, sf.Name, o))
				}
				if isMax {
					capN = v
				} else {
					innerN = v
				}
			default:
				panic(fmt.Sprintf("canon: field %s.%s has the unknown option %q", t, sf.Name, o))
			}
		}
		ft := sf.Type
		if ft.Kind() == reflect.Pointer {
			if ft.Elem().Kind() != reflect.Struct || !f.omitempty {
				panic(fmt.Sprintf("canon: field %s.%s is a pointer, which only a struct with omitempty may be", t, sf.Name))
			}
			f.ptr, ft = true, ft.Elem()
		}
		f.node = compileType(ft, decimal, memo)
		if !f.ptr && f.omitempty && f.node.kind == nStruct && !scalarFields(f.node) {
			// An optional struct held by value has 1 spelling only when every field is a scalar, since an empty list or
			// object is not the zero value of its field. Anything else must be a pointer, which says whether the key
			// was there.
			panic(fmt.Sprintf("canon: field %s.%s is an optional struct that holds more than scalars, which must be a pointer", t, sf.Name))
		}
		if capN > 0 {
			if f.node.kind != nList && f.node.kind != nEntries {
				panic(fmt.Sprintf("canon: field %s.%s has a cap, which only a list or an Entries may have", t, sf.Name))
			}
			// A struct's node is shared by every field of its type, so the cap goes on a copy.
			capped := *f.node
			capped.max = capN
			f.node = &capped
		}
		if innerN > 0 {
			if f.node.elem == nil || (f.node.elem.kind != nList && f.node.elem.kind != nEntries) {
				panic(fmt.Sprintf("canon: field %s.%s has an inner cap, which needs elements that are lists or an Entries", t, sf.Name))
			}
			capped := *f.node
			inner := *capped.elem
			inner.max = innerN
			capped.elem = &inner
			f.node = &capped
		}
		n.fields = append(n.fields, f)
	}
	slices.SortFunc(n.fields, func(a, b field) int { return compareUTF16(a.name, b.name) })
	n.byName = make(map[string]int, len(n.fields))
	for i, f := range n.fields {
		if _, dup := n.byName[f.name]; dup {
			panic(fmt.Sprintf("canon: %s has 2 fields named %q", t, f.name))
		}
		n.byName[f.name] = i
	}
}

func scalarFields(n *node) bool {
	for _, f := range n.fields {
		switch f.node.kind {
		case nString, nBool, nInt, nUint, nDecimal:
		case nStruct, nList, nEntries:
			return false
		}
	}
	return true
}

// plainName reports whether s is written the same way in canonical JSON, inside quotes, as it is in Go: printable
// ASCII with no quote or backslash.
func plainName(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if c := s[i]; c < 0x20 || c >= 0x7f || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

// compareUTF16 orders 2 valid UTF-8 strings by their UTF-16 code units, as RFC 8785 sorts keys, without building
// either encoding. Code point order differs from it for a code point above U+FFFF against one from U+E000 to U+FFFF.
func compareUTF16(a, b string) int {
	for a != "" && b != "" {
		ra, sa := utf8.DecodeRuneInString(a)
		rb, sb := utf8.DecodeRuneInString(b)
		if ra != rb {
			// A rune above U+FFFF is 2 units, a high surrogate and then a low one. Two different runes that start with
			// the same unit differ in the low one, which is the order of the runes.
			if ua, ub := firstUnit(ra), firstUnit(rb); ua != ub {
				return cmp.Compare(ua, ub)
			}
			return cmp.Compare(ra, rb)
		}
		a, b = a[sa:], b[sb:]
	}
	return cmp.Compare(len(a), len(b))
}

func firstUnit(r rune) rune {
	if r >= 0x10000 {
		return 0xD800 + (r-0x10000)>>10
	}
	return r
}
