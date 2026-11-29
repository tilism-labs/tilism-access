package canon

import (
	"fmt"
	"reflect"
	"strconv"
	"unicode/utf8"
)

// Encode writes v, a struct or a pointer to one, as RFC 8785 canonical JSON, and a value with no canonical form is an
// ErrNotCanonical. It reads the same schema as the decoder, so a decoded document encodes to the bytes it was decoded
// from.
func Encode(v any) ([]byte, error) { return encodeUpTo(v, 0) }

// encodeUpTo is Encode for a caller that expects at most limit bytes, 0 for no limit. An encoding that grows past it is
// refused at the next value, so checking a document's encoding costs at most about twice its size.
func encodeUpTo(v any, limit int) ([]byte, error) {
	rv := reflect.ValueOf(v)
	for rv.Kind() == reflect.Pointer && !rv.IsNil() {
		rv = rv.Elem()
	}
	if rv.Kind() != reflect.Struct {
		panic("canon: encode needs a struct or a pointer to one")
	}
	if !rv.CanAddr() {
		cp := reflect.New(rv.Type()).Elem()
		cp.Set(rv)
		rv = cp
	}
	e := &encoder{limit: limit}
	if limit > 0 {
		e.buf = make([]byte, 0, limit)
	}
	if err := e.value(compile(rv.Type()), rv); err != nil {
		return nil, err
	}
	return e.buf, nil
}

type encoder struct {
	buf   []byte
	limit int
}

// WrittenLen is the size of s as canonical JSON writes it, with its escapes counted and its 2 quotes not, which is how
// a string counts against MaxString. It refuses a string that is not valid UTF-8 with [ErrNotCanonical].
func WrittenLen(s string) (int, error) {
	var e encoder
	if err := e.str(s); err != nil {
		return 0, err
	}
	return len(e.buf) - 2, nil
}

func (e *encoder) value(n *node, v reflect.Value) error {
	if e.limit > 0 && len(e.buf) > e.limit {
		return Refuse(ErrNotCanonical, "the encoding is longer than the input")
	}
	switch n.kind {
	case nString:
		return e.str(v.String())
	case nBool:
		e.buf = strconv.AppendBool(e.buf, v.Bool())
	case nInt:
		i := v.Int()
		if i > MaxSafeInt || i < -MaxSafeInt {
			return Refuse(ErrNotCanonical, "the number %d is outside +-(2^53-1) and needs a decimal string", i)
		}
		e.buf = strconv.AppendInt(e.buf, i, 10)
	case nUint:
		u := v.Uint()
		if u > MaxSafeInt {
			return Refuse(ErrNotCanonical, "the number %d is outside +-(2^53-1) and needs a decimal string", u)
		}
		e.buf = strconv.AppendUint(e.buf, u, 10)
	case nDecimal:
		e.buf = append(e.buf, '"')
		e.buf = strconv.AppendUint(e.buf, v.Uint(), 10)
		e.buf = append(e.buf, '"')
	case nStruct:
		return e.object(n, v)
	case nList:
		v = sliceOf(n, v)
		e.buf = append(e.buf, '[')
		for i := range v.Len() {
			if i > 0 {
				e.buf = append(e.buf, ',')
			}
			if err := e.value(n.elem, v.Index(i)); err != nil {
				return err
			}
		}
		e.buf = append(e.buf, ']')
	case nEntries:
		return e.entries(n, v)
	}
	return nil
}

// isEmpty is true for the values that the encoder leaves out of an optional field. The decoder has its own version of
// this rule, so that each layer of the canonical check stands without the other.
func isEmpty(n *node, v reflect.Value) bool {
	if n.kind == nEntries {
		return entriesList(v).Len() == 0
	}
	if n.kind == nList {
		return sliceOf(n, v).Len() == 0
	}
	return v.IsZero()
}

func (e *encoder) object(n *node, v reflect.Value) error {
	e.buf = append(e.buf, '{')
	first := true
	for _, f := range n.fields {
		fv := v.Field(f.index)
		if f.ptr {
			if fv.IsNil() {
				continue
			}
			fv = fv.Elem()
		} else if f.omitempty && isEmpty(f.node, fv) {
			continue
		}
		if !first {
			e.buf = append(e.buf, ',')
		}
		first = false
		e.buf = append(e.buf, '"')
		e.buf = append(e.buf, f.name...)
		e.buf = append(e.buf, '"', ':')
		if err := e.value(f.node, fv); err != nil {
			return fmt.Errorf("field %q: %w", f.name, err)
		}
	}
	e.buf = append(e.buf, '}')
	return nil
}

// entries writes the entries of an object as they are held and refuses an order that is not strictly increasing. That
// check does not depend on the decoder's, so the backup layer still refuses a decoder that lets a key out of order
// through.
func (e *encoder) entries(n *node, v reflect.Value) error {
	list := entriesList(v)
	e.buf = append(e.buf, '{')
	for i := range list.Len() {
		name := list.Index(i).Field(0).String()
		if i > 0 {
			switch c := compareUTF16(list.Index(i-1).Field(0).String(), name); {
			case c == 0:
				return Refuse(ErrDuplicateKey, "the name %s twice in an object", Quote([]byte(name)))
			case c > 0:
				return Refuse(ErrNotCanonical, "the name %s is out of order in an object", Quote([]byte(name)))
			}
			e.buf = append(e.buf, ',')
		}
		if err := e.str(name); err != nil {
			return err
		}
		e.buf = append(e.buf, ':')
		if err := e.value(n.elem, list.Index(i).Field(1)); err != nil {
			return err
		}
	}
	e.buf = append(e.buf, '}')
	return nil
}

func (e *encoder) str(s string) error {
	if !utf8.ValidString(s) {
		return Refuse(ErrNotCanonical, "a string that is not valid UTF-8")
	}
	const hex = "0123456789abcdef"
	e.buf = append(e.buf, '"')
	for i := range len(s) {
		switch c := s[i]; {
		case c == '"' || c == '\\':
			e.buf = append(e.buf, '\\', c)
		case c == '\b':
			e.buf = append(e.buf, '\\', 'b')
		case c == '\t':
			e.buf = append(e.buf, '\\', 't')
		case c == '\n':
			e.buf = append(e.buf, '\\', 'n')
		case c == '\f':
			e.buf = append(e.buf, '\\', 'f')
		case c == '\r':
			e.buf = append(e.buf, '\\', 'r')
		case c < 0x20:
			e.buf = append(e.buf, '\\', 'u', '0', '0', hex[c>>4], hex[c&0xf])
		default:
			e.buf = append(e.buf, c)
		}
	}
	e.buf = append(e.buf, '"')
	return nil
}
