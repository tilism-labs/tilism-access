package canon

import (
	"bytes"
	"fmt"
	"reflect"
	"strconv"
	"unicode/utf8"
)

// MaxSafeInt is the largest integer every RFC 8785 implementation writes back digit for digit, since JCS writes a
// number as an IEEE 754 double, which is exact only up to 2^53-1. Larger integers travel as decimal strings.
const MaxSafeInt = 1<<53 - 1

// maxNumberDigits is the digits of MaxSafeInt. A number token is cut off here, so a 4 MiB run of digits costs 17
// bytes of reading.
const maxNumberDigits = 16

// Decode reads raw into dst, a pointer to a struct, in one pass that accepts only the RFC 8785 form, so no separate
// canonical check can get out of step with the parse. A refusal wraps a sentinel of errors.go, never the raw bytes, and
// is a [FieldError] when found inside a field. It panics when dst is not a pointer to a struct the schema can compile.
func Decode(raw []byte, lim Limits, dst any) (charged int, err error) {
	charged, err = decodeCharged(raw, lim, dst)
	if err == nil {
		err = checkReencoding(raw, dst)
	}
	return charged, err
}

// DecodeChecked reads raw into a new T by [Decode] and runs validate on it. On any refusal it returns the zero T, so that
// a caller that drops the error holds nothing a rule refused.
func DecodeChecked[T any](raw []byte, lim Limits, validate func(T) error) (T, error) {
	var zero, doc T
	if _, err := Decode(raw, lim, &doc); err != nil {
		return zero, err
	}
	if err := validate(doc); err != nil {
		return zero, err
	}
	return doc, nil
}

// decodeStrict is Decode without the backup layer, so that a fuzz target can hold the decoder's own checks to the
// canonical form, which the backup would otherwise hide.
func decodeStrict(raw []byte, lim Limits, dst any) error {
	_, err := decodeCharged(raw, lim, dst)
	return err
}

func decodeCharged(raw []byte, lim Limits, dst any) (int, error) {
	rv := reflect.ValueOf(dst)
	if rv.Kind() != reflect.Pointer || rv.IsNil() || rv.Elem().Kind() != reflect.Struct {
		panic("canon: decode needs a pointer to a struct")
	}
	if len(raw) > lim.MaxBytes {
		return 0, Refuse(ErrLimit, "%d bytes, over the %d the object may have", len(raw), lim.MaxBytes)
	}
	n := compile(rv.Type().Elem())
	d := &decoder{data: raw, lim: lim}
	if err := d.charge(structBytes(n.size)); err != nil {
		return d.held, err
	}
	if err := d.value(n, rv.Elem()); err != nil {
		return d.held, err
	}
	if d.pos != len(raw) {
		return d.held, d.notCanonical("data after the document")
	}
	return d.held, nil
}

// checkReencoding is a backup behind the decoder's canonical-form checks: it encodes what was decoded and compares the
// bytes with the input. It cannot replace those checks, since it would not notice a spelling that the encoder shares.
func checkReencoding(raw []byte, v any) error {
	out, err := encodeUpTo(v, len(raw))
	if err != nil {
		return Refuse(ErrNotCanonical, "the decoded document cannot be encoded again: %v", err)
	}
	if i := firstDifference(raw, out); i >= 0 {
		return Refuse(ErrNotCanonical, "not the canonical encoding of what it says, from byte %d", i)
	}
	return nil
}

func firstDifference(a, b []byte) int {
	if bytes.Equal(a, b) {
		return -1
	}
	i := 0
	for i < len(a) && i < len(b) && a[i] == b[i] {
		i++
	}
	return i
}

type decoder struct {
	data   []byte
	pos    int
	lim    Limits
	depth  int
	values int
	held   int
	// scratch holds a string that had escapes, unescaped. It is reused, so a caller keeps the bytes it gets from str
	// only until the next call.
	scratch []byte
}

func (d *decoder) notCanonical(format string, args ...any) error {
	return Refuse(ErrNotCanonical, "%s at byte %d", fmt.Sprintf(format, args...), d.pos)
}

func (d *decoder) value(n *node, v reflect.Value) error {
	if d.values++; d.values > d.lim.MaxValues {
		return Refuse(ErrLimit, "more than %d values", d.lim.MaxValues)
	}
	if d.pos >= len(d.data) {
		return d.notCanonical("the document ends before a value")
	}
	c := d.data[d.pos]
	switch n.kind {
	case nString:
		if c != '"' {
			return d.mismatch(n, c)
		}
		s, err := d.str(d.lim.MaxString)
		if err != nil {
			return err
		}
		if err := d.charge(stringBytes(len(s))); err != nil {
			return err
		}
		v.SetString(string(s))
	case nBool:
		return d.boolean(n, c, v)
	case nInt:
		if c != '-' && !isDigit(c) {
			return d.mismatch(n, c)
		}
		i, err := d.integer()
		if err != nil {
			return err
		}
		v.SetInt(i)
	case nUint:
		if !isDigit(c) {
			return d.mismatch(n, c)
		}
		i, err := d.integer()
		if err != nil {
			return err
		}
		v.SetUint(uint64(i)) //nolint:gosec // integer returned a value that is not negative, since the first byte is a digit
	case nDecimal:
		if c != '"' {
			return d.mismatch(n, c)
		}
		return d.decimal(v)
	case nStruct:
		if c != '{' {
			return d.mismatch(n, c)
		}
		return d.object(n, v)
	case nList:
		if c != '[' {
			return d.mismatch(n, c)
		}
		return d.list(n, v)
	case nEntries:
		if c != '{' {
			return d.mismatch(n, c)
		}
		return d.entries(n, v)
	}
	return nil
}

// mismatch refuses a value that does not start the way the field's type does, having read only its first byte. A byte
// that starts no JSON value is a syntax refusal, and one that starts a value is the wrong type, null included.
func (d *decoder) mismatch(n *node, c byte) error {
	switch {
	case c == '"' || c == '{' || c == '[' || c == '-' || isDigit(c) || c == 't' || c == 'f':
		return Refuse(ErrFieldType, "expected %v at byte %d", n.kind, d.pos)
	case c == 'n':
		return Refuse(ErrFieldType, "null at byte %d, where %v is expected and no field uses null", d.pos, n.kind)
	}
	return d.notCanonical("%q, which starts no value", c)
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func (d *decoder) boolean(n *node, c byte, v reflect.Value) error {
	rest := d.data[d.pos:]
	switch {
	case c == 't' && bytes.HasPrefix(rest, []byte("true")):
		v.SetBool(true)
		d.pos += len("true")
	case c == 'f' && bytes.HasPrefix(rest, []byte("false")):
		v.SetBool(false)
		d.pos += len("false")
	case c == 't' || c == 'f':
		return d.notCanonical("a word that is not true or false")
	default:
		return d.mismatch(n, c)
	}
	return nil
}

// integer reads an integer within +-(2^53-1) in the one plain form RFC 8785 gives it. The byte after the digits has to
// be a delimiter, which refuses a fraction or an exponent.
func (d *decoder) integer() (int64, error) {
	start := d.pos
	i := start
	if d.data[i] == '-' {
		i++
	}
	digits := i
	for i < len(d.data) && isDigit(d.data[i]) {
		if i-digits >= maxNumberDigits {
			d.pos = i
			return 0, d.notCanonical("a number with more than %d digits, past +-(2^53-1)", maxNumberDigits)
		}
		i++
	}
	switch {
	case i == digits:
		d.pos = i
		return 0, d.notCanonical("a minus sign with no digits")
	case d.data[digits] == '0' && i-digits > 1:
		d.pos = digits
		return 0, d.notCanonical("a number with a leading zero")
	case d.data[digits] == '0' && digits > start:
		d.pos = start
		return 0, d.notCanonical("-0, which RFC 8785 writes as 0")
	}
	n, err := strconv.ParseInt(string(d.data[start:i]), 10, 64)
	if err != nil || n > MaxSafeInt || n < -MaxSafeInt {
		d.pos = start
		return 0, d.notCanonical("a number outside +-(2^53-1)")
	}
	d.pos = i
	return n, nil
}

// decimal reads a string that holds a uint64 in decimal, with no sign, no leading zero and no digits past 64 bits.
func (d *decoder) decimal(v reflect.Value) error {
	start := d.pos
	s, err := d.str(d.lim.MaxString)
	if err != nil {
		return err
	}
	if len(s) > 1 && s[0] == '0' {
		d.pos = start
		return d.notCanonical("a decimal string with a leading zero")
	}
	u, err := strconv.ParseUint(string(s), 10, 64)
	if err != nil {
		d.pos = start
		return d.notCanonical("a decimal string that is not a number from 0 to 2^64-1")
	}
	v.SetUint(u)
	return nil
}

// str reads the string at d.pos and returns its bytes, unescaped, valid UTF-8, at most limit as written. Only the
// escapes that RFC 8785 writes are accepted, and raw control characters and every byte sequence that is not UTF-8, a
// surrogate included, are refused.
func (d *decoder) str(limit int) ([]byte, error) {
	data := d.data
	start := d.pos + 1
	escaped := false
	runStart := start
	for i := start; i < len(data); {
		if i-start > limit {
			d.pos = i
			return nil, Refuse(ErrLimit, "a string or key of more than %d bytes at byte %d", limit, start-1)
		}
		c := data[i]
		switch {
		case c == '"':
			d.pos = i + 1
			if !escaped {
				return data[start:i], nil
			}
			d.scratch = append(d.scratch, data[runStart:i]...)
			return d.scratch, nil
		case c == '\\':
			if !escaped {
				escaped = true
				d.scratch = d.scratch[:0]
			}
			d.scratch = append(d.scratch, data[runStart:i]...)
			b, size, ok := unescape(data[i:])
			if !ok {
				d.pos = i
				return nil, d.notCanonical("an escape that RFC 8785 does not write")
			}
			d.scratch = append(d.scratch, b)
			i += size
			runStart = i
		case c < 0x20:
			d.pos = i
			return nil, d.notCanonical("a raw control character in a string")
		case c < utf8.RuneSelf:
			i++
		default:
			r, size := utf8.DecodeRune(data[i:])
			if r == utf8.RuneError && size == 1 {
				d.pos = i
				return nil, d.notCanonical("text that is not valid UTF-8")
			}
			i += size
		}
	}
	d.pos = len(data)
	return nil, d.notCanonical("a string that is not closed")
}

// unescape returns the byte that the escape at the start of s stands for and its length, or false for an escape that
// RFC 8785 does not write.
func unescape(s []byte) (b byte, size int, ok bool) {
	if len(s) < 2 {
		return 0, 0, false
	}
	switch s[1] {
	case '"', '\\':
		return s[1], 2, true
	case 'b':
		return '\b', 2, true
	case 't':
		return '\t', 2, true
	case 'n':
		return '\n', 2, true
	case 'f':
		return '\f', 2, true
	case 'r':
		return '\r', 2, true
	case 'u':
		if len(s) < 6 || s[2] != '0' || s[3] != '0' {
			return 0, 0, false
		}
		hi, lo := hexDigit(s[4]), hexDigit(s[5])
		if hi < 0 || lo < 0 {
			return 0, 0, false
		}
		c := hi<<4 | lo
		if c >= 0x20 || c == '\b' || c == '\t' || c == '\n' || c == '\f' || c == '\r' {
			return 0, 0, false
		}
		return byte(c), 6, true //nolint:gosec // c is below 0x20 here
	}
	return 0, 0, false
}

func hexDigit(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	}
	return -1
}

func (d *decoder) enter() error {
	if d.depth++; d.depth > d.lim.MaxDepth {
		return Refuse(ErrLimit, "nesting deeper than %d at byte %d", d.lim.MaxDepth, d.pos)
	}
	d.pos++
	return nil
}

func (d *decoder) leave() { d.depth--; d.pos++ }

// next moves past the comma after an entry and reports false, or past the end of the container and reports true. It
// refuses any other byte, so no whitespace and no trailing comma.
func (d *decoder) next(end byte) (done bool, err error) {
	if d.pos >= len(d.data) {
		return false, d.notCanonical("the document ends inside an object or array")
	}
	switch d.data[d.pos] {
	case end:
		d.leave()
		return true, nil
	case ',':
		d.pos++
		return false, nil
	}
	return false, d.notCanonical("%q where a comma or the end of the container belongs", d.data[d.pos])
}

// empty closes the container and reports true when it has no entries, so that a first entry is never read after a comma.
func (d *decoder) empty(end byte) bool {
	if d.pos < len(d.data) && d.data[d.pos] == end {
		d.leave()
		return true
	}
	return false
}

func (d *decoder) key() ([]byte, error) {
	if d.pos >= len(d.data) || d.data[d.pos] != '"' {
		return nil, d.notCanonical("an object key is expected")
	}
	k, err := d.str(d.lim.MaxKey)
	if err != nil {
		return nil, err
	}
	return k, nil
}

func (d *decoder) colon() error {
	if d.pos >= len(d.data) || d.data[d.pos] != ':' {
		return d.notCanonical("a colon is expected after a key")
	}
	d.pos++
	return nil
}

// object reads the object at d.pos into a struct. Keys must come in RFC 8785's order, so a key that is not after the
// last one is that key again or out of order, and no set of seen keys is kept.
func (d *decoder) object(n *node, v reflect.Value) error {
	if err := d.enter(); err != nil {
		return err
	}
	last := -1
	if !d.empty('}') {
		for {
			k, err := d.key()
			if err != nil {
				return err
			}
			if err := d.colon(); err != nil {
				return err
			}
			idx, ok := n.byName[string(k)]
			if !ok {
				return Refuse(ErrUnknownField, "%s at byte %d", Quote(k), d.pos)
			}
			switch {
			case idx == last:
				return Refuse(ErrDuplicateKey, "%s at byte %d", Quote(k), d.pos)
			case idx < last:
				return Refuse(ErrNotCanonical, "key %s after %q, out of UTF-16 order, at byte %d", Quote(k), n.fields[last].name, d.pos)
			}
			if err := missing(n, last+1, idx); err != nil {
				return err
			}
			last = idx
			if err := d.field(n.fields[idx], v.Field(n.fields[idx].index)); err != nil {
				return At(n.fields[idx].name, err)
			}
			if done, err := d.next('}'); err != nil || done {
				if err != nil {
					return err
				}
				break
			}
		}
	}
	return missing(n, last+1, len(n.fields))
}

// missing refuses a document that skips a required field in n.fields[from:to]. A key that went backwards has from past
// to and is refused as out of order, so the range must stay empty.
func missing(n *node, from, to int) error {
	if from > to {
		return nil
	}
	for _, f := range n.fields[from:to] {
		if !f.omitempty {
			return Refuse(ErrMissingField, "%q", f.name)
		}
	}
	return nil
}

// field reads the value of one field. An optional field that is present must not be empty, because the encoder
// leaves an empty one out, so a document that writes it is a second spelling of one without.
func (d *decoder) field(f field, v reflect.Value) error {
	at := d.pos
	if f.ptr {
		if err := d.charge(structBytes(f.node.size)); err != nil {
			return err
		}
		p := reflect.New(f.node.typ)
		if err := d.value(f.node, p.Elem()); err != nil {
			return err
		}
		v.Set(p)
		return nil
	}
	if err := d.value(f.node, v); err != nil {
		return err
	}
	if f.omitempty && readEmpty(f.node, v) {
		d.pos = at
		return d.notCanonical("the optional field %q written with its empty value", f.name)
	}
	return nil
}

// readEmpty is true when v holds the value that the encoder leaves out of an optional field. It is written from the
// schema's kinds and the encoder's isEmpty from reflect's, so that the re-encoding backup does not fall with this
// check.
func readEmpty(n *node, v reflect.Value) bool {
	switch n.kind {
	case nString:
		return v.Len() == 0
	case nList:
		return sliceOf(n, v).Len() == 0
	case nEntries:
		return entriesList(v).Len() == 0
	case nBool:
		return !v.Bool()
	case nInt:
		return v.Int() == 0
	case nUint, nDecimal:
		return v.Uint() == 0
	case nStruct:
		// An optional struct held by value holds only scalars, so it is empty when it is the zero value.
		return v.IsZero()
	}
	return false
}

func sliceOf(n *node, v reflect.Value) reflect.Value {
	if n.wrapped {
		return listSlice(v)
	}
	return v
}

func (d *decoder) capOf(n *node) int {
	if n.max > 0 {
		return min(n.max, d.lim.MaxEntries)
	}
	return d.lim.MaxEntries
}

// list reads an array into a slice, which is non-nil even when empty.
func (d *decoder) list(n *node, v reflect.Value) error {
	if err := d.enter(); err != nil {
		return err
	}
	v = sliceOf(n, v)
	if err := d.newSlice(v, v.Type()); err != nil {
		return err
	}
	if d.empty(']') {
		return nil
	}
	limit := d.capOf(n)
	for {
		i := v.Len()
		if i >= limit {
			return Refuse(ErrLimit, "an array with more than %d entries at byte %d", limit, d.pos)
		}
		if err := d.appendSlot(v, v.Type().Elem().Size()); err != nil {
			return err
		}
		if err := d.value(n.elem, v.Index(i)); err != nil {
			return At(PathIndex("", i), err)
		}
		if done, err := d.next(']'); err != nil || done {
			return err
		}
	}
}

func (d *decoder) entries(n *node, v reflect.Value) error {
	if err := d.enter(); err != nil {
		return err
	}
	list := entriesList(v)
	if err := d.newSlice(list, list.Type()); err != nil {
		return err
	}
	if d.empty('}') {
		return nil
	}
	prev := ""
	limit := d.capOf(n)
	for i := 0; ; i++ {
		if i >= limit {
			return Refuse(ErrLimit, "an object with more than %d entries at byte %d", limit, d.pos)
		}
		kb, err := d.key()
		if err != nil {
			return err
		}
		if err := d.colon(); err != nil {
			return err
		}
		if err := d.charge(stringBytes(len(kb))); err != nil {
			return err
		}
		name := string(kb)
		if i > 0 {
			switch c := compareUTF16(prev, name); {
			case c == 0:
				return Refuse(ErrDuplicateKey, "%s at byte %d", Quote(kb), d.pos)
			case c > 0:
				return Refuse(ErrNotCanonical, "key %s after %s, out of UTF-16 order, at byte %d", Quote(kb), Quote([]byte(prev)), d.pos)
			}
		}
		prev = name
		if err := d.appendSlot(list, list.Type().Elem().Size()); err != nil {
			return err
		}
		e := list.Index(i)
		e.Field(0).SetString(name)
		if err := d.value(n.elem, e.Field(1)); err != nil {
			return At(PathKey("", name), err)
		}
		if done, err := d.next('}'); err != nil || done {
			return err
		}
	}
}
