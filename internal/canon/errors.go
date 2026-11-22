package canon

import (
	"errors"
	"fmt"
	"strconv"
)

// Contract failures of the decoder, which callers test with errors.Is. Attacker text is quoted only through [Quote], so
// no refusal grows with the input.
var (
	// ErrNotCanonical is a document whose bytes are not the RFC 8785 canonical form of what they say, or not JSON at
	// all.
	ErrNotCanonical = errors.New("canon: not canonical JSON")
	ErrDuplicateKey = errors.New("canon: duplicate key")
	// ErrUnknownField is a key that no field of the object's type has, including a known name in another case.
	ErrUnknownField = errors.New("canon: unknown field")
	ErrMissingField = errors.New("canon: missing field")
	// ErrFieldType is a value of the wrong JSON type for its field, null included, which no field uses for "absent".
	ErrFieldType = errors.New("canon: wrong type for the field")
	ErrLimit     = errors.New("canon: over a limit")
)

type refusal struct {
	sentinel error
	detail   string
}

func (r *refusal) Error() string { return r.sentinel.Error() + ": " + r.detail }
func (r *refusal) Unwrap() error { return r.sentinel }

// Refuse returns an error that wraps sentinel and whose message adds the detail that format and args make. A caller
// quotes any attacker text in the detail through [Quote].
func Refuse(sentinel error, format string, args ...any) error {
	return &refusal{sentinel: sentinel, detail: fmt.Sprintf(format, args...)}
}

// FieldError is a refusal about one field of a document with the path of that field, such as "grants[2].scope.agents[0]", and
// wraps the refusal so errors.Is finds the sentinel. A key of an [Entries] in the path is quoted through [Quote], so attacker
// text stays clipped.
type FieldError struct {
	Path string
	Err  error
}

func (e *FieldError) Error() string { return e.Path + ": " + e.Err.Error() }
func (e *FieldError) Unwrap() error { return e.Err }

// At returns err as an error about the field at path, putting the path of an err that is already a FieldError after
// this one. An empty path returns err unchanged.
func At(path string, err error) error {
	if fe, ok := err.(*FieldError); ok { //nolint:errorlint // only a FieldError that is the error itself is a path to extend, and 1 inside another error keeps its own
		return &FieldError{Path: joinPath(path, fe.Path), Err: fe.Err}
	}
	if path == "" {
		return err
	}
	return &FieldError{Path: path, Err: err}
}

func PathField(path, name string) string { return joinPath(path, name) }

func PathIndex(path string, i int) string { return path + "[" + strconv.Itoa(i) + "]" }

func PathKey(path, key string) string { return path + "[" + Quote([]byte(key)) + "]" }

func joinPath(head, rest string) string {
	switch {
	case head == "":
		return rest
	case rest == "" || rest[0] == '[':
		return head + rest
	}
	return head + "." + rest
}

// maxQuoted is how many bytes of attacker text a message carries.
const maxQuoted = 32

// Quote returns b as a Go-quoted string, clipped to maxQuoted bytes with the full length noted. Some refusals come
// before any signature is trusted and apply journals them, so a message that grew with the input would let one file put
// megabytes there.
func Quote(b []byte) string { return QuoteUpTo(b, maxQuoted) }

// QuoteUpTo is [Quote] with the caller's cap, for text that the owner needs to read in full. A negative limit is a
// programmer error that panics.
func QuoteUpTo(b []byte, limit int) string {
	if len(b) <= limit {
		return strconv.Quote(string(b))
	}
	return strconv.Quote(string(b[:limit])) + "... (" + strconv.Itoa(len(b)) + " bytes)"
}
