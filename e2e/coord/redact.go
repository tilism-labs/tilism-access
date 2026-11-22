package coord

import (
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
)

const (
	logCap    = 4 << 20
	logLines  = 40
	lineWidth = 512
)

// redactor removes the secrets that the starter made from every string that leaves the package. A secret is registered
// where it is made, before anything can print it.
type redactor struct {
	mu      sync.Mutex
	secrets []string
}

func newRedactor(secrets ...string) *redactor {
	r := &redactor{}
	r.add(secrets...)
	return r
}

// add registers secrets. An empty one is dropped, because replacing "" would put the marker between every character.
func (r *redactor) add(secrets ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range secrets {
		if s != "" {
			r.secrets = append(r.secrets, s)
		}
	}
}

// clean is s with every registered secret replaced by "[redacted]". The longest goes first, so that a secret that holds
// another, such as a DSN that holds its password, is removed whole.
func (r *redactor) clean(s string) string {
	r.mu.Lock()
	secrets := slices.Clone(r.secrets)
	r.mu.Unlock()
	slices.SortFunc(secrets, func(a, b string) int { return len(b) - len(a) })
	for _, secret := range secrets {
		s = strings.ReplaceAll(s, secret, "[redacted]")
	}
	return s
}

// scrub is err with its text cleaned. The result wraps err, so that errors.Is and errors.As still see the chain, which means
// that a caller must print the result and never what it unwraps.
func (r *redactor) scrub(err error) error { return &scrubbed{text: r.clean(err.Error()), err: err} }

type scrubbed struct {
	text string
	err  error
}

func (e *scrubbed) Error() string { return e.text }
func (e *scrubbed) Unwrap() error { return e.err }

// lastLines is the last n non-empty lines of s, each clipped to width bytes. The caller redacts s first, because a
// clip could cut a secret in 2 halves that no replacement would find.
func lastLines(s string, n, width int) string {
	lines := []string{}
	for line := range strings.SplitSeq(s, "\n") {
		if line = strings.TrimRight(line, "\r"); line != "" {
			lines = append(lines, clipTo(line, width))
		}
	}
	return strings.Join(lines[max(len(lines)-n, 0):], "\n")
}

func clip(s string) string { return clipTo(s, lineWidth) }

func clipTo(s string, width int) string {
	if len(s) <= width {
		return s
	}
	cut := s[:width]
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut + "..."
}
