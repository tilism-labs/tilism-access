package testvectors

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

var ErrPushCase = errors.New("testvectors: a push case breaks a rule of its family")

const rolePush = "push"

const maxPushLines = 16

const (
	KindGrants     = "grants"
	KindRevocation = "revocation"
)

var PushRefusals = []string{"Size", "Empty", "NoFinalLF", "Lines"}

// PushUnread are the reasons that a line is not read, 1 for each envelope rule that a case holds. Canonical is any break
// of canonical form, such as a line with no envelope.
var PushUnread = []string{"Canonical", "Kind", "Version", "Build", "Cap", "Base64"}

// PushLine is what a host makes of 1 line of a push: it reads the line, with its kind and the SHA-256 of its object, or it
// does not, with a reason. Its fields are in the order RFC 8785 writes them.
type PushLine struct {
	// Hash is the SHA-256 of the line's object, as `sha256:` and 64 lower-case hex digits. It is set exactly on a line that
	// is read.
	Hash string `bundle:"hash,omitempty"`
	// Kind is grants or revocation, set exactly on a line that is read.
	Kind string `bundle:"kind,omitempty"`
	// Reason is one of [PushUnread], set exactly on a line that is not read.
	Reason string `bundle:"reason,omitempty"`
}

// PushEntry is 1 case of the push family. Its fields are in the order RFC 8785 writes them.
type PushEntry struct {
	// Files maps push to the path of the push, relative to the family directory.
	Files canon.Entries[string] `bundle:"files"`
	// ID is <want>-<what>, so that a copied case with a stale verdict fails.
	ID string `bundle:"id"`
	// Lines is what a host makes of each line, in order. It is set exactly on an accept, which has 1 entry for each line
	// of the push.
	Lines canon.List[PushLine] `bundle:"lines,omitempty"`
	// Reason is one of [PushRefusals], set exactly on a refusal.
	Reason string `bundle:"reason,omitempty"`
	// Want is accept when the push passes the framing checks, whatever becomes of its lines, and refuse when it is refused
	// whole.
	Want string `bundle:"want"`
}

type PushManifest = manifestOf[PushEntry]

func (e PushEntry) caseID() string                   { return e.ID }
func (e PushEntry) caseFiles() canon.Entries[string] { return e.Files }

type PushCase struct {
	PushEntry
	raw []byte
}

func (c PushCase) Raw() []byte { return c.raw }

// LoadPush returns the cases of the push family from the embedded corpus, in manifest order. It fails as [Load] does, and
// with [ErrPushCase] when a case breaks a rule of the family.
func LoadPush() ([]PushCase, error) { return LoadPushFS(corpus) }

// LoadPushFS is [LoadPush] over any file system whose root holds the families.
func LoadPushFS(fsys fs.FS) ([]PushCase, error) {
	read, err := readFamily[PushEntry](fsys, "push")
	if err != nil {
		return nil, err
	}
	cases := make([]PushCase, 0, len(read))
	for _, r := range read {
		raw := r.files[rolePush]
		if n := bytes.Count(raw, []byte{'\n'}); r.entry.Want == Accept && n != r.entry.Lines.Len() {
			return nil, fmt.Errorf("%w: case %q has %d line ends and %d entries for its lines", ErrPushCase, r.entry.ID, n, r.entry.Lines.Len())
		}
		cases = append(cases, PushCase{PushEntry: r.entry, raw: raw})
	}
	return cases, nil
}

func (e PushEntry) check() error {
	if e.Want != Accept && e.Want != Refuse {
		return fmt.Errorf("%w: want is %q, which is not accept or refuse", ErrPushCase, e.Want)
	}
	if what, ok := strings.CutPrefix(e.ID, e.Want+"-"); !ok || !caseWords.MatchString(what) {
		return fmt.Errorf("%w: the id is not %s- and lower-case words joined by -", ErrPushCase, e.Want)
	}
	if path, ok := e.Files.Get(rolePush); !ok || e.Files.Len() != 1 || path == "" {
		return fmt.Errorf("%w: a case has exactly 1 file, of the role %s", ErrPushCase, rolePush)
	}
	if e.Want == Refuse {
		if !slices.Contains(PushRefusals, e.Reason) || e.Lines.Len() != 0 {
			return fmt.Errorf("%w: a refusal has 1 of the reasons %v and no lines, and this has %q and %d lines", ErrPushCase, PushRefusals, e.Reason, e.Lines.Len())
		}
		return nil
	}
	if e.Reason != "" || e.Lines.Len() < 1 || e.Lines.Len() > maxPushLines {
		return fmt.Errorf("%w: an accept has no reason and 1 to %d lines, and this has %q and %d lines", ErrPushCase, maxPushLines, e.Reason, e.Lines.Len())
	}
	for i, l := range e.Lines.All() {
		if err := l.check(); err != nil {
			return fmt.Errorf("%w: line %d: %w", ErrPushCase, i+1, err)
		}
	}
	return nil
}

func (l PushLine) check() error {
	if l.Reason == "" {
		if (l.Kind != KindGrants && l.Kind != KindRevocation) || !sha256Hash.MatchString(l.Hash) {
			return fmt.Errorf("a line that is read has the kind grants or revocation and a sha256 hash, and this has %q and %q", l.Kind, l.Hash)
		}
		return nil
	}
	if l.Kind != "" || l.Hash != "" || !slices.Contains(PushUnread, l.Reason) {
		return fmt.Errorf("a line that is not read has 1 of the reasons %v and no kind or hash, and this has %q, %q and %q", PushUnread, l.Reason, l.Kind, l.Hash)
	}
	return nil
}
