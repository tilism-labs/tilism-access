// Package testvectors holds the corpus every implementation tests against: signed inputs with the verdict tilism
// reaches on each, and the verdict that ssh-keygen -Y verify reached on each pinned OpenSSH version. The corpus is
// embedded, so a test that loads it needs no path, no container and no network.
package testvectors

import (
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strings"
	"unicode"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

// The private halves of keys/ are not embedded; a test never needs one.
//
//go:embed README.md keys/*.pub sshsig bundle policydoc strings
var corpus embed.FS

// Entry is 1 case of a manifest. Its fields are in the order RFC 8785 writes them.
type Entry struct {
	// Files maps a role (pub, msg, sig, doc, cert) to a path relative to the family directory.
	Files canon.Entries[string] `bundle:"files"`
	// ID is unique in the family.
	ID        string `bundle:"id"`
	Namespace string `bundle:"namespace,omitempty"`
	// OpenSSH maps a version, as ssh -V prints its first field, to accept or refuse: what ssh-keygen -Y verify on that
	// version answered.
	OpenSSH canon.Entries[string] `bundle:"openssh,omitempty"`
	// Reason is the name of the Go sentinel error that tilism refuses with, without its Err prefix. It is set only for
	// a refusal.
	Reason string `bundle:"reason,omitempty"`
	// Source is ssh-keygen when a version of it made the case, and authored when the generator built the bytes.
	Source string `bundle:"source"`
	// Want is accept or refuse: tilism's verdict, which is stricter than OpenSSH's in a few places.
	Want string `bundle:"want"`
}

type Manifest struct {
	Cases canon.List[Entry] `bundle:"cases"`
}

const (
	Accept = "accept"
	Refuse = "refuse"
)

const (
	SourceSSHKeygen = "ssh-keygen"
	SourceAuthored  = "authored"
)

// limits bound a manifest so that a damaged one cannot make a test allocate without end.
var limits = canon.Limits{MaxBytes: 4 << 20, MaxDepth: 8, MaxKey: 64, MaxString: 1 << 10, MaxEntries: 4096, MaxValues: 512_000, MaxHeld: 32 << 20}

type Case struct {
	Entry
	files map[string][]byte
}

// File returns the bytes of the file the case names for role, or nil when it names none.
func (c Case) File(role string) []byte { return c.files[role] }

// Load returns the cases of a family from the embedded corpus, in manifest order. It fails when the manifest is not
// canonical or has a field the schema does not, and when a case names a file that is not there.
func Load(family string) ([]Case, error) { return LoadFS(corpus, family) }

// LoadFS is Load over any file system whose root holds the families.
func LoadFS(fsys fs.FS, family string) ([]Case, error) {
	raw, err := fs.ReadFile(fsys, path.Join(family, "manifest.json"))
	if err != nil {
		return nil, fmt.Errorf("testvectors: %w", err)
	}
	var m Manifest
	if _, err := canon.Decode(raw, limits, &m); err != nil {
		return nil, fmt.Errorf("testvectors: %s manifest: %w", family, err)
	}
	cases := make([]Case, 0, m.Cases.Len())
	for _, e := range m.Cases.All() {
		c := Case{Entry: e, files: make(map[string][]byte, e.Files.Len())}
		for f := range e.Files.All() {
			// An escaping path is not a valid fs path once cleaned, so the file system refuses it.
			b, err := fs.ReadFile(fsys, path.Join(family, f.Value))
			if err != nil {
				return nil, fmt.Errorf("testvectors: %s case %q, file %q: %w", family, e.ID, f.Name, err)
			}
			c.files[f.Name] = b
		}
		cases = append(cases, c)
	}
	return cases, nil
}

// The only placeholders that a text of the strings manifest may hold. A text with any other brace is refused by
// [Strings].
const (
	PlaceholderUntil = "{until}"
	PlaceholderHost  = "{host}"
)

var (
	ErrDuplicateID = errors.New("testvectors: a strings manifest id is used twice")
	ErrPlaceholder = errors.New("testvectors: a strings manifest text has a placeholder that is not one of the 2")
	ErrText        = errors.New("testvectors: a strings manifest id or text is empty or has a character that is not printable")
)

var stringsLimits = canon.Limits{MaxBytes: 64 << 10, MaxDepth: 4, MaxKey: 16, MaxString: 512, MaxEntries: 64, MaxValues: 512, MaxHeld: 1 << 20}

func printable(s string) bool {
	return s != "" && strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}

// Text is 1 user-facing string of the strings manifest. Its fields are in the order RFC 8785 writes them.
type Text struct {
	ID   string `bundle:"id"`
	Text string `bundle:"text"`
}

type stringsManifest struct {
	Strings canon.List[Text] `bundle:"strings"`
}

// Strings returns, by id, the texts of the embedded corpus that a client shows a person. It fails on a manifest that is
// not canonical or has a field the schema does not, a reused id ([ErrDuplicateID]), an empty or unprintable id or text
// ([ErrText]), a brace beyond the 2 placeholders ([ErrPlaceholder]), or a text over [stringsLimits].
func Strings() (map[string]string, error) { return stringsFS(corpus) }

func stringsFS(fsys fs.FS) (map[string]string, error) {
	raw, err := fs.ReadFile(fsys, "strings/manifest.json")
	if err != nil {
		return nil, fmt.Errorf("testvectors: %w", err)
	}
	var m stringsManifest
	if _, err := canon.Decode(raw, stringsLimits, &m); err != nil {
		return nil, fmt.Errorf("testvectors: strings manifest: %w", err)
	}
	bare := strings.NewReplacer(PlaceholderUntil, "", PlaceholderHost, "")
	out := make(map[string]string, m.Strings.Len())
	for _, s := range m.Strings.All() {
		if !printable(s.ID) || !printable(s.Text) {
			return nil, fmt.Errorf("%w: %q", ErrText, s.ID)
		}
		if _, seen := out[s.ID]; seen {
			return nil, fmt.Errorf("%w: %q", ErrDuplicateID, s.ID)
		}
		if strings.ContainsAny(bare.Replace(s.Text), "{}") {
			return nil, fmt.Errorf("%w: %q", ErrPlaceholder, s.ID)
		}
		out[s.ID] = s.Text
	}
	return out, nil
}

type Version struct {
	// ID is what ssh -V prints as its first field, such as OpenSSH_10.0p2.
	ID      string
	Service string
	// HashAlg is whether ssh-keygen -Y sign takes -O hashalg, so whether it can sign with sha256 as well as sha512.
	HashAlg bool
}

// OpenSSHID returns the version id in what ssh -V printed: the first field of a line that starts with OpenSSH_, with a
// trailing comma removed. The text may hold other lines, and ok is false when no line has the form
// OpenSSH_<major>.<minor>p<patch>.
func OpenSSHID(text string) (id string, ok bool) {
	for line := range strings.SplitSeq(text, "\n") {
		if !strings.HasPrefix(line, "OpenSSH_") {
			continue
		}
		field, _, _ := strings.Cut(strings.TrimSpace(line), " ")
		field = strings.TrimSuffix(field, ",")
		if versionID.MatchString(field) {
			return field, true
		}
	}
	return "", false
}

var versionID = regexp.MustCompile(`^OpenSSH_[0-9]+\.[0-9]+p[0-9]+$`)

// Versions returns the OpenSSH versions of the corpus, in the order of the table in README.md.
func Versions() ([]Version, error) {
	readme, err := corpus.ReadFile("README.md")
	if err != nil {
		return nil, fmt.Errorf("testvectors: %w", err)
	}
	return ParseVersions(readme)
}

// ParseVersions reads the version table out of README text. A row's cells are the version id, the compose service, the
// image, the package and whether ssh-keygen takes -O hashalg (yes or no).
func ParseVersions(readme []byte) ([]Version, error) {
	var out []Version
	seen := map[string]bool{}
	for line := range strings.SplitSeq(string(readme), "\n") {
		if !strings.HasPrefix(line, "| OpenSSH_") {
			continue
		}
		cells := strings.Split(strings.Trim(strings.TrimSpace(line), "|"), "|")
		if len(cells) != 5 {
			return nil, fmt.Errorf("testvectors: README row %q has %d cells, want 5", line, len(cells))
		}
		v := Version{ID: strings.TrimSpace(cells[0]), Service: strings.TrimSpace(cells[1])}
		switch strings.TrimSpace(cells[4]) {
		case "yes":
			v.HashAlg = true
		case "no":
		default:
			return nil, fmt.Errorf("testvectors: README row for %s says %q for -O hashalg, want yes or no", v.ID, strings.TrimSpace(cells[4]))
		}
		if seen[v.ID] {
			return nil, fmt.Errorf("testvectors: README lists %s twice", v.ID)
		}
		seen[v.ID] = true
		out = append(out, v)
	}
	if len(out) == 0 {
		return nil, errors.New("testvectors: README lists no OpenSSH version")
	}
	return out, nil
}
