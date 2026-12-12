// Package testvectors holds the corpus every implementation tests against: signed inputs with the verdict tlmaccess reaches
// on each, and the verdict that ssh-keygen -Y verify reached on each pinned OpenSSH version. The corpus is embedded, so a
// test that loads it needs no path, no container and no network.
package testvectors

import (
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strings"

	"github.com/tilism-labs/tlmaccess/internal/canon"
)

// The private halves of keys/ are not embedded; a test never needs one.
//
//go:embed README.md keys/*.pub sshsig bundle policydoc strings signer recoverykey pairing push auditlog hostcert hostjoin closure revocation hostedca
var corpus embed.FS

// Entry is 1 case of a manifest. Its fields are in the order RFC 8785 writes them.
type Entry struct {
	// Files maps a role (pub, msg, sig, doc, cert, key, keys, row-1 and on, sig-1 and on, pin, the run of the hostjoin
	// and hostedca families, and the names of the values that a hostjoin case changes) to a path relative to the family
	// directory.
	Files canon.Entries[string] `bundle:"files"`
	// Hashes is the hash of each row of an accepted auditlog run, in order, or of the binding of an accepted hostedca
	// case, as 64 lower-case hex digits.
	Hashes canon.List[string] `bundle:"hashes,omitempty"`
	// ID is unique in the family.
	ID        string `bundle:"id"`
	Namespace string `bundle:"namespace,omitempty"`
	// OpenSSH maps a version, as ssh -V prints its first field, to accept or refuse: what ssh-keygen -Y verify on that
	// version answered.
	OpenSSH canon.Entries[string] `bundle:"openssh,omitempty"`
	// Passphrase is the passphrase of an encrypted key file, which only the recoverykey family has. It is test data.
	Passphrase string `bundle:"passphrase,omitempty"`
	// PublicKey is the key line, without a comment, that a reader must get from a key file that it accepts. Only the
	// accept cases of the recoverykey family have it.
	PublicKey string `bundle:"public_key,omitempty"`
	// Reason is the name of the Go sentinel error that tlmaccess refuses with, without its Err prefix. It is set only for
	// a refusal.
	Reason string `bundle:"reason,omitempty"`
	// Source is ssh-keygen when a version of it made the case, and authored when the generator built the bytes.
	Source string `bundle:"source"`
	// Want is accept or refuse: tlmaccess's verdict, which is stricter than OpenSSH's in a few places.
	Want string `bundle:"want"`
}

type manifestOf[E any] struct {
	Cases canon.List[E] `bundle:"cases"`
}

type Manifest = manifestOf[Entry]

type caseEntry interface {
	caseID() string
	caseFiles() canon.Entries[string]
	check() error
}

func (e Entry) caseID() string                   { return e.ID }
func (e Entry) caseFiles() canon.Entries[string] { return e.Files }

func (Entry) check() error { return nil }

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
// canonical or has a field the schema does not, when 2 cases share an id ([ErrDuplicateID]), and when a case names a file
// that is not there.
func Load(family string) ([]Case, error) { return LoadFS(corpus, family) }

// IDs returns the ids of the cases of family from the embedded corpus, in manifest order, through the family's own
// loader. It fails as that loader does.
func IDs(family string) ([]string, error) {
	switch family {
	case "signer":
		return idsOf(LoadSigner())
	case "pairing":
		return idsOf(LoadPairing())
	case "push":
		return idsOf(LoadPush())
	case RevocationFamily:
		return idsOf(LoadRevocation())
	}
	return idsOf(Load(family))
}

func idsOf[C interface{ caseID() string }](cases []C, err error) ([]string, error) {
	if err != nil {
		return nil, err
	}
	ids := make([]string, len(cases))
	for i, c := range cases {
		ids[i] = c.caseID()
	}
	return ids, nil
}

// LoadFS is Load over any file system whose root holds the families.
func LoadFS(fsys fs.FS, family string) ([]Case, error) {
	read, err := readFamily[Entry](fsys, family)
	if err != nil {
		return nil, err
	}
	cases := make([]Case, len(read))
	for i, r := range read {
		cases[i] = Case{Entry: r.entry, files: r.files}
	}
	return cases, nil
}

type filed[E any] struct {
	entry E
	files map[string][]byte
}

var ErrDuplicateID = errors.New("testvectors: 2 cases of a family share an id")

// readFamily decodes the manifest of family as cases of E, holds each to its check and to an id that no earlier case
// has, and reads the files that each names, in manifest order.
func readFamily[E caseEntry](fsys fs.FS, family string) ([]filed[E], error) {
	raw, err := fs.ReadFile(fsys, path.Join(family, "manifest.json"))
	if err != nil {
		return nil, fmt.Errorf("testvectors: %w", err)
	}
	var m manifestOf[E]
	if _, err := canon.Decode(raw, limits, &m); err != nil {
		return nil, fmt.Errorf("testvectors: %s manifest: %w", family, err)
	}
	out := make([]filed[E], 0, m.Cases.Len())
	seen := make(map[string]bool, m.Cases.Len())
	for _, e := range m.Cases.All() {
		if err := e.check(); err != nil {
			return nil, fmt.Errorf("testvectors: %s case %q: %w", family, e.caseID(), err)
		}
		if seen[e.caseID()] {
			return nil, fmt.Errorf("%w: %s case %q", ErrDuplicateID, family, e.caseID())
		}
		seen[e.caseID()] = true
		files := make(map[string][]byte, e.caseFiles().Len())
		for f := range e.caseFiles().All() {
			// An escaping path is not a valid fs path once cleaned, so the file system refuses it.
			b, err := fs.ReadFile(fsys, path.Join(family, f.Value))
			if err != nil {
				return nil, fmt.Errorf("testvectors: %s case %q, file %q: %w", family, e.caseID(), f.Name, err)
			}
			files[f.Name] = b
		}
		out = append(out, filed[E]{entry: e, files: files})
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
