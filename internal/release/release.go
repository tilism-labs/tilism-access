// Package release checks a release directory against the keys it is given: the signature on its SHA256SUMS, then every
// file the signed list names, with nothing in the directory left out of the list. The calling binary pins the keys, so a
// release can never vouch for itself.
package release

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const (
	Namespace = "tlmaccess-release"
	SumsName  = "SHA256SUMS"
	SigName   = "SHA256SUMS.sig"
	// PubName is the key file that a release may carry for install.sh. It is neither listed nor opened by [Verify].
	PubName = "release.pub"

	maxSums = 64 << 10
	maxSig  = 8 << 10
	maxPub  = 8 << 10
	MaxFile = 256 << 20

	// shownStrays is how many unlisted entries a refusal names, so that a directory of junk cannot grow the message.
	shownStrays = 3
)

var (
	ErrNoReleaseKey   = errors.New("release: no release key")
	ErrReleaseKeyType = errors.New("release: a release key must be " + names.ReleaseKey.Wanted())
	// ErrRelease is a directory that is not the release its list signs. A bad signature is not this error: it wraps the
	// verifier's own.
	ErrRelease = errors.New("release: not the signed release")
)

type Target struct{ GOOS, GOARCH string }

func (t Target) String() string { return t.GOOS + "-" + t.GOARCH }

var targets = []Target{{"linux", "amd64"}, {"linux", "arm64"}, {"freebsd", "amd64"}}

func Targets() []Target { return slices.Clone(targets) }

type File struct{ Name, SHA256 string }

// Release is a directory that [Verify] accepted: its target and its files, which are every entry of the signed list,
// sorted by name. SHA256SUMS, SHA256SUMS.sig and release.pub are not among them.
type Release struct {
	Target Target
	Files  []File
}

// Keys parses key text, in authorized_keys form with blank and `#` lines allowed, into the keys a release is checked
// against. Text with no key is [ErrNoReleaseKey], a line that is more than a key is refused by [sshsig.ParseKeys], and a
// key of a type that is not a release key's ([names.ReleaseKey]) is [ErrReleaseKeyType].
func Keys(pub string) ([]ssh.PublicKey, error) {
	var lines []string
	for line := range strings.SplitSeq(pub, "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}
	if len(lines) == 0 {
		return nil, ErrNoReleaseKey
	}
	keys, err := sshsig.ParseKeys(lines)
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		if !names.ReleaseKey.Allows(k) {
			return nil, fmt.Errorf("%w: it is a %s key", ErrReleaseKeyType, k.Type())
		}
	}
	return keys, nil
}

// Verify checks that dir is the release for target t that 1 of keys signed, and no byte of SHA256SUMS is read before a
// trusted key has signed it. dir must be in [filepath.Clean] form, and entry is the caller's check of each entry,
// returning why it is not acceptable or "" (nil accepts all). Every refusal wraps [ErrRelease] and quotes names through
// [canon.Quote].
func Verify(ctx context.Context, v sigdoc.Verifier, keys []ssh.PublicKey, dir string, t Target, entry func(fs.FileInfo) string) (Release, error) {
	if !slices.Contains(targets, t) {
		return Release{}, canon.Refuse(ErrRelease, "%s is not a platform of the host", canon.Quote([]byte(t.String())))
	}
	if dir != filepath.Clean(dir) {
		return Release{}, canon.Refuse(ErrRelease, "the directory %s is not in clean path form", canon.Quote([]byte(dir)))
	}
	d := site{dir: dir, entry: entry}
	root, err := d.openDir()
	if err != nil {
		return Release{}, err
	}
	defer func() { _ = root.Close() }()
	sums, err := d.read(SumsName, maxSums)
	if err != nil {
		return Release{}, err
	}
	sig, err := d.read(SigName, maxSig)
	if err != nil {
		return Release{}, err
	}
	if len(sig) > maxSig {
		return Release{}, canon.Refuse(canon.ErrLimit, "%s is over %d bytes", SigName, maxSig)
	}
	kind := sigdoc.Kind{Package: "release", Namespace: Namespace, MaxBytes: maxSums}
	files, _, err := sigdoc.Verify(ctx, v, keys, 1, kind, sums, [][]byte{sig}, decodeSums)
	if err != nil {
		return Release{}, err
	}
	if err := checkTarget(files, t); err != nil {
		return Release{}, err
	}
	if err := checkStrays(root, files); err != nil {
		return Release{}, err
	}
	if err := d.checkPub(); err != nil {
		return Release{}, err
	}
	for _, f := range files {
		if err := ctx.Err(); err != nil {
			return Release{}, err
		}
		got, err := d.sum(f.Name)
		if err != nil {
			return Release{}, err
		}
		if got != f.SHA256 {
			return Release{}, canon.Refuse(ErrRelease, "%s has SHA-256 %s, and %s lists %s", canon.Quote([]byte(f.Name)), got, SumsName, f.SHA256)
		}
	}
	if err := d.sameDir(root); err != nil {
		return Release{}, err
	}
	return Release{Target: t, Files: files}, nil
}

type site struct {
	dir   string
	entry func(fs.FileInfo) string
}

// openDir opens the directory itself for listing, which must be a directory and not a link to one.
func (d site) openDir() (*os.File, error) { return d.openEntry(d.dir, "the directory", true) }

// openFile opens the file name of the directory for reading, which must be a regular file and not a link to one.
func (d site) openFile(name string) (*os.File, error) {
	return d.openEntry(filepath.Join(d.dir, name), canon.Quote([]byte(name)), false)
}

// checkPub refuses a release.pub that is not a regular file of at most [maxPub] bytes. It never opens the file.
func (d site) checkPub() error {
	path := filepath.Join(d.dir, PubName)
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	fi, err := d.check(path, canon.Quote([]byte(PubName)), false)
	if err != nil {
		return err
	}
	if fi.Size() > maxPub {
		return canon.Refuse(canon.ErrLimit, "%s is over %d bytes", PubName, maxPub)
	}
	return nil
}

// sameDir refuses a dir that is no longer the directory root was opened on, which is the one that was listed.
func (d site) sameDir(root *os.File) error {
	listed, err := root.Stat()
	if err != nil {
		return canon.Refuse(ErrRelease, "the directory: %v", err)
	}
	now, err := os.Lstat(d.dir)
	if err != nil || !os.SameFile(listed, now) {
		return canon.Refuse(ErrRelease, "the directory changed while it was read")
	}
	return nil
}

func (d site) check(path, label string, wantDir bool) (fs.FileInfo, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, canon.Refuse(ErrRelease, "%s: %v", label, err)
	}
	if wantDir && !fi.IsDir() {
		return nil, canon.Refuse(ErrRelease, "%s is not a directory, and a link to one is refused", label)
	}
	if !wantDir && !fi.Mode().IsRegular() {
		return nil, canon.Refuse(ErrRelease, "%s is not a regular file, and a link to one is refused", label)
	}
	if d.entry != nil {
		if why := d.entry(fi); why != "" {
			return nil, canon.Refuse(ErrRelease, "%s %s", label, why)
		}
	}
	return fi, nil
}

// openEntry opens path after [site.check]. The check sees the entry by name, so the opened descriptor must be the same
// file or the entry was swapped in between.
func (d site) openEntry(path, label string, wantDir bool) (*os.File, error) {
	fi, err := d.check(path, label, wantDir)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(path) //nolint:gosec // G304: dir is the caller's, and name is a fixed one or passed validName
	if err != nil {
		return nil, canon.Refuse(ErrRelease, "%s: %v", label, err)
	}
	if opened, err := f.Stat(); err != nil || !os.SameFile(fi, opened) {
		_ = f.Close()
		return nil, canon.Refuse(ErrRelease, "%s changed while it was opened", label)
	}
	return f, nil
}

// read returns the first limit+1 bytes of the file at most, so that a caller sees an oversize file as 1 byte too many.
func (d site) read(name string, limit int) ([]byte, error) {
	f, err := d.openFile(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return nil, canon.Refuse(ErrRelease, "%s: %v", canon.Quote([]byte(name)), err)
	}
	return b, nil
}

func (d site) sum(name string) (string, error) {
	f, err := d.openFile(name)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, MaxFile+1))
	switch {
	case err != nil:
		return "", canon.Refuse(ErrRelease, "%s: %v", canon.Quote([]byte(name)), err)
	case n > MaxFile:
		return "", canon.Refuse(canon.ErrLimit, "%s is over the %d bytes a file of a release may have", canon.Quote([]byte(name)), MaxFile)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// checkStrays refuses an entry of the opened directory that is neither listed nor 1 of the 3 names that a release may
// hold beside its files.
func checkStrays(root *os.File, files []File) error {
	names, err := root.Readdirnames(len(files) + len(reserved) + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return canon.Refuse(ErrRelease, "the directory cannot be listed: %v", err)
	}
	var strays []string
	for _, name := range names {
		if !slices.Contains(reserved, name) && !hasName(files, name) {
			strays = append(strays, canon.Quote([]byte(name)))
		}
	}
	if len(strays) == 0 {
		return nil
	}
	slices.Sort(strays)
	more := ""
	if len(strays) > shownStrays {
		strays, more = strays[:shownStrays], " and others"
	}
	return canon.Refuse(ErrRelease, "%s%s in the directory, and %s does not list them", strings.Join(strays, ", "), more, SumsName)
}

var reserved = []string{SumsName, SigName, PubName}

// hasName reports whether files, sorted by name, holds name.
func hasName(files []File, name string) bool {
	_, ok := slices.BinarySearchFunc(files, name, func(f File, name string) int { return strings.Compare(f.Name, name) })
	return ok
}

const (
	applyPrefix = "tlmaccess-apply-"
	syncPrefix  = "tlmaccess-syncd-"
	caPrefix    = "tlmaccess-ca-"
)

func Binaries(t Target) []string {
	names := []string{applyPrefix + t.String(), syncPrefix + t.String()}
	if t.GOOS == "linux" {
		names = append(names, caPrefix+t.String())
	}
	return names
}

func required(t Target) []string {
	return append(Binaries(t), "install.sh", "uninstall.sh")
}

// checkTarget refuses a list that names a file of another platform, which a host of this one must never install, and a
// list that lacks a file the install needs.
func checkTarget(files []File, t Target) error {
	for _, f := range files {
		if otherPlatform(f.Name, t) {
			return canon.Refuse(ErrRelease, "%s lists %s, which is for a platform other than %s", SumsName, canon.Quote([]byte(f.Name)), t)
		}
	}
	for _, name := range required(t) {
		if !hasName(files, name) {
			return canon.Refuse(ErrRelease, "%s does not list %s, which a release for %s needs", SumsName, name, t)
		}
	}
	return nil
}

func otherPlatform(name string, t Target) bool {
	for _, binary := range []string{applyPrefix, syncPrefix, caPrefix} {
		if strings.HasPrefix(name, binary) && name != binary+t.String() {
			return true
		}
	}
	return slices.ContainsFunc(targets, func(u Target) bool { return u != t && strings.HasSuffix(name, "-"+u.String()) })
}

// decodeSums is the decoder of [sigdoc.Verify], so it sees only the signed bytes of SHA256SUMS. Each line is 64 lowercase
// hex digits, 2 spaces and a name, and a `*`, a CR, a blank line, a repeated name and a name that would reach another
// directory are refused.
func decodeSums(raw []byte) ([]File, error) {
	body, ok := strings.CutSuffix(string(raw), "\n")
	if !ok {
		return nil, canon.Refuse(ErrRelease, "%s is empty or does not end in a newline", SumsName)
	}
	var files []File
	for i, line := range strings.Split(body, "\n") {
		f, err := decodeLine(line)
		if err != nil {
			return nil, canon.Refuse(ErrRelease, "%s line %d (%s): %v", SumsName, i+1, canon.Quote([]byte(line)), err)
		}
		files = append(files, f)
	}
	slices.SortFunc(files, func(a, b File) int { return strings.Compare(a.Name, b.Name) })
	for i, f := range files {
		if i > 0 && files[i-1].Name == f.Name {
			return nil, canon.Refuse(ErrRelease, "%s lists %s twice", SumsName, canon.Quote([]byte(f.Name)))
		}
	}
	return files, nil
}

// ParseLine reads 1 line of a SHA256SUMS, without its newline, by the grammar that [Verify] holds the list to. The line is
// only as trusted as the copy it came from.
func ParseLine(line string) (File, error) { return decodeLine(line) }

func decodeLine(line string) (File, error) {
	hash, name, ok := strings.Cut(line, "  ")
	switch {
	case !ok || !validHash(hash):
		return File{}, errors.New("not 64 lowercase hex digits, 2 spaces and a name")
	case !validName(name):
		return File{}, errors.New("the name is not made of letters, digits and . _ + - with no leading dot or hyphen")
	case slices.Contains(reserved, name):
		return File{}, errors.New("the name is one of the release's own files, which the list never names")
	}
	return File{Name: name, SHA256: hash}, nil
}

func validHash(s string) bool {
	return len(s) == 2*sha256.Size && strings.IndexFunc(s, func(r rune) bool { return !strings.ContainsRune("0123456789abcdef", r) }) < 0
}

// validName is a flat file name: it starts with a letter, a digit or `+`, and goes on with those, `.`, `_` and `-`. That
// leaves out `/`, a leading dot, `.` and `..`, and every byte that would reach a terminal.
func validName(s string) bool {
	for i, r := range s {
		alnum := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
		if !alnum && r != '+' && (i == 0 || !strings.ContainsRune("._-", r)) {
			return false
		}
	}
	return s != ""
}
