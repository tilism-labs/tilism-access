package generation

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"slices"
	"syscall"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/host/regfile"
	"github.com/tilism-labs/tilism-access/internal/host/render"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// manifestFile is the generation's record of its own files, written by Install after the check. A caller cannot give a
// file of that name.
const manifestFile = "manifest.json"

// ErrDamaged is a live generation that is not what Install named: none is live, the link is broken, or the files differ
// from the manifest. Heal re-renders on it.
var ErrDamaged = errors.New("generation: the live generation is damaged")

// ErrNoneLive is the ErrDamaged of a store with no live link, which is also a host before its first generation. Heal
// tells the 2 apart by whether a document has applied.
var ErrNoneLive = errors.New("generation: no generation is live")

type entry struct {
	SHA256 string `json:"sha256,omitempty"`
	Mode   uint32 `json:"mode"`
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
}

// manifest is every file and directory of a generation as Install named it, kept inside the generation so that a crash
// cannot leave the 2 apart. It finds a changed file, a chown or a chmod, but cannot stand against root, who can write
// both.
type manifest struct {
	Rendered
	Files map[string]entry `json:"files"`
	Dirs  map[string]entry `json:"dirs"`
}

// Rendered is what a generation records of the render that made it. It is kept with the generation, since the live
// generation is the only place that every publish leaves it.
type Rendered struct {
	Document string `json:"document,omitempty"`
	Expired  bool   `json:"expired,omitempty"`
}

const modeBits = fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky

// owned is the mode and the owner of fi. An owner that the system does not give is an error, since a manifest without one
// would pass a chown.
func owned(fi fs.FileInfo) (entry, error) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return entry{}, errors.New("the owner is not known")
	}
	return entry{Mode: uint32(fi.Mode() & modeBits), UID: st.Uid, GID: st.Gid}, nil
}

// measure is the manifest of everything under dir except the manifest file. An entry that is neither a directory nor a
// regular file is an error: sshd would follow a link, and a device or a socket has no digest.
func measure(r *os.Root, dir string) (manifest, error) {
	sub, err := fs.Sub(r.FS(), dir)
	if err != nil {
		return manifest{}, err
	}
	m := manifest{Files: map[string]entry{}, Dirs: map[string]entry{}}
	err = fs.WalkDir(sub, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == manifestFile {
			return err
		}
		if !d.IsDir() && !d.Type().IsRegular() {
			return fmt.Errorf("%s is not a regular file", canon.Quote([]byte(p)))
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		e, err := owned(fi)
		if err != nil {
			return err
		}
		if d.IsDir() {
			m.Dirs[p] = e
			return nil
		}
		h := sha256.New()
		f, err := sub.Open(p)
		if err != nil {
			return err
		}
		_, err = io.Copy(h, f)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		e.SHA256 = hex.EncodeToString(h.Sum(nil))
		m.Files[p] = e
		return err
	})
	return m, err
}

func (s *Store) liveHolds(name string, data []byte) (bool, error) {
	got, ok, err := s.LiveFile(name, int64(len(data))+1)
	return ok && bytes.Equal(got, data), err
}

// LiveFile is the file name of the live generation, a path relative to it, read up to limit bytes. It is false with no
// error when no generation is live or the file is not in it, and an error when the link is broken or the file is not a
// regular file.
func (s *Store) LiveFile(name string, limit int64) ([]byte, bool, error) {
	r, err := s.openRoot()
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = r.Close() }()
	live, err := linked(r, liveLink)
	if err != nil || live == "" {
		return nil, false, err
	}
	b, err := readRegular(r, path.Join(genDir, live, name), limit)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, false, nil
	case err != nil:
		return nil, false, fmt.Errorf("generation: %w", err)
	}
	return b, true, nil
}

// firstDifference is the first path, in name order, at which have and want differ. A directory of mode 0 owned by root is a
// zero entry, so a missing path is judged by its presence and not its value.
func firstDifference(have, want map[string]entry) (string, bool) {
	all := maps.Clone(have)
	maps.Copy(all, want)
	for _, p := range slices.Sorted(maps.Keys(all)) {
		h, inHave := have[p]
		w, inWant := want[p]
		if inHave != inWant || h != w {
			return p, true
		}
	}
	return "", false
}

// maxManifest bounds the manifest that Integrity reads. A document names at most 4096 accounts and a file's entry is
// about 150 bytes, so a longer manifest is not one that Install wrote.
const maxManifest = 4 << 20

// readRegular reads at most limit bytes of the file p of r, so that a link, a pipe or a device left in its place is damage
// and not a read that never ends. A link is refused by Lstat, since os.Root follows a link inside its tree whatever
// O_NOFOLLOW says, and the open never waits (O_NONBLOCK), so a pipe swapped in after the Lstat is refused.
func readRegular(r *os.Root, p string, limit int64) ([]byte, error) {
	f, err := openRegular(r, p)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, limit))
}

func openRegular(r *os.Root, p string) (*os.File, error) {
	fi, err := r.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", canon.Quote([]byte(p)))
	}
	f, err := r.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, err
	}
	if fi, err = f.Stat(); err == nil && !fi.Mode().IsRegular() {
		err = fmt.Errorf("%s: %w", canon.Quote([]byte(p)), regfile.ErrNotRegular)
	}
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

func writeManifest(r *os.Root, stage string, rendered Rendered) error {
	m, err := measure(r, stage)
	if err != nil {
		return fmt.Errorf("generation: %w", err)
	}
	m.Rendered = rendered
	data, err := json.Marshal(m)
	if err != nil {
		return fmt.Errorf("generation: %w", err)
	}
	if err := writeFile(r, path.Join(stage, manifestFile), File{Data: data, Mode: 0o644}); err != nil {
		return fmt.Errorf("generation: %w", err)
	}
	if err := syncDir(r, stage); err != nil {
		return fmt.Errorf("generation: %w", err)
	}
	return nil
}

// Integrity checks that the live generation is the one that the last swap made live and holds exactly what its manifest names, since anything else in
// keys/ is a way in for sshd. Damage, a live link that names nothing or another generation, an unusable manifest, or no live link (which wraps ErrNoneLive
// as well) is ErrDamaged. Any other error is a tree that Integrity could not judge (ErrUnsafe, say), which a re-render would not mend.
func (s *Store) Integrity() error {
	r, err := s.openRoot()
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	name, err := linked(r, liveLink)
	switch {
	case errors.Is(err, ErrBrokenLink):
		return fmt.Errorf("%w: %w", ErrDamaged, err)
	case err != nil:
		return err
	case name == "":
		return fmt.Errorf("%w: %w", ErrDamaged, ErrNoneLive)
	}
	swapped, err := published(r)
	switch {
	case err != nil:
		return fmt.Errorf("%w: the record of the last swap: %w", ErrDamaged, err)
	case swapped != name:
		return fmt.Errorf("%w: %s is live and the last swap made %s live", ErrDamaged, name, canon.Quote([]byte(swapped)))
	}
	dir := path.Join(genDir, name)
	want, err := readManifest(r, name)
	if err != nil {
		return err
	}
	have, err := measure(r, dir)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrDamaged, name, err)
	}
	for _, kind := range []struct{ have, want map[string]entry }{{have.Files, want.Files}, {have.Dirs, want.Dirs}} {
		if p, differs := firstDifference(kind.have, kind.want); differs {
			return fmt.Errorf("%w: %s: %s is not as it was installed", ErrDamaged, name, canon.Quote([]byte(p)))
		}
	}
	return nil
}

func readManifest(r *os.Root, name string) (manifest, error) {
	var m manifest
	raw, err := readRegular(r, path.Join(genDir, name, manifestFile), maxManifest)
	if err == nil {
		err = json.Unmarshal(raw, &m)
	}
	if err != nil {
		return manifest{}, fmt.Errorf("%w: the manifest of %s: %w", ErrDamaged, name, err)
	}
	return m, nil
}

// LiveDocument is the hash of the document that the live generation renders, as its manifest records it: "" when no
// generation is live or the live one records none, ErrBrokenLink when the live link names no complete generation, and
// ErrDamaged when the manifest cannot be read. It checks no file against the manifest.
func (s *Store) LiveDocument() (string, error) {
	m, err := s.LiveRendered()
	return m.Document, err
}

// LiveRendered is what the manifest of the live generation records of its render, the zero value for no live generation,
// and the errors of [Store.LiveDocument] otherwise. It is 1 read of the manifest, so a caller gets the document and
// whether it expired from the same generation.
func (s *Store) LiveRendered() (Rendered, error) {
	r, err := s.openRoot()
	if err != nil {
		return Rendered{}, err
	}
	defer func() { _ = r.Close() }()
	name, err := linked(r, liveLink)
	if err != nil || name == "" {
		return Rendered{}, err
	}
	m, err := readManifest(r, name)
	return m.Rendered, err
}

// LiveRevoked is the revoked set of the live generation ([render.RevokedFile]), read as it is ranged over and held to the
// manifest's digest, so its things are good only once it ends with no error. No live link and no recorded swap is
// ErrNoneLive, and a live link that names no complete generation is ErrBrokenLink. A link gone after a swap, or a set that
// is missing, mismatched or undecodable, is ErrDamaged, since the empty set would drop what the live set revoked.
func (s *Store) LiveRevoked() bundle.RevokedSet {
	return func(yield func(bundle.Thing, error) bool) {
		f, digest, err := s.openLiveRevoked()
		if err != nil {
			yield(bundle.Thing{}, err)
			return
		}
		defer func() { _ = f.Close() }()
		for th, err := range render.ReadRevoked(f, digest) {
			if err != nil {
				yield(bundle.Thing{}, fmt.Errorf("%w: %s: %w", ErrDamaged, f.Name(), err))
				return
			}
			if !yield(th, nil) {
				return
			}
		}
	}
}

func (s *Store) openLiveRevoked() (*os.File, string, error) {
	r, err := s.openRoot()
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = r.Close() }()
	name, err := linked(r, liveLink)
	if err != nil {
		return nil, "", err
	}
	if name == "" {
		swapped, err := published(r)
		switch {
		case err != nil:
			return nil, "", fmt.Errorf("%w: no live link, and the record of the last swap: %w", ErrDamaged, err)
		case swapped != "":
			return nil, "", fmt.Errorf("%w: no live link, and the last swap made %s live, so its revoked set is gone", ErrDamaged, canon.Quote([]byte(swapped)))
		}
		return nil, "", fmt.Errorf("%w: no live link and no swap, so no revoked set", ErrNoneLive)
	}
	m, err := readManifest(r, name)
	if err != nil {
		return nil, "", err
	}
	want, ok := m.Files[render.RevokedFile]
	if !ok {
		return nil, "", fmt.Errorf("%w: %s holds no %s", ErrDamaged, name, render.RevokedFile)
	}
	f, err := openRegular(r, path.Join(genDir, name, render.RevokedFile))
	if err != nil {
		return nil, "", fmt.Errorf("%w: %s: %w", ErrDamaged, name, err)
	}
	return f, want.SHA256, nil
}
