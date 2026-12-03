package policy

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
)

// DismissalsFile is where the owner state directory keeps the warnings that the owner hid. A dismissal comes from this
// device's state and nowhere else, not from the coordinator, whose compromise would then hide any warning.
const DismissalsFile = "dismissed.json"

const dismissalsVersion = 1

// Dismissals are the flagged commands that the owner hid. A changed command, role, run-as user or server is another [Escape],
// so a dismissal hides a command only on the servers that held it when it was made.
type Dismissals map[Escape]bool

type dismissedFile struct {
	Version      int      `json:"version"`
	ShellEscapes []Escape `json:"shell_escapes"`
}

// LoadDismissals reads the dismissals in the owner state directory dir. A missing file has none, and a file that this build
// can't read whole is refused, so that half a file hides nothing.
func LoadDismissals(dir string) (Dismissals, error) {
	raw, err := readCapped(filepath.Join(dir, DismissalsFile))
	if errors.Is(err, fs.ErrNotExist) {
		return Dismissals{}, nil
	}
	if err != nil {
		return Dismissals{}, err
	}
	if len(raw) > MaxFileBytes {
		return Dismissals{}, fmt.Errorf("policy: %s is over 1 MiB", DismissalsFile)
	}
	var file dismissedFile
	err = localstate.DecodeJSON(raw, &file)
	if err == nil && file.Version != dismissalsVersion {
		err = fmt.Errorf("it is version %d, and this Tilism Access reads version %d", file.Version, dismissalsVersion)
	}
	if err != nil {
		return Dismissals{}, fmt.Errorf("policy: %s is not a file this Tilism Access reads: %w", DismissalsFile, err)
	}
	d := Dismissals{}
	for _, e := range file.ShellEscapes {
		d[e] = true
	}
	return d, nil
}

// Dismiss hides the warning of every flagged command that the role named role has as command in the file at path, on each
// server whose grants document holds the role, and says what it hid. A file with an error, and a command that is not flagged,
// are refused and write nothing.
func Dismiss(p localstate.Paths, path string, s Sources, role, command string) ([]string, error) {
	data, err := readCapped(path)
	if err != nil {
		return nil, err
	}
	a := analyse(data, s, nil)
	if hasError(a.found) {
		return nil, fmt.Errorf("policy: %s has errors, so no warning can be named. Run tilism check --offline", FileName)
	}
	var hit []Escape
	var said []string
	for _, g := range a.escapes {
		if g.role == role && g.command == command {
			for _, host := range g.hosts {
				hit = append(hit, g.escape(host))
			}
			said = append(said, g.words(g.hosts))
		}
	}
	if len(hit) == 0 {
		return nil, fmt.Errorf("policy: no flagged command %s in role %s", quote(command), quote(role))
	}
	ml, err := localstate.LockMode(p)
	if err != nil {
		return nil, err
	}
	defer func() { _ = ml.Release() }()
	ol, err := ml.LockOwner(p)
	if err != nil {
		return nil, err
	}
	defer func() { _ = ol.Release() }()
	have, err := LoadDismissals(p.Owner)
	if err != nil {
		return nil, err
	}
	all := hit
	for e := range have {
		all = append(all, e)
	}
	slices.SortFunc(all, func(a, b Escape) int {
		return cmp.Or(cmp.Compare(a.Host, b.Host), cmp.Compare(a.Role, b.Role), cmp.Compare(a.RunAs, b.RunAs), cmp.Compare(a.Command, b.Command))
	})
	raw, err := json.MarshalIndent(dismissedFile{Version: dismissalsVersion, ShellEscapes: slices.Compact(all)}, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	return said, localstate.WriteFile(filepath.Join(p.Owner, DismissalsFile), append(raw, '\n'))
}

// readCapped reads the file at path up to 1 byte past [MaxFileBytes], so that a file over the cap is seen and no more
// than 1 MiB is held.
func readCapped(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the path is the --file flag, or a fixed name in the owner state directory
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	return data, nil
}
