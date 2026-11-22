package rootreach

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/host/platform"
	"github.com/tilism-labs/tilism-access/internal/host/regfile"
)

const (
	// maxText is the most of a unit, crontab or doas.conf that is read, and maxEntries the most files a directory of
	// units or crontabs may hold. A directory that someone else can write is the very finding, so what it holds is
	// bounded before it is read.
	maxText    = 1 << 20
	maxEntries = 10000
)

func absent(err error) bool { return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) }

func (h *hostState) add(by string, t target) {
	switch t.rule {
	case ruleDir:
		h.add(by, target{t.path, ruleRun, t.as, t.tree})
		entries, _ := h.list(t.tree + t.path)
		for _, ent := range entries {
			if !ent.IsDir() {
				h.add(by, target{path.Join(t.path, ent.Name()), ruleRun, t.as, t.tree})
			}
		}
		return
	case ruleLib:
		h.lib(by, t)
		return
	case ruleRun, ruleArg:
	}
	r := run{Path: t.path, By: by, Arg: t.rule == ruleArg, As: t.as, Tree: t.tree}
	if !h.seen[r] {
		h.seen[r] = true
		h.runs = append(h.runs, r)
	}
}

// lib adds the directory of t, which a loader finds code in, and every entry below it with the full rule, links
// included. Past maxEntries in all, what is left of the tree is a gap, which also ends a loop of links.
func (h *hostState) lib(by string, t target) {
	if h.walked[t] {
		return
	}
	h.walked[t] = true
	dirs, total := []string{t.path}, 0
	for len(dirs) > 0 {
		dir := dirs[0]
		dirs = dirs[1:]
		h.add(by, target{dir, ruleRun, t.as, t.tree})
		entries, _ := h.list(t.tree + dir)
		if total += len(entries); total > maxEntries {
			h.unread(t.tree+t.path, fmt.Errorf("its tree has more than %d entries", maxEntries))
			return
		}
		for _, ent := range entries {
			p := path.Join(dir, ent.Name())
			if ent.IsDir() || ent.Type()&fs.ModeSymlink != 0 {
				dirs = append(dirs, p)
			} else {
				h.add(by, target{p, ruleRun, t.as, t.tree})
			}
		}
	}
}

func (h *hostState) addLine(source string, c *cmdLine) {
	for _, t := range c.targets {
		h.add(source, t)
	}
	if c.unknown != "" {
		h.unread(source, fmt.Errorf("the line %s names what runs by an expansion that is not known", canon.Quote([]byte(c.unknown))))
	}
}

// readSources lists what root runs: the PATH directories, the units, the crontabs and the script directories. A path
// that is not there is listed too, so that it is judged by the directory it would be made in.
func (h *hostState) readSources(src platform.RootSources) {
	for _, dir := range src.CommandPath {
		h.add("the PATH", target{path: dir, rule: ruleRun})
	}
	h.units(src.UnitDirs, src.DropInDirs)
	for _, tabs := range []struct {
		paths []string
		kind  tabKind
	}{{src.Crontabs, systemTab}, {src.Anacrontabs, anacronTab}} {
		for _, p := range tabs.paths {
			h.crontab(p, tabs.kind)
		}
	}
	for _, p := range src.RootCrontabs {
		h.spool(p)
	}
	for _, dir := range src.ScriptDirs {
		h.add(dir, target{path: dir, rule: ruleDir})
	}
}

func rel(p string) string {
	if p == "/" {
		return "."
	}
	return strings.TrimPrefix(p, "/")
}

// text is the regular file at p, opened through regfile so that a pipe never makes it wait: "" for nothing there, masked
// for a link to /dev/null. A file that cannot be read, is not regular, or passes maxText is a gap.
func (h *hostState) text(p string) (text string, masked bool) {
	if target, err := fs.ReadLink(h.fs, rel(p)); err == nil && target == os.DevNull {
		return "", true
	}
	f, err := h.fs.Open(rel(p))
	switch {
	case absent(err):
		return "", false
	case err != nil:
		h.unread(p, err)
		return "", false
	}
	b, err := regfile.Read(f, p, maxText+1)
	if err == nil && len(b) > maxText {
		err = fmt.Errorf("it is longer than %d bytes", maxText)
	}
	if err != nil {
		h.unread(p, err)
		return "", false
	}
	return string(b), false
}

// list is the entries of the directory at p in name order, and isDir false for a name that is not there or is not a
// directory. A directory that cannot be listed, or holds more than maxEntries, is a gap.
func (h *hostState) list(p string) (entries []fs.DirEntry, isDir bool) {
	f, err := h.fs.Open(rel(p))
	switch {
	case absent(err):
		return nil, false
	case err != nil:
		h.unread(p, err)
		return nil, false
	}
	defer func() { _ = f.Close() }()
	switch fi, err := f.Stat(); {
	case err != nil:
		h.unread(p, err)
		return nil, false
	case !fi.IsDir():
		return nil, false
	}
	d, ok := f.(fs.ReadDirFile)
	if !ok {
		h.unread(p, errors.New("it cannot be listed"))
		return nil, true
	}
	entries, err = d.ReadDir(maxEntries + 1)
	switch {
	case err != nil && !errors.Is(err, io.EOF):
		h.unread(p, err)
		return nil, true
	case len(entries) > maxEntries:
		h.unread(p, fmt.Errorf("it has more than %d entries", maxEntries))
		return nil, true
	}
	slices.SortFunc(entries, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return entries, true
}
