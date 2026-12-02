// Package sshdconf reads the lines of an sshd_config and the files its Include lines name, the way sshd does. Whatever it
// does not understand is an error, since a config that cannot be read is not known to be harmless.
package sshdconf

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/host/regfile"
	"github.com/tilism-labs/tilism-access/internal/host/render"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
	"github.com/tilism-labs/tilism-access/internal/names"
)

const (
	// MaxIncludeDepth is sshd's own limit on nested Include lines.
	MaxIncludeDepth = 16
	// MaxFiles bounds the files 1 scan reads, since Include lines can fan out and cycle.
	MaxFiles    = 256
	MaxFileSize = 1 << 20
)

// ErrQuotedKeyword is a line whose keyword is quoted, which sshd reads with the quotes stripped and this package does not.
var ErrQuotedKeyword = errors.New("a quoted keyword, which this reader does not parse")

// ErrNotIncluded is a main config that never reads the drop-in, so sshd applies no `RevokedKeys` of tilism's at all,
// and not a config that this reader merely failed to read.
var ErrNotIncluded = errors.New("the drop-in is never included")

// Reader reads the host's sshd configuration. FS is the host's files rooted at "/" (regfile.FS("/") in production, whose
// Open does not wait on a pipe), Main the absolute path of the main sshd_config, and DropIn the path at which tilism
// links its drop-in.
type Reader struct {
	FS     fs.FS
	Main   string
	DropIn string
}

// Read is the lines of file, the depth-th file of a nested read of Main (Main is 0), and spends 1 of budget. It refuses a
// file past MaxIncludeDepth, past the budget, over MaxFileSize, or that is not a regular file, so that a pipe or device is
// an error and not a read that never ends.
func (r Reader) Read(file string, depth int, budget *int) ([]string, error) {
	if depth > MaxIncludeDepth || *budget <= 0 {
		return nil, fmt.Errorf("includes nest deeper than %d or reach more than %d files", MaxIncludeDepth, MaxFiles)
	}
	*budget--
	f, err := r.FS.Open(strings.TrimPrefix(file, "/"))
	if err != nil {
		return nil, err
	}
	text, err := regfile.Read(f, file, MaxFileSize+1)
	if err != nil {
		return nil, err
	}
	if len(text) > MaxFileSize {
		return nil, fmt.Errorf("%s is longer than %d bytes", canon.Quote([]byte(file)), MaxFileSize)
	}
	return strings.Split(strings.TrimSuffix(string(text), "\n"), "\n"), nil
}

// Include is the files that an Include line's arguments name, in the order sshd reads them, spending 1 of budget for each match. When DropIn is
// set, hit says that the line names it, by a pattern matching its path whether or not a file is there or by a link to it or its directory, and
// it is then in files by its own path.
func (r Reader) Include(args string, budget *int) (files []string, hit bool, err error) {
	patterns, err := Patterns(path.Dir(r.Main), args)
	if err != nil {
		return nil, false, err
	}
	for _, pattern := range patterns {
		found, err := Glob(r.FS, pattern, *budget)
		if err != nil {
			return nil, false, err
		}
		patternHit := r.DropIn != "" && Names(pattern, r.DropIn)
		for i, f := range found {
			if r.isDropIn(f) {
				found[i], patternHit = r.DropIn, true
			}
		}
		if patternHit && !slices.Contains(found, r.DropIn) {
			found = append(found, r.DropIn)
			slices.Sort(found)
		}
		files, hit = append(files, found...), hit || patternHit
	}
	return files, hit, nil
}

// isDropIn is whether f is the drop-in's file: its path, or any path that reaches the same file, which is what sshd reads
// whatever the name or the directory.
func (r Reader) isDropIn(f string) bool {
	if r.DropIn == "" {
		return false
	}
	if f == r.DropIn {
		return true
	}
	a, aerr := fs.Stat(r.FS, strings.TrimPrefix(f, "/"))
	b, berr := fs.Stat(r.FS, strings.TrimPrefix(r.DropIn, "/"))
	return aerr == nil && berr == nil && os.SameFile(a, b)
}

// Word is whether p is a clean absolute path that sshd reads as 1 word, without a character that it would expand.
// render.OptionWord is the rule for the word, and a glob or `%` is what an Include adds.
func Word(p string) bool {
	return rootowned.Unclean(p) == "" && render.OptionWord(p) && !strings.ContainsAny(p, "%*?[")
}

// Candidate is Main's text with the drop-in swapped for the staged file, so `sshd -t` judges the staged drop-in in place and
// never reads the live one, whose damage would otherwise fail every check. Other lines keep their order, since the first
// value of an option wins. It refuses a Main that never includes the drop-in, a written file that is not a Word, and an
// included file that reaches the drop-in itself.
func (r Reader) Candidate(staged string) (string, error) {
	budget := MaxFiles
	lines, err := r.Read(r.Main, 0, &budget)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	reached := false
	for _, line := range lines {
		keyword, args, err := Directive(line)
		if err != nil {
			return "", fmt.Errorf("%s: %w", canon.Quote([]byte(r.Main)), err)
		}
		if keyword != "include" {
			b.WriteString(line + "\n")
			continue
		}
		files, hit, err := r.Include(args, &budget)
		if err != nil {
			return "", fmt.Errorf("an Include line of %s: %w", canon.Quote([]byte(r.Main)), err)
		}
		if !hit {
			b.WriteString(line + "\n")
		}
		reached = reached || hit
		for _, f := range files {
			switch {
			case f == r.DropIn:
				b.WriteString("Include " + staged + "\n")
				continue
			case hit && !Word(f):
				return "", fmt.Errorf("the file %s is not a name that sshd reads as it is written", canon.Quote([]byte(f)))
			case hit:
				b.WriteString("Include " + f + "\n")
			}
			if err := r.refuseNested(f, 1, &budget); err != nil {
				return "", err
			}
		}
	}
	if !reached {
		return "", fmt.Errorf("%w: %s does not include %s", ErrNotIncluded, canon.Quote([]byte(r.Main)), canon.Quote([]byte(r.DropIn)))
	}
	return b.String(), nil
}

// refuseNested reads file, which Main includes, and the files that it includes in turn, and refuses one whose Include names
// the drop-in, which `sshd -t` would then read as live.
func (r Reader) refuseNested(file string, depth int, budget *int) error {
	lines, err := r.Read(file, depth, budget)
	if err != nil {
		return err
	}
	for _, line := range lines {
		keyword, args, err := Directive(line)
		if err != nil {
			return fmt.Errorf("%s: %w", canon.Quote([]byte(file)), err)
		}
		if keyword != "include" {
			continue
		}
		files, hit, err := r.Include(args, budget)
		if err != nil {
			return fmt.Errorf("an Include line of %s: %w", canon.Quote([]byte(file)), err)
		}
		if hit {
			return fmt.Errorf("%s includes %s, and only the main config may", canon.Quote([]byte(file)), canon.Quote([]byte(r.DropIn)))
		}
		for _, f := range files {
			if err := r.refuseNested(f, depth+1, budget); err != nil {
				return err
			}
		}
	}
	return nil
}

// lineLists are the keywords whose values `sshd -T` prints 1 to a line, with their quotes taken out, so a value can
// hold blanks: `DenyGroups "domain admins"` prints `denygroups domain admins`.
var lineLists = []string{"hostkey", "hostcertificate", "allowusers", "denyusers", "allowgroups", "denygroups", "acceptenv", "setenv"}

// Settings is what `sshd -T` printed, by lowercase keyword, with the values of every line of a keyword in order. A
// keyword of lineLists takes the rest of each line as 1 value, so a pattern is never split inside its quotes; other
// lines are split into words.
func Settings(out []byte) map[string][]string {
	t := map[string][]string{}
	for line := range strings.SplitSeq(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		k := strings.ToLower(f[0])
		if _, rest, ok := strings.Cut(line, " "); ok && slices.Contains(lineLists, k) {
			t[k] = append(t[k], rest)
			continue
		}
		t[k] = append(t[k], f[1:]...)
	}
	return t
}

type Site struct {
	File string
	Line int
}

const maxPath = 256

// String is the site as "FILE line N", and FILE for a site with no line, with the path in printable text of at most
// maxPath bytes (names.Plain), since it reaches a log and the owner's words.
func (s Site) String() string {
	if s.Line == 0 {
		return names.Plain(s.File, maxPath)
	}
	return fmt.Sprintf("%s line %d", names.Plain(s.File, maxPath), s.Line)
}

// First is the first line outside a Match block that sets keyword (lowercase), in the order sshd reads Main and its
// includes, before DropIn; sshd keeps the first value it reads, so that line wins over tilism's drop-in. found is false
// when the drop-in comes first or no line sets the keyword.
func (r Reader) First(keyword string) (site Site, found bool, err error) {
	budget := MaxFiles
	site, _, err = r.first(r.Main, keyword, 0, &budget)
	return site, site.File != "", err
}

// first reads file for First; done says that the search ends, at the line or at the drop-in. A Match line ends the
// global lines of its file only, as sshd reads it.
func (r Reader) first(file, keyword string, depth int, budget *int) (site Site, done bool, err error) {
	lines, err := r.Read(file, depth, budget)
	if err != nil {
		return Site{}, true, err
	}
	for i, line := range lines {
		k, args, err := Directive(line)
		switch {
		case err != nil:
			return Site{}, true, fmt.Errorf("%s: %w", canon.Quote([]byte(file)), err)
		case k == "match":
			return Site{}, false, nil
		case k == keyword:
			return Site{File: file, Line: i + 1}, true, nil
		case k != "include":
			continue
		}
		files, _, err := r.Include(args, budget)
		if err != nil {
			return Site{}, true, fmt.Errorf("an Include line of %s: %w", canon.Quote([]byte(file)), err)
		}
		for _, f := range files {
			if f == r.DropIn {
				return Site{}, true, nil
			}
			if site, done, err = r.first(f, keyword, depth+1, budget); done {
				return site, done, err
			}
		}
	}
	return Site{}, false, nil
}

// Conditional is a line that a Match block sets whose criteria name more than the caller's `sshd -T -C` judges, so that
// sshd applies it to some logins only.
type Conditional struct {
	Keyword, Args string
	Site          Site
}

// Unreadable is a file or a line of sshd's configuration that [Reader.Conditionals] could not read: the Include line that
// names the file, or the line itself, and Site{File: Main} for a Main that it could not read.
type Unreadable struct {
	Site Site
	Err  error
}

// Conditionals are the lines of Main and its includes set by a Match block whose criteria name anything but All and judged,
// in sshd's order, and what could not be read. An Include inside such a block makes its files' lines conditional, and an
// Include of the drop-in there is itself a Conditional, since the drop-in's settings then hold for some logins only.
func (r Reader) Conditionals(judged ...string) ([]Conditional, []Unreadable) {
	s := scan{r: r, judged: judged, budget: MaxFiles}
	s.file(r.Main, Site{File: r.Main}, 0, false)
	return s.set, s.unread
}

type scan struct {
	r      Reader
	judged []string
	budget int
	set    []Conditional
	unread []Unreadable
}

// file reads file, which the line at from names, where outer is whether that line sits in a block that depends on the
// connection. A Match line ends the block before it, and the including file goes on in its own block, as sshd reads it.
func (s *scan) file(file string, from Site, depth int, outer bool) {
	lines, err := s.r.Read(file, depth, &s.budget)
	if err != nil {
		s.unread = append(s.unread, Unreadable{Site: from, Err: err})
		return
	}
	conditional := outer
	for i, line := range lines {
		at := Site{File: file, Line: i + 1}
		switch k, args, err := Directive(line); {
		case err != nil:
			s.unread = append(s.unread, Unreadable{Site: at, Err: err})
		case k == "match":
			conditional = outer || !s.judges(args)
		case k == "include":
			s.include(args, at, depth, conditional)
		case k != "" && conditional:
			s.set = append(s.set, Conditional{Keyword: k, Args: args, Site: at})
		}
	}
}

func (s *scan) include(args string, at Site, depth int, conditional bool) {
	files, _, err := s.r.Include(args, &s.budget)
	if err != nil {
		s.unread = append(s.unread, Unreadable{Site: at, Err: err})
		return
	}
	for _, f := range files {
		switch {
		case f == s.r.DropIn && conditional:
			s.set = append(s.set, Conditional{Keyword: "include", Site: at})
		case f != s.r.DropIn:
			s.file(f, at, depth+1, conditional)
		}
	}
}

// judges is whether every criterion of a Match line is All or 1 of s.judged with a pattern. A line with no criteria, a
// criterion with no pattern, and criteria it does not read, such as ones with a quote or an equals sign, are not, since
// what cannot be read is not known to be harmless.
func (s *scan) judges(criteria string) bool {
	words := strings.Fields(criteria)
	if len(words) == 0 || strings.ContainsAny(criteria, `"'=`) {
		return false
	}
	for i := 0; i < len(words); i++ {
		switch w := strings.ToLower(words[i]); {
		case w == "all":
		case slices.Contains(s.judged, w) && i+1 < len(words):
			i++
		default:
			return false
		}
	}
	return true
}

// Directive splits a line of sshd_config into its lowercase keyword and the rest. A blank line and a comment have no
// keyword, and a keyword with a quote in it is ErrQuotedKeyword.
func Directive(line string) (keyword, args string, err error) {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '#' {
		return "", "", nil
	}
	keyword, args = line, ""
	if i := strings.IndexAny(line, " \t="); i >= 0 {
		keyword, args = line[:i], strings.TrimLeft(line[i:], " \t=")
	}
	if strings.ContainsAny(keyword, `"'`) {
		return "", "", ErrQuotedKeyword
	}
	return strings.ToLower(keyword), args, nil
}

// Patterns are the absolute, clean patterns that an Include line's arguments name, a relative one taken relative to dir
// as sshd does. A quoted path and a path with `..` are errors.
func Patterns(dir, args string) ([]string, error) {
	if strings.ContainsAny(args, `"'`) {
		return nil, errors.New("a quoted path, which this reader does not parse")
	}
	var out []string
	for _, pattern := range strings.Fields(args) {
		if slices.Contains(strings.Split(pattern, "/"), "..") {
			return nil, errors.New("a path with .., which this reader does not follow")
		}
		if !path.IsAbs(pattern) {
			pattern = path.Join(dir, pattern)
		}
		out = append(out, path.Clean(pattern))
	}
	return out, nil
}

// Glob is the absolute paths in fsys (rooted at "/") that pattern names, in name order, as glob(3) reads it, where `[!`
// negates a class. Unlike fs.Glob it returns an unreadable directory as an error and stops with an error at more than
// limit matches.
func Glob(fsys fs.FS, pattern string, limit int) ([]string, error) {
	dirs := []string{"."}
	parts := strings.Split(posixToMatch(strings.TrimPrefix(pattern, "/")), "/")
	for i, part := range parts {
		var next []string
		for _, dir := range dirs {
			names, err := globDir(fsys, dir, part, i == len(parts)-1)
			if err != nil {
				return nil, err
			}
			next = append(next, names...)
			if len(next) > limit {
				return nil, fmt.Errorf("%q matches more than %d files", pattern, limit)
			}
		}
		dirs = next
	}
	for i := range dirs {
		dirs[i] = "/" + dirs[i]
	}
	return dirs, nil
}

// Names is whether pattern names file, which need not exist: Glob lists what is there, and this says what a file not
// there yet would be listed as. Both are absolute and clean.
func Names(pattern, file string) bool {
	ok, err := path.Match(posixToMatch(pattern), file)
	return err == nil && ok
}

// globDir is the entries of dir whose name part matches. Only a directory can take another component, and a link to one
// counts, as it does for glob(3).
func globDir(fsys fs.FS, dir, part string, last bool) ([]string, error) {
	if !strings.ContainsAny(part, `*?[\`) {
		p := path.Join(dir, part)
		_, err := fs.Lstat(fsys, p)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return []string{p}, err
	}
	entries, err := fs.ReadDir(fsys, dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	explicitDot := strings.HasPrefix(part, ".") || strings.HasPrefix(part, `\.`)
	var found []string
	for _, ent := range entries {
		if strings.HasPrefix(ent.Name(), ".") && !explicitDot {
			continue
		}
		ok, err := path.Match(part, ent.Name())
		if err != nil {
			return nil, fmt.Errorf("%q: %w", part, err)
		}
		if !ok {
			continue
		}
		p := path.Join(dir, ent.Name())
		if !last {
			info, err := fs.Stat(fsys, p)
			if err != nil {
				return nil, err
			}
			if !info.IsDir() {
				continue
			}
		}
		found = append(found, p)
	}
	return found, nil
}

// posixToMatch writes the `[!` that opens a class in glob(3) as the `[^` that path.Match reads. A `!` anywhere else is a
// plain character in both, and a backslash escapes the character after it.
func posixToMatch(pattern string) string {
	var b strings.Builder
	inClass := false
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		b.WriteByte(c)
		switch {
		case c == '\\' && i+1 < len(pattern):
			i++
			b.WriteByte(pattern[i])
		case c == '[' && !inClass:
			inClass = true
			if i+1 < len(pattern) && pattern[i+1] == '!' {
				i++
				b.WriteByte('^')
			}
		case c == ']':
			inClass = false
		}
	}
	return b.String()
}
