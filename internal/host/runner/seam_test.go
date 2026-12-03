package runner_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// This guard keeps host code reaching OS tools, signals and files outside tilism's own trees only through runner.Host, by flagging each call that
// starts a process, signals one or changes a file. It judges names, so it is a tripwire and not a sandbox, and a new exemption needs the same
// review as a new tool.
const (
	modPath   = "github.com/tilism-labs/tilism-access"
	hostDir   = "internal/host"
	runnerDir = hostDir + "/runner"
	modRoot   = "../../.."
)

var binaries = []string{"cmd/tlmaccess-apply", "cmd/tlmaccess-syncd"}

var exemptDirs = map[string]string{
	runnerDir:                            "the seam itself",
	runnerDir + "/runnertest":            "the recording stand-in for Host, which the shipped guard keeps out of every binary",
	hostDir + "/rootowned/rootownedtest": "lets a test stand its own uid in for root, and is kept out of every binary the same way",
}

var writesOwnTree = map[string]string{
	hostDir + "/generation/generation.go": "opens a root on Tilism Access's state directory, after rootowned has accepted its chain, and makes, renames and removes generations inside it",
	hostDir + "/scratch/scratch.go":       "makes and sweeps directories inside Tilism Access's state tree and its store, and removes the probe's own, each after rootowned has accepted the chain",
	hostDir + "/spool/fdio.go":            "opens, makes, writes, chowns, chmods, renames and unlinks only inside the spool directories that spool.Open or spool.OpenSync checked, relative to their descriptors and never following a link, except moveInto, which renames into the inbox by the path inbox/<name> under the base's descriptor, safe because the base is root's at 0755 and no one else can swap the inbox",
	"pkg/sshsig/openssh.go":               "makes and removes its own verify directory under the scratch root its caller gave, through os.Root",
}

// readsByOpen lists the files that may call unix.Open and nothing else of fileBans, because they only read.
var readsByOpen = map[string]string{
	hostDir + "/report/openlog.go": "opens the login log read-only with O_NOFOLLOW and O_NONBLOCK, which only unix.Open sets, and writes nothing: its flags are fixed and carry no O_CREAT",
	hostDir + "/regfile/hostfs.go": "opens the host's sshd config files and the account's auth file read-only with O_NONBLOCK, and O_NOFOLLOW for the last, which only unix.Open sets, and writes nothing: its flags are fixed and carry no O_CREAT",
}

// opensTerminal lists the files that may call os.OpenFile and nothing else of fileBans, because they open only the
// controlling terminal, /dev/tty, and create nothing.
var opensTerminal = map[string]string{
	"internal/tty/tty.go": "opens /dev/tty, or a pseudo-terminal that a test names, read-write with no O_CREAT, for join's question to root (hostjoin.md, \"The code\") and the CLI's prompts",
}

var execExempt = map[string]string{
	"pkg/sshsig/openssh.go": "runs the ssh-keygen path runner.Host resolved, with a fixed argv and LC_ALL=C: a public package cannot import a host one (host-service.md, \"Root exec allowlist\")",
}

// rawCallExempt lists the files that may make a raw system call and import unsafe, with the 1 call each may make, which
// inspect holds it to wherever the file lives. A new entry needs the same review as a new tool on the list.
var rawCallExempt = map[string]rawCall{
	hostDir + "/rootowned/acl_freebsd.go":          {"SYS___ACL_GET_LINK", "reads an NFSv4 ACL into a buffer of its own, which only a raw call can do without cgo, for rootowned.Problem, which has no runner to run getfacl with"},
	"internal/client/readagent/protect_freebsd.go": {"SYS_PROCCTL", "makes procctl(PROC_TRACE_CTL) refuse ptrace and ktrace of the read key holder, so that another process of the same user cannot trace it and read the unlocked key out of its memory, which only that call stops on FreeBSD and golang.org/x/sys/unix does not wrap"},
}

type rawCall struct{ number, why string }

var changeAt = []string{"Openat", "Mkdirat", "Mknodat", "Renameat", "Unlinkat", "Symlinkat", "Linkat", "Fchmodat", "Fchownat",
	"Fchmod", "Fchown", "Lchown"}

var rawCalls = []string{"Syscall", "Syscall6", "RawSyscall", "RawSyscall6"}

// procBans start a process, signal one or load code into this one. "*" bans the import: a loaded plugin runs code no
// name check sees.
var procBans = map[string][]string{
	"os/exec":               {"*"},
	"plugin":                {"*"},
	"net/http/cgi":          {"*"},
	"os":                    {"StartProcess", "FindProcess"},
	"syscall":               slices.Concat([]string{"Exec", "ForkExec", "StartProcess", "Kill"}, rawCalls),
	"golang.org/x/sys/unix": slices.Concat([]string{"Exec", "Kill", "Tgkill", "PidfdSendSignal"}, rawCalls),
}

var fileBans = map[string][]string{
	"os": {"WriteFile", "Create", "OpenFile", "Rename", "Remove", "RemoveAll", "Symlink", "Link", "Chmod", "Chown",
		"Lchown", "Chtimes", "Mkdir", "MkdirAll", "MkdirTemp", "CreateTemp", "Truncate", "OpenRoot", "OpenInRoot", "CopyFS"},
	"io/ioutil": {"WriteFile", "TempFile", "TempDir"},
	"syscall": slices.Concat([]string{"Open", "Creat", "Rename", "Unlink", "Mkdir", "Rmdir", "Symlink", "Link", "Chmod",
		"Chown", "Truncate", "Mknod"}, changeAt),
	"golang.org/x/sys/unix": slices.Concat([]string{"Open", "Creat", "Rename", "Unlink", "Mkdir", "Rmdir", "Symlink", "Link",
		"Chmod", "Chown", "Truncate", "Mknod"}, changeAt),
}

var nonGoExt = []string{".s", ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".m", ".f", ".f90", ".for", ".swig", ".swigcxx", ".syso"}

type source struct {
	rel  string
	fset *token.FileSet
	f    *ast.File
}

func subdirs(top, dir string) (out []string, err error) {
	err = filepath.WalkDir(filepath.Join(top, filepath.FromSlash(dir)), func(p string, d os.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if !d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(top, p)
		if n := d.Name(); rel != filepath.FromSlash(dir) && (strings.HasPrefix(n, ".") || strings.HasPrefix(n, "_") || n == "testdata") {
			return filepath.SkipDir
		}
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	return out, err
}

func parse(top string, fset *token.FileSet, rel string) (source, error) {
	f, err := parser.ParseFile(fset, filepath.Join(top, filepath.FromSlash(rel)), nil, parser.SkipObjectResolution|parser.ParseComments)
	return source{rel, fset, f}, err
}

// load parses the non-test Go files, whatever their build tags, of the packages the binaries import and of everything
// under internal/host, and lists the files the parser does not read. It adds each file of rawCallExempt, so that no
// entry escapes inspect by living outside them.
func load(top string) (srcs []source, other []string, err error) {
	fset := token.NewFileSet()
	queue, err := subdirs(top, hostDir)
	if err != nil {
		return nil, nil, err
	}
	queue = append(queue, binaries...)
	seen := map[string]bool{}
	for len(queue) > 0 {
		dir := queue[0]
		queue = queue[1:]
		if seen[dir] {
			continue
		}
		seen[dir] = true
		ents, err := os.ReadDir(filepath.Join(top, filepath.FromSlash(dir)))
		if err != nil {
			return nil, nil, err
		}
		for _, e := range ents {
			rel := path.Join(dir, e.Name())
			switch {
			case e.IsDir():
			case slices.Contains(nonGoExt, strings.ToLower(path.Ext(rel))):
				other = append(other, rel)
			case strings.HasSuffix(rel, ".go") && !strings.HasSuffix(rel, "_test.go"):
				s, err := parse(top, fset, rel)
				if err != nil {
					return nil, nil, err
				}
				srcs = append(srcs, s)
				for _, im := range s.f.Imports {
					p, _ := strconv.Unquote(im.Path.Value)
					if d, ok := strings.CutPrefix(p, modPath+"/"); ok {
						queue = append(queue, d)
					}
				}
			}
		}
	}
	for _, rel := range slices.Sorted(maps.Keys(rawCallExempt)) {
		held := slices.ContainsFunc(srcs, func(s source) bool { return s.rel == rel })
		if _, err := os.Stat(filepath.Join(top, filepath.FromSlash(rel))); held || err != nil {
			continue
		}
		s, err := parse(top, fset, rel)
		if err != nil {
			return nil, nil, err
		}
		srcs = append(srcs, s)
	}
	return srcs, other, nil
}

func hostViolations(top string) (found []string, files int, err error) {
	srcs, other, err := load(top)
	if err != nil {
		return nil, 0, err
	}
	for _, o := range other {
		if exemptDirs[path.Dir(o)] == "" {
			found = append(found, fmt.Sprintf("%s is a source the Go parser does not read", o))
		}
	}
	for _, s := range srcs {
		if exemptDirs[path.Dir(s.rel)] == "" {
			found = append(found, inspect(s)...)
		}
	}
	return found, len(srcs), nil
}

func inspect(s source) (found []string) {
	rel, fset, f := s.rel, s.fset, s.f
	local := map[string]string{}
	for _, im := range f.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		line := fset.Position(im.Pos()).Line
		switch {
		case p == "C":
			found = append(found, fmt.Sprintf("%s:%d imports C", rel, line))
			continue
		case slices.Contains(procBans[p], "*") && (p != "os/exec" || execExempt[rel] == ""):
			found = append(found, fmt.Sprintf("%s:%d imports %s", rel, line, p))
			continue
		}
		name := path.Base(p)
		if im.Name != nil {
			name = im.Name.Name
		}
		if name == "." && (procBans[p] != nil || fileBans[p] != nil) {
			found = append(found, fmt.Sprintf("%s:%d dot-imports %s", rel, line, p))
		}
		local[name] = p
	}
	_, own := writesOwnTree[rel]
	_, reads := readsByOpen[rel]
	_, term := opensTerminal[rel]
	exemptCall := rawCallsAllowed(rel, f, local)
	ast.Inspect(f, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok || exemptCall[sel] {
			return true
		}
		id, ok := sel.X.(*ast.Ident)
		if !ok || local[id.Name] == "" {
			return true
		}
		p := local[id.Name]
		opensToRead := reads && p == "golang.org/x/sys/unix" && sel.Sel.Name == "Open"
		opensTerm := term && p == "os" && sel.Sel.Name == "OpenFile"
		if slices.Contains(procBans[p], sel.Sel.Name) || (!own && !opensToRead && !opensTerm && slices.Contains(fileBans[p], sel.Sel.Name)) {
			found = append(found, fmt.Sprintf("%s:%d uses %s.%s", rel, fset.Position(sel.Pos()).Line, id.Name, sel.Sel.Name))
		}
		return true
	})
	return found
}

// rawCallsAllowed is the selector of each raw call in the file rel that rawCallExempt allows: unix.Syscall or
// unix.Syscall6 whose first argument is the file's 1 system call number. RawSyscall and the syscall package are never
// allowed.
func rawCallsAllowed(rel string, f *ast.File, local map[string]string) map[*ast.SelectorExpr]bool {
	call, listed := rawCallExempt[rel]
	if !listed {
		return nil
	}
	isUnix := func(e ast.Expr, names ...string) (*ast.SelectorExpr, bool) {
		sel, ok := e.(*ast.SelectorExpr)
		if !ok {
			return nil, false
		}
		id, ok := sel.X.(*ast.Ident)
		return sel, ok && local[id.Name] == "golang.org/x/sys/unix" && slices.Contains(names, sel.Sel.Name)
	}
	out := map[*ast.SelectorExpr]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok || len(c.Args) == 0 {
			return true
		}
		if sel, ok := isUnix(c.Fun, "Syscall", "Syscall6"); ok {
			if _, ok := isUnix(c.Args[0], call.number); ok {
				out[sel] = true
			}
		}
		return true
	})
	return out
}

// staleEntries names each key of list that is not a regular file under top, so that an exemption cannot outlive its file
// and wait for another one at that path.
func staleEntries(top, listName string, list map[string]string) (found []string) {
	for rel := range list {
		if fi, err := os.Stat(filepath.Join(top, filepath.FromSlash(rel))); err != nil || !fi.Mode().IsRegular() {
			found = append(found, fmt.Sprintf("%s is listed in %s and is not a file", rel, listName))
		}
	}
	slices.Sort(found)
	return found
}

func TestHostCodeStartsAndWritesOnlyThroughRunner(t *testing.T) {
	found, files, err := hostViolations(modRoot)
	if err != nil {
		t.Fatal(err)
	}
	if files < 5 {
		t.Fatalf("only %d source files scanned: the roots moved", files)
	}
	for _, f := range found {
		t.Errorf("%s directly; go through runner.Host", f)
	}
	rawFiles := map[string]string{}
	for rel, c := range rawCallExempt {
		rawFiles[rel] = c.why
	}
	for _, f := range slices.Concat(staleEntries(modRoot, "writesOwnTree", writesOwnTree), staleEntries(modRoot, "readsByOpen", readsByOpen),
		staleEntries(modRoot, "opensTerminal", opensTerminal),
		staleEntries(modRoot, "execExempt", execExempt), staleEntries(modRoot, "rawCallExempt", rawFiles)) {
		t.Error(f)
	}
}

func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	top := t.TempDir()
	for _, r := range append([]string{hostDir}, binaries...) {
		if err := os.MkdirAll(filepath.Join(top, r), 0o755); err != nil { //nolint:gosec // G301: a fixture
			t.Fatal(err)
		}
	}
	for rel, src := range files {
		p := filepath.Join(top, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil { //nolint:gosec // G301: a fixture
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return top
}

func check(t *testing.T, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d findings, want %d: %q", len(got), len(want), got)
	}
	for i := range want {
		if !strings.Contains(got[i], want[i]) {
			t.Errorf("finding %d is %q, want it to contain %q", i, got[i], want[i])
		}
	}
}

const (
	imp       = modPath + "/"
	applyHead = "package main\n\nimport (\n"
)

func TestHostGuardFindsEachPatternAndNothingInnocent(t *testing.T) {
	for _, c := range []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"an exec import", map[string]string{"internal/host/a/a.go": "package a\n\nimport \"os/exec\"\n\nvar _ = exec.Command\n"},
			[]string{"a.go:3 imports os/exec"}},
		{"a signal and a process start", map[string]string{"internal/host/a/a.go": "package a\n\nimport (\n\t\"os\"\n\t\"syscall\"\n\n\t\"golang.org/x/sys/unix\"\n)\n\nvar _ = []any{syscall.Kill, os.StartProcess, unix.Exec}\n"},
			[]string{"a.go:10 uses syscall.Kill", "a.go:10 uses os.StartProcess", "a.go:10 uses unix.Exec"}},
		{"thread and pidfd signals", map[string]string{"internal/host/a/a.go": "package a\n\nimport \"golang.org/x/sys/unix\"\n\nvar _ = []any{unix.Tgkill, unix.PidfdSendSignal}\n"},
			[]string{"a.go:5 uses unix.Tgkill", "a.go:5 uses unix.PidfdSendSignal"}},
		{"raw system calls", map[string]string{"internal/host/a/a.go": "package a\n\nimport (\n\t\"syscall\"\n\n\t\"golang.org/x/sys/unix\"\n)\n\nvar _ = []any{syscall.Syscall, syscall.RawSyscall, unix.Syscall, unix.RawSyscall6}\n"},
			[]string{"a.go:9 uses syscall.Syscall", "a.go:9 uses syscall.RawSyscall", "a.go:9 uses unix.Syscall", "a.go:9 uses unix.RawSyscall6"}},
		{"a raw call of an exempt file other than its own", map[string]string{"internal/host/rootowned/acl_freebsd.go": "package rootowned\n\nimport \"golang.org/x/sys/unix\"\n\nvar _, _, _ = unix.Syscall(unix.SYS___ACL_GET_LINK, 0, 0, 0)\nvar _, _, _ = unix.Syscall(unix.SYS_KILL, 0, 0, 0)\n"},
			[]string{"acl_freebsd.go:6 uses unix.Syscall"}},
		{"a Syscall6 of an exempt file outside the host tree other than its own", map[string]string{"internal/client/readagent/protect_freebsd.go": "package readagent\n\nimport \"golang.org/x/sys/unix\"\n\nvar _, _, _ = unix.Syscall6(unix.SYS_PROCCTL, 0, 0, 0, 0, 0)\nvar _, _, _ = unix.Syscall6(unix.SYS_KILL, 0, 0, 0, 0, 0)\n"},
			[]string{"protect_freebsd.go:6 uses unix.Syscall6"}},
		{"fd-relative and fd-based changes", map[string]string{"internal/host/a/a.go": "package a\n\nimport (\n\t\"syscall\"\n\n\t\"golang.org/x/sys/unix\"\n)\n\nvar _ = []any{syscall.Unlinkat, unix.Openat, syscall.Fchmod, unix.Fchown}\n"},
			[]string{"a.go:9 uses syscall.Unlinkat", "a.go:9 uses unix.Openat", "a.go:9 uses syscall.Fchmod", "a.go:9 uses unix.Fchown"}},
		{"the os root calls and CopyFS", map[string]string{"internal/host/a/a.go": "package a\n\nimport \"os\"\n\nvar _ = []any{os.OpenRoot, os.OpenInRoot, os.CopyFS}\n"},
			[]string{"a.go:5 uses os.OpenRoot", "a.go:5 uses os.OpenInRoot", "a.go:5 uses os.CopyFS"}},
		{"file changes, aliased or not", map[string]string{"internal/host/a/a.go": "package a\n\nimport (\n\t\"io/ioutil\"\n\to \"os\"\n\t\"syscall\"\n)\n\nvar _ = []any{o.Rename, ioutil.TempFile, syscall.Unlink, o.WriteFile}\n"},
			[]string{"a.go:9 uses o.Rename", "a.go:9 uses ioutil.TempFile", "a.go:9 uses syscall.Unlink", "a.go:9 uses o.WriteFile"}},
		{"a plugin and a CGI handler", map[string]string{"internal/host/a/a.go": "package a\n\nimport (\n\t\"net/http/cgi\"\n\t\"plugin\"\n)\n\nvar _ = []any{cgi.Handler{}, plugin.Open}\n"},
			[]string{"a.go:4 imports net/http/cgi", "a.go:5 imports plugin"}},
		{"a dot import", map[string]string{"internal/host/a/a.go": "package a\n\nimport . \"os\"\n"},
			[]string{"a.go:3 dot-imports os"}},
		{"cgo", map[string]string{"internal/host/a/a.go": "package a\n\n// #include <stdlib.h>\nimport \"C\"\n"},
			[]string{"a.go:4 imports C"}},
		{"assembly and C beside the Go files", map[string]string{"internal/host/a/a.go": "package a\n", "internal/host/a/b.s": "", "internal/host/a/c.c": ""},
			[]string{"internal/host/a/b.s is a source", "internal/host/a/c.c is a source"}},
		{"a file under Tilism Access's own tree may write but not run", map[string]string{"internal/host/scratch/scratch.go": "package scratch\n\nimport (\n\t\"os\"\n\t\"syscall\"\n)\n\nvar _ = []any{os.MkdirAll, syscall.Kill}\n"},
			[]string{"scratch.go:8 uses syscall.Kill"}},
		{"a package a binary imports, through another package", map[string]string{
			"cmd/tlmaccess-apply/main.go": applyHead + "\t_ \"" + imp + "pkg/y\"\n)\n",
			"pkg/y/y.go":                  "package y\n\nimport _ \"" + imp + "pkg/x\"\n",
			"pkg/x/x.go":                  "package x\n\nimport \"os/exec\"\n\nvar _ = exec.Command\n",
			"pkg/x/x.s":                   "",
		}, []string{"pkg/x/x.s is a source", "pkg/x/x.go:3 imports os/exec"}},
		{"the one file that may run a process, and a neighbour that may not", map[string]string{
			"cmd/tlmaccess-apply/main.go": applyHead + "\t_ \"" + imp + "pkg/sshsig\"\n)\n",
			"pkg/sshsig/openssh.go":       "package sshsig\n\nimport (\n\t\"os\"\n\t\"os/exec\"\n)\n\nvar _ = []any{exec.Command, os.OpenRoot, os.Remove}\n",
			"pkg/sshsig/other.go":         "package sshsig\n\nimport \"os/exec\"\n\nvar _ = exec.Command\n",
		}, []string{"pkg/sshsig/other.go:3 imports os/exec"}},
		{"a subpackage of the seam, and a test-support name elsewhere, are judged", map[string]string{
			"internal/host/runner/sub/s.go":      "package sub\n\nimport \"os/exec\"\n\nvar _ = exec.Command\n",
			"internal/host/b/rootownedtest/x.go": "package rootownedtest\n\nimport \"os\"\n\nvar _ = os.MkdirTemp\n",
		}, []string{"internal/host/b/rootownedtest/x.go:5 uses os.MkdirTemp", "internal/host/runner/sub/s.go:3 imports os/exec"}},
		{"reads, comments, strings, tests, the seam, test support and packages nothing imports", map[string]string{
			"internal/host/a/a.go":                       "package a\n\nimport \"os\"\n\n// os.WriteFile and \"os/exec\" in a comment\nvar _ = []any{os.ReadFile, os.Stat, os.Open, \"os/exec\"}\n",
			"internal/host/a/a_test.go":                  "package a\n\nimport \"os\"\n\nvar _ = os.WriteFile\n",
			"internal/host/runner/r.go":                  "package runner\n\nimport \"os/exec\"\n\nvar _ = exec.Command\n",
			"internal/host/runner/runnertest/f.go":       "package runnertest\n\nimport \"os/exec\"\n\nvar _ = exec.Command\n",
			"internal/host/rootowned/rootownedtest/x.go": "package rootownedtest\n\nimport \"os\"\n\nvar _ = os.MkdirTemp\n",
			"pkg/unreached/u.go":                         "package unreached\n\nimport \"os/exec\"\n\nvar _ = exec.Command\n",
		}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			found, _, err := hostViolations(tree(t, c.files))
			if err != nil {
				t.Fatal(err)
			}
			check(t, found, c.want)
		})
	}
}
