package accounts

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

type tree struct {
	t                *testing.T
	root, bin, loose string
}

// newTree is a tree under a short directory whose name holds no character of shell syntax, which a command line is
// refused for.
func newTree(t *testing.T) tree {
	t.Helper()
	d, err := os.MkdirTemp("", "tree-") //nolint:usetesting // t.TempDir's name copies the row name, which may hold "#"
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	tr := tree{t: t, root: d, bin: filepath.Join(d, "bin"), loose: filepath.Join(d, "loose")}
	for dir, mode := range map[string]os.FileMode{tr.bin: 0o755, tr.loose: 0o777} {
		if err := os.Mkdir(dir, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
	}
	return tr
}

func (tr tree) file(dir, name, content string, mode os.FileMode) string {
	tr.t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		tr.t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		tr.t.Fatal(err)
	}
	return p
}

func (tr tree) dir(rel string) string {
	tr.t.Helper()
	p := filepath.Join(tr.root, rel)
	if err := os.MkdirAll(p, 0o755); err != nil { //nolint:gosec // G301: a closed directory, as a project's is
		tr.t.Fatal(err)
	}
	return p
}

func (tr tree) link(dir, name, target string) string {
	tr.t.Helper()
	p := filepath.Join(dir, name)
	if err := os.Symlink(target, p); err != nil {
		tr.t.Fatal(err)
	}
	return p
}

func (tr tree) program(name string) string { return tr.file(tr.bin, name, "\x7fELF", 0o755) }

func (tr tree) script(name, line string) string { return tr.file(tr.bin, name, line+"\n", 0o755) }

const shebangMax = 512

func shebangOf(interpreter string, n int) string {
	return "#!" + interpreter + " -" + strings.Repeat("u", n-len("#!"+interpreter+" -\n"))
}

func TestSudoPathProblemRefusesWhatSomeoneOtherThanRootCanReplaceOrTheCallerChooses(t *testing.T) {
	for _, row := range []struct {
		name    string
		command func(tr tree) string
		want    string
		hide    string
	}{
		{name: "a program in a directory that others can write", command: func(tr tree) string {
			return tr.file(tr.loose, "run", "\x7fELF", 0o755)
		}, want: "world-writable"},
		{name: "an interpreter whose script others can write", command: func(tr tree) string {
			return tr.program("python3") + " " + tr.file(tr.bin, "job.py", "", 0o666)
		}, want: "world-writable"},
		{name: "a script by a relative path", command: func(tr tree) string { return tr.program("python3") + " job.py" }, want: "relative path"},
		{name: "a script whose name is a number", command: func(tr tree) string { return tr.program("bash") + " 5" }, want: "relative path"},
		{name: "a shell's -e, which is not inline code, before a relative script", command: func(tr tree) string {
			return tr.program("sh") + " -e deploy.sh"
		}, want: "relative path"},
		{name: "an option that the interpreter's table does not know", command: func(tr tree) string {
			return tr.program("bash") + " -i " + tr.program("job")
		}, want: "does not know"},
		{name: "a value that may change what runs", command: func(tr tree) string {
			return tr.program("python3") + " -X dev " + tr.program("job")
		}, want: "does not judge"},
		{name: "a module by name, glued to its option", command: func(tr tree) string { return tr.program("python3.12") + " -mfoo" }, want: "module"},
		{name: "a path option with a value glued on that others can write", command: func(tr tree) string {
			return tr.program("perl") + " -I" + tr.loose + " " + tr.program("job")
		}, want: "world-writable"},
		{name: "a path option with a relative value glued on", command: func(tr tree) string {
			return tr.program("perl") + " -Ilib " + tr.program("job")
		}, want: "relative path"},
		{name: "inline code that finds modules from the working directory", command: func(tr tree) string {
			return tr.program("python3") + " -c pass"
		}, want: "working directory"},
		{name: "a program that loads code from its working directory at every start", command: func(tr tree) string {
			return tr.program("gdb") + " -batch"
		}, want: "working directory"},
		{name: "a -c command line that is a file others can write", command: func(tr tree) string {
			return tr.program("sh") + " -c " + tr.file(tr.bin, "job", "", 0o666)
		}, want: "world-writable"},
		{name: "a #! interpreter of a -c command line, which others can write", command: func(tr tree) string {
			return tr.program("sh") + " -c " + tr.script("job", "#!"+tr.file(tr.loose, "python3", "\x7fELF", 0o755))
		}, want: "world-writable"},
		{name: "a runner's program, judged by its own table", command: func(tr tree) string {
			return tr.program("nice") + " " + tr.program("perl") + " -Ilib " + tr.program("job")
		}, want: "relative path"},
		{name: "a #! interpreter of the program that a runner starts, which others can write", command: func(tr tree) string {
			return tr.program("nice") + " " + tr.script("job", "#!"+tr.file(tr.loose, "python3", "\x7fELF", 0o755))
		}, want: "world-writable"},
		{name: "a program outside the table that a runner gives more words from its input", command: func(tr tree) string {
			return tr.program("xargs") + " " + tr.program("cp")
		}, want: "from its input"},
		{name: "a runner that runs a program by name when it names none", command: func(tr tree) string {
			tr.script("echo", "#!"+tr.file(tr.loose, "sh", "\x7fELF", 0o755))
			return tr.program("xargs")
		}, want: "world-writable"},
		{name: "a busybox applet, judged by its own table", command: func(tr tree) string {
			return tr.program("busybox") + " sh -e deploy"
		}, want: "relative path"},
		{name: "a file in run-parts' directory that others can write", command: func(tr tree) string {
			dir := filepath.Join(tr.bin, "parts")
			if err := os.Mkdir(dir, 0o755); err != nil { //nolint:gosec // G301: a closed directory, as run-parts' are
				tr.t.Fatal(err)
			}
			tr.file(dir, "job", "", 0o666)
			return tr.program("run-parts") + " " + dir
		}, want: "world-writable"},
		{name: "a script's own #! line, which its interpreter reads for switches", command: func(tr tree) string {
			perl := tr.program("perl")
			return perl + " " + tr.script("job.pl", "#!"+perl+" -I"+tr.loose)
		}, want: "world-writable"},
		{name: "a #! line whose words the refusal does not quote", command: func(tr tree) string {
			return tr.script("job", "#!"+tr.program("env")+" PYTHONPATH=x")
		}, want: "assignment", hide: "PYTHONPATH"},
		{name: "a #! command line with shell syntax", command: func(tr tree) string {
			return tr.script("job", "#!"+tr.program("flock")+" -cid;id")
		}, want: "shell syntax"},
		{name: "a #! interpreter by a relative path", command: func(tr tree) string { return tr.script("job", "#!bin/python3") }, want: "relative path"},
		{name: "a #! line that names no interpreter", command: func(tr tree) string { return tr.script("job", "#!") }, want: "names no interpreter"},
		{name: "a #! line longer than the kernel reads", command: func(tr tree) string {
			return tr.script("job", shebangOf(tr.program("sh"), shebangMax+1))
		}, want: "longer than the 512 bytes"},
		{name: "a loop of #! interpreters", command: func(tr tree) string {
			tr.script("b", "#!"+filepath.Join(tr.bin, "a"))
			return tr.script("a", "#!"+filepath.Join(tr.bin, "b"))
		}, want: "more than 4 #! interpreters"},
		{name: "a script that cannot be read for its #! line", command: func(tr tree) string {
			return tr.file(tr.bin, "job", "#!/bin/sh\n", 0o000)
		}, want: "cannot be read"},
		{name: "no command", command: func(tree) string { return "" }, want: "empty"},
		{name: "a word of a program outside the table, which others can write, named with the program", command: func(tr tree) string {
			return tr.program("cp") + " " + tr.file(tr.bin, "notes", "", 0o666) + " " + filepath.Join(tr.bin, "copy")
		}, want: "bin/cp is outside the table"},
		{name: "a word of a program outside the table with a path that does not start it", command: func(tr tree) string {
			return tr.program("cp") + " -tbin/x " + tr.program("job")
		}, want: "relative path"},
		{name: "a directory word of a program outside the table, with a file below it that others can write", command: func(tr tree) string {
			dir := filepath.Join(tr.bin, "src")
			if err := os.Mkdir(dir, 0o755); err != nil { //nolint:gosec // G301: a closed directory, as a project's is
				tr.t.Fatal(err)
			}
			tr.file(dir, "Makefile", "", 0o666)
			return tr.program("make") + " -C " + dir
		}, want: "Makefile is world-writable"},
		{name: "an interpreter given no script, inline code or command line, which reads its code from its input", command: func(tr tree) string {
			return tr.program("psql") + " mydb"
		}, want: "from the caller's input"},
		{name: "a database given only commands after which it reads SQL from its input", command: func(tr tree) string {
			return tr.program("sqlite3") + " -cmd .tables " + tr.file(tr.bin, "app.db", "", 0o644)
		}, want: "from the caller's input"},
		{name: "a debugger given commands without -batch, which then waits at its prompt", command: func(tr tree) string {
			return tr.program("gdb") + " -nx -ex run " + tr.program("job")
		}, want: "from the caller's input"},
		{name: "a debugger given a program to start without -batch, which then waits at its prompt", command: func(tr tree) string {
			return tr.program("gdb") + " -nx --args " + tr.program("job")
		}, want: "from the caller's input"},
		{name: "a debugger's program after its commands, which others can write", command: func(tr tree) string {
			return tr.program("gdb") + " -nx -batch -ex run " + tr.file(tr.loose, "job", "\x7fELF", 0o755)
		}, want: "world-writable"},
		{name: "a search list with an element that ld.so expands", command: func(tr tree) string {
			return tr.program("ld-linux-x86-64.so.2") + " --library-path " + tr.bin + "/$LIB " + tr.program("job")
		}, want: "search list"},
		{name: "a word of a busybox applet outside the table, which others can write", command: func(tr tree) string {
			return tr.program("busybox") + " cp " + tr.file(tr.loose, "src", "", 0o644) + " " + filepath.Join(tr.bin, "copy")
		}, want: "busybox cp is outside the table"},
		{name: "a unit file by path, which others can write", command: func(tr tree) string {
			return tr.program("systemctl") + " link " + tr.file(tr.loose, "job.service", "", 0o644)
		}, want: "world-writable"},
		{name: "an environment assignment that env makes for its command", command: func(tr tree) string {
			return tr.program("env") + " LD_PRELOAD=" + tr.loose + "/x.so " + tr.program("job")
		}, want: "assignment"},
		{name: "env's split string, whose later operands join the command it runs", command: func(tr tree) string {
			return tr.program("env") + " -S " + tr.program("nice") + " " + tr.file(tr.loose, "job", "\x7fELF", 0o755)
		}, want: "does not judge"},
		{name: "expect's command, after which it runs a command file that others can write", command: func(tr tree) string {
			return tr.program("expect") + " -c x " + tr.file(tr.loose, "job.exp", "", 0o644)
		}, want: "world-writable"},
		{name: "expect's command, after which it reads the script from the caller's input", command: func(tr tree) string {
			return tr.program("expect") + " -c x -"
		}, want: "relative path"},
		{name: "a search list with an empty element, which is the working directory", command: func(tr tree) string {
			return tr.program("java") + " -cp " + tr.bin + ": -jar " + tr.file(tr.bin, "app.jar", "", 0o644)
		}, want: "search list"},
		{name: "a search list with an element that java expands", command: func(tr tree) string {
			return tr.program("java") + " -cp " + tr.bin + "/* -jar " + tr.file(tr.bin, "app.jar", "", 0o644)
		}, want: "search list"},
		{name: "a later element of a search list, which others can write", command: func(tr tree) string {
			return tr.program("ld-linux-x86-64.so.2") + " --library-path " + tr.bin + ":" + tr.loose + " " + tr.program("job")
		}, want: "world-writable"},
		{name: "a file below a directory that a path option loads, which others can write", command: func(tr tree) string {
			dir := filepath.Join(tr.bin, "lib", "Foo")
			if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: closed directories, as a module tree is
				tr.t.Fatal(err)
			}
			tr.file(dir, "Bar.pm", "", 0o666)
			return tr.program("perl") + " -I" + filepath.Join(tr.bin, "lib") + " " + tr.program("job")
		}, want: "Bar.pm is world-writable"},
		{name: "a directory that a path option loads, with more entries than the walk meets", command: func(tr tree) string {
			old := maxLoaded
			maxLoaded = 2
			tr.t.Cleanup(func() { maxLoaded = old })
			for _, n := range []string{"a", "b", "c"} {
				tr.file(tr.bin, n+".pm", "", 0o644)
			}
			return tr.program("perl") + " -I" + tr.bin + " " + tr.program("job")
		}, want: "more than 2 entries"},
		{name: "a script that is a directory", command: func(tr tree) string {
			dir := filepath.Join(tr.bin, "app")
			if err := os.Mkdir(dir, 0o755); err != nil { //nolint:gosec // G301: a closed directory, as an app's is
				tr.t.Fatal(err)
			}
			return tr.program("python3") + " " + dir
		}, want: "not a regular file"},
		{name: "a module that python finds beside its script, which others can write", command: func(tr tree) string {
			opt := tr.dir("opt")
			tr.file(opt, "helper.py", "", 0o666)
			return tr.program("python3") + " " + tr.file(opt, "job.py", "", 0o644)
		}, want: "helper.py is world-writable"},
		{name: "a module beside the resolved path of a python script that is a link, which others can write", command: func(tr tree) string {
			real := tr.dir("real")
			tr.file(real, "helper.py", "", 0o666)
			return tr.program("python3") + " " + tr.link(tr.dir("opt"), "link.py", tr.file(real, "job.py", "", 0o644))
		}, want: "helper.py is world-writable"},
		{name: "a module that node finds in a node_modules above its script, which others can write", command: func(tr tree) string {
			tr.file(tr.dir("opt/node_modules/x"), "index.js", "", 0o666)
			return tr.program("node") + " " + tr.file(tr.dir("opt/app"), "main.js", "", 0o644)
		}, want: "index.js is world-writable"},
		{name: "a package.json above a node script, which others can write", command: func(tr tree) string {
			opt := tr.dir("opt")
			tr.file(opt, "package.json", "", 0o666)
			return tr.program("node") + " " + tr.file(tr.dir("opt/app"), "main.js", "", 0o644)
		}, want: "package.json is world-writable"},
		{name: "a file that php includes from beside its script, which others can write", command: func(tr tree) string {
			opt := tr.dir("opt")
			tr.file(opt, "inc.php", "", 0o666)
			return tr.program("php") + " " + tr.file(opt, "job.php", "", 0o644)
		}, want: "inc.php is world-writable"},
		{name: "a module beside a script that a #! line gives to python, which others can write", command: func(tr tree) string {
			opt := tr.dir("opt")
			tr.file(opt, "helper.py", "", 0o666)
			return tr.file(opt, "job", "#!"+tr.program("python3")+"\n", 0o755)
		}, want: "helper.py is world-writable"},
		{name: "the directories that node finds modules in beside 1 script, which fit the walk alone and not together", command: func(tr tree) string {
			old := maxLoaded
			maxLoaded = 2
			tr.t.Cleanup(func() { maxLoaded = old })
			tr.file(tr.dir("opt/node_modules/x"), "index.js", "", 0o644)
			return tr.program("node") + " " + tr.file(tr.dir("opt/app"), "main.js", "", 0o644)
		}, want: "more than 2 entries"},
		{name: "a node script by a name without its extension, for which node runs a file that others can write", command: func(tr tree) string {
			app := tr.dir("opt/app")
			tr.file(app, "main.js", "", 0o666)
			return tr.program("node") + " " + filepath.Join(app, "main")
		}, want: "name the file node runs"},
		{name: "a module that node reaches through a link, beside whose target a node_modules file can be written", command: func(tr tree) string {
			shared := tr.dir("srv/shared")
			tr.file(tr.dir("srv/shared/lib"), "index.js", "", 0o644)
			tr.file(tr.dir("srv/shared/node_modules/dep"), "index.js", "", 0o666)
			tr.link(tr.dir("opt/app/node_modules"), "lib", filepath.Join(shared, "lib"))
			return tr.program("node") + " " + tr.file(tr.dir("opt/app"), "main.js", "", 0o644)
		}, want: "dep/index.js is world-writable"},
		{name: "a node_modules above a node script that is a link, in whose target's parent a module can be written", command: func(tr tree) string {
			tr.file(tr.dir("srv/mono/node_modules/dep"), "index.js", "", 0o644)
			tr.file(tr.dir("srv/node_modules/supports-color"), "index.js", "", 0o666)
			tr.link(tr.dir("opt/app"), "node_modules", tr.dir("srv/mono/node_modules"))
			return tr.program("node") + " " + tr.file(tr.dir("opt/app/bin"), "main.js", "", 0o644)
		}, want: "supports-color/index.js is world-writable"},
		{name: "a module file that node reaches through a link, beside whose target a node_modules file can be written", command: func(tr tree) string {
			shared := tr.dir("srv/shared")
			tr.file(shared, "helper.js", "", 0o644)
			tr.file(tr.dir("srv/node_modules/dep"), "index.js", "", 0o666)
			tr.link(tr.dir("opt/app"), "helper.js", filepath.Join(shared, "helper.js"))
			return tr.program("node") + " " + tr.file(tr.dir("opt/app"), "main.js", "", 0o644)
		}, want: "dep/index.js is world-writable"},

		{name: "a closed script with words", command: func(tr tree) string {
			return tr.script("job", "#!"+tr.program("sh")+" -e") + " now 5"
		}},
		{name: "a program outside the table whose words are names and closed paths", command: func(tr tree) string {
			return tr.program("cp") + " -a " + tr.file(tr.bin, "notes", "", 0o644) + " " + filepath.Join(tr.bin, "copy")
		}},
		{name: "a unit by name", command: func(tr tree) string { return tr.program("systemctl") + " restart nginx --no-block" }},
		{name: "a script whose #! interpreter others can write, which python reads as a comment", command: func(tr tree) string {
			return tr.program("python3") + " " + tr.script("job.py", "#!"+tr.file(tr.loose, "python3", "\x7fELF", 0o755))
		}},
		{name: "a -c command line of an absolute program", command: func(tr tree) string {
			return tr.program("sh") + " -c " + tr.program("job")
		}},
		{name: "a search list of closed directories", command: func(tr tree) string {
			return tr.program("java") + " -cp " + tr.bin + ":" + tr.bin + " -jar " + tr.file(tr.bin, "app.jar", "", 0o644)
		}},
		{name: "an interpreter with a closed script and a number after it", command: func(tr tree) string {
			return tr.program("bash") + " " + tr.program("job") + " 5"
		}},
		{name: "inline code of a program that finds no module from its working directory", command: func(tr tree) string { return tr.program("perl") + " -e 1" }},
		{name: "inline code that keeps the working directory off its search path", command: func(tr tree) string {
			return tr.program("python3") + " -I -c pass"
		}},
		{name: "a path option with a closed value", command: func(tr tree) string {
			return tr.program("perl") + " -I" + tr.bin + " " + tr.program("job")
		}},
		{name: "a runner's program by a bare name, found in the drop-in's secure_path", command: func(tr tree) string {
			tr.program("job")
			return tr.program("nice") + " job"
		}},
		{name: "an interpreter whose script finds its own interpreter in the drop-in's secure_path", command: func(tr tree) string {
			return tr.program("python3") + " " + tr.script("job.py", "#!"+tr.program("env")+" python3")
		}},
		{name: "a database with a closed script", command: func(tr tree) string {
			return tr.program("psql") + " -f " + tr.file(tr.bin, "job.sql", "", 0o644) + " mydb"
		}},
		{name: "a debugger given commands and -batch, after which it reads no more", command: func(tr tree) string {
			return tr.program("gdb") + " -nx -ex run -batch " + tr.program("job")
		}},
		{name: "a directory word of a program outside the table, whose files are closed", command: func(tr tree) string {
			tr.file(tr.bin, "Makefile", "", 0o644)
			return tr.program("make") + " -C " + tr.bin
		}},
		{name: "a program that is not there yet in a closed directory", command: func(tr tree) string { return filepath.Join(tr.bin, "later") }},
		{name: "a #! line whose words after the interpreter are 1 argument, as the kernel passes them", command: func(tr tree) string {
			return tr.script("job", "#!"+tr.program("env")+" "+tr.program("python3")+" job.py")
		}},
		{name: "a #! line that the kernel reads whole", command: func(tr tree) string {
			return tr.script("job", shebangOf(tr.program("sh"), shebangMax))
		}},
		{name: "python with a script directory that it keeps off its search path", command: func(tr tree) string {
			opt := tr.dir("opt")
			tr.file(opt, "helper.py", "", 0o666)
			return tr.program("python3") + " -I " + tr.file(opt, "job.py", "", 0o644)
		}},
		{name: "a python script beside a link to its own directory, as /usr/bin/X11 is", command: func(tr tree) string {
			opt := tr.dir("opt")
			tr.link(opt, "X11", ".")
			return tr.program("python3") + " " + tr.file(opt, "job.py", "", 0o644)
		}},
		{name: "a python script beside links whose targets' directories hold more than the walk's budget, which python never reads", command: func(tr tree) string {
			old := maxLoaded
			maxLoaded = 3
			tr.t.Cleanup(func() { maxLoaded = old })
			far := tr.dir("far")
			for _, name := range []string{"a", "b", "c", "d"} {
				tr.file(far, name, "", 0o755)
			}
			opt := tr.dir("opt")
			tr.link(opt, "ip", filepath.Join(far, "a"))
			return tr.program("python3") + " " + tr.file(opt, "job.py", "", 0o644)
		}},
		{name: "a node script that names its file, with closed modules and package.json on its chain", command: func(tr tree) string {
			opt := tr.dir("opt")
			tr.file(opt, "package.json", "{}", 0o644)
			tr.file(tr.dir("opt/node_modules/x"), "index.js", "", 0o644)
			return tr.program("node") + " " + tr.file(tr.dir("opt/app"), "main.js", "", 0o644)
		}},
		{name: "perl, which finds no module beside its script", command: func(tr tree) string {
			opt := tr.dir("opt")
			tr.file(opt, "helper.pm", "", 0o666)
			return tr.program("perl") + " " + tr.file(opt, "job.pl", "", 0o644)
		}},
		{name: "a socket, which is never opened", command: func(tr tree) string {
			p := filepath.Join(tr.bin, "sock")
			if err := unix.Mknod(p, unix.S_IFSOCK|0o644, 0); err != nil {
				tr.t.Fatal(err)
			}
			return p
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			tr := newTree(t)
			command := row.command(tr)
			got := sudoPathProblem(command, []string{tr.bin}, shebangMax)
			if row.want == "" && got != "" || !strings.Contains(got, row.want) || row.hide != "" && strings.Contains(got, row.hide) {
				t.Errorf("sudoPathProblem(%q) = %q; want %q, without %q", command, got, row.want, row.hide)
			}
		})
	}
}
