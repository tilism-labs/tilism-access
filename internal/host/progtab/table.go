package progtab

import "strings"

type set struct {
	kind  Kind
	names string
}

func options(sets ...set) map[string]Kind {
	out := map[string]Kind{}
	for _, s := range sets {
		for _, n := range strings.Fields(s.names) {
			out[n] = s.kind
		}
	}
	return out
}

func with(p Program, sets ...set) Program {
	all := []set{}
	for n, k := range p.Options {
		all = append(all, set{k, n})
	}
	p.Options = options(append(all, sets...)...)
	return p
}

var scripted = []Kind{Script, Value}

// Only the options that change nothing about what runs are Flags. A shell that reads a startup file from $HOME (zsh,
// csh, fish) reads the run-as user's, since sudo's env_reset sets HOME to it.
var (
	shell = Program{Syntax: Shell, Operands: scripted, Options: options(
		set{Flag, "-a -b -C -e -f -h -m -n -p -u -v -x"},
		set{Value, "-o +o"},
		set{Command, "-c"},
	)}
	bash = with(shell,
		set{Flag, "-B -E -H -k -P -r -t -T --norc --noprofile --posix --restricted --noediting --verbose"},
		set{Value, "-O +O"},
		set{Path, "--rcfile --init-file"},
	)
	csh    = Program{Syntax: Getopt, Operands: scripted, Options: options(set{Flag, "-b -e -f -n -v -V -x -X"}, set{Command, "-c"})}
	python = Program{Syntax: Getopt, Operands: scripted, FromCWD: Inline, Beside: ResolvedDir, CodeEnds: true, Options: options(
		set{Flag, "-b -B -d -E -h -O -q -R -s -S -u -v -V -x --help --version"},
		set{Isolate, "-I -P"},
		set{Unjudged, "-W -X --check-hash-based-pycs"},
		set{Code, "-c"},
		set{Module, "-m"},
	)}
	node = Program{Syntax: Words, Operands: scripted, FromCWD: Inline, Beside: ModuleChain, FromTarget: true, Extensions: true, Options: options(
		set{Flag, "-v --version --no-warnings --trace-warnings -c --check"},
		set{Path, "-r --require --import"},
		set{Code, "-e --eval -p --print"},
	)}
	awk  = Program{Syntax: Getopt, Operands: []Kind{Code, Value}, Options: options(set{Value, "-v -F"}, set{Script, "-f"})}
	gawk = with(awk,
		set{Flag, "-b -c -C -g -h -M -n -N -O -P -r -s -S -t -V --posix --traditional --sandbox --version --help"},
		set{Script, "-E --file --exec"},
		set{Code, "-e --source"},
		set{Path, "-i --include -l --load"},
	)
	lua = Program{Syntax: Getopt, Operands: scripted, FromCWD: Inline, Options: options(
		set{Flag, "-v -E -W"}, set{Code, "-e"}, set{Module, "-l"},
	)}
	tcl  = Program{Syntax: Words, Operands: scripted, Options: options(set{Value, "-encoding"})}
	ldso = Program{Syntax: Words, Operands: []Kind{Starts}, Options: options(
		set{Flag, "--list --verify --inhibit-cache --list-tunables --help --version"},
		set{Value, "--argv0 --inhibit-rpath --glibc-hwcaps-mask --glibc-hwcaps-prepend"},
		set{List, "--library-path --preload --audit"},
	)}
	// FreeBSD's su reads -c as a login class, which the table reads as a command line, so a reader only ever refuses
	// more.
	su = Program{Syntax: Getopt, Operands: []Kind{Value, Starts}, Permutes: true, Dash: true, Options: options(
		set{Flag, "-l --login -m -p --preserve-environment -P --pty -f --fast"},
		set{Value, "-g --group -G --supp-group -w --whitelist-environment"},
		set{Runs, "-s --shell"},
		set{Command, "-c --command"},
	)}
	// opaque is a program that reads its words in a command language of its own, which no table reads, so any word is
	// unknown to it.
	opaque = Program{Syntax: Words}
)

func runner(operands int, sets ...set) Program {
	kinds := make([]Kind, operands, operands+1)
	for i := range kinds {
		kinds[i] = Value
	}
	return Program{Syntax: Getopt, Operands: append(kinds, Starts), Options: options(sets...)}
}

var rtld = Program{Syntax: Getopt, Operands: []Kind{Starts}, Options: options(set{Flag, "-u -v"}, set{Value, "-f"}, set{Runs, "-b"})}

const (
	gdbCode  = "-ex --ex -eval-command --eval-command -iex --iex -init-eval-command --init-eval-command"
	gdbArgs  = "-args --args"
	gdbBatch = "-batch --batch"
)

var table = map[string]Program{
	"sh": shell, "dash": shell, "ash": shell, "hush": shell, "ksh": shell, "mksh": shell, "zsh": shell, "bash": bash,
	"csh": csh, "tcsh": csh,
	"fish": {Syntax: Getopt, Operands: scripted, Options: options(
		set{Flag, "-n --no-execute -N --no-config -P --private"}, set{Command, "-c --command"},
	)},

	"python": python, "pypy": python, "platform-python": python,
	"perl": {Syntax: Getopt, Operands: scripted, Shebang: true, Options: options(
		set{Flag, "-a -c -h -n -p -s -t -T -u -U -v -w -W -X -V"},
		set{Glued, "-0 -l -i -x -C -F -D"},
		set{Path, "-I"},
		set{Code, "-e -E"},
		set{Module, "-M -m"},
	)},
	// ruby's and irb's -I split their value at ":" into directories of the load path.
	"ruby": {Syntax: Getopt, Operands: scripted, Shebang: true, Options: options(
		set{Flag, "-a -c -d -l -n -p -s -v -w -y -h --version --help --verbose"},
		set{Glued, "-0 -F -K -W -x"},
		set{Value, "-C -E"},
		set{List, "-I"},
		set{Path, "-r"},
		set{Code, "-e"},
	)},
	"irb": {Syntax: Getopt, Operands: scripted, FromCWD: Always, Options: options(
		set{Flag, "-d --noecho --noverbose"}, set{Isolate, "-f"}, set{List, "-I"}, set{Path, "-r"},
	)},
	"node": node, "nodejs": node,
	"deno": opaque, "bun": opaque,
	// php's include of a bare name falls back to the calling script's directory, and the manual does not say whether php
	// resolves a link at the script first.
	"php": {Syntax: Getopt, Operands: scripted, Beside: EachDir, FromTarget: true, Options: options(
		set{Flag, "-e -H -i -l -m -n -q -s -v"},
		set{Unjudged, "-d"},
		set{Path, "-c -z"},
		set{Script, "-f"},
		set{Code, "-r"},
	)},
	"lua":    lua,
	"luajit": with(lua, set{Glued, "-O"}, set{Unjudged, "-b -j"}),
	"tclsh":  tcl, "expect": {Syntax: Getopt, Operands: scripted, Prompts: []string{"-c"}, Options: options(
		set{Flag, "-d -n -N"}, set{Script, "-f"}, set{Code, "-c"},
	)},
	"wish": with(tcl, set{Flag, "-sync"}, set{Value, "-colormap -display -geometry -name -use -visual"}),
	"awk":  awk, "nawk": awk, "gawk": gawk,
	"mawk": with(awk, set{Unjudged, "-W"}),
	"r": {Syntax: Words, FromCWD: Always, Options: options(
		set{Flag, "--no-save --no-restore --no-echo --quiet -q --silent --slave --no-environ --no-site-file"},
		set{Isolate, "--vanilla --no-init-file"},
		set{Script, "-f --file"},
		set{Code, "-e"},
	)},
	"rscript": {Syntax: Words, Operands: scripted, FromCWD: Always, Options: options(
		set{Flag, "--verbose"}, set{Isolate, "--vanilla --no-init-file"}, set{Code, "-e"},
	)},
	"java": {Syntax: Words, Operands: []Kind{Module, Value}, Options: options(
		set{Flag, "-version -showversion --version --show-version -server"},
		set{List, "-cp -classpath --class-path -p --module-path"},
		set{Script, "-jar"},
	)},
	"jshell": {Syntax: Words, Operands: scripted, Options: options(
		set{Flag, "-q -s -v --no-startup"}, set{List, "--class-path --module-path"}, set{Path, "--startup"},
	)},
	"julia": {Syntax: Getopt, Operands: scripted, Options: options(
		set{Flag, "-q --quiet -v --version"}, set{Path, "-L --load"}, set{Code, "-e --eval -E --print"},
	)},
	"pwsh": {Syntax: Words, Operands: scripted, Options: options(
		set{Flag, "-NoProfile -NonInteractive -NoLogo"}, set{Script, "-File -f"}, set{Code, "-Command -c"},
	)},

	// The plain loaders take code through an option, or an operand that is not their first. gdb waits at its prompt after
	// its -ex commands unless -batch is given, and sqlite3 reads SQL from its input after its -cmd commands unless an
	// operand gives it the SQL.
	"gdb": {Syntax: Words, Operands: []Kind{Path}, FromCWD: Always, Permutes: true,
		Prompts: strings.Fields(gdbCode + " " + gdbArgs), Batch: strings.Fields(gdbBatch),
		Options: options(
			set{Flag, gdbBatch + " -q -quiet --quiet -silent --silent -nh --nh"},
			set{Isolate, "-n -nx --nx"},
			set{Value, "-p --pid"},
			set{Path, "-x --x -command --command -ix --ix -init-command --init-command"},
			set{Code, gdbCode},
			set{Starts, gdbArgs},
		)},
	"sqlite3": {Syntax: Words, Operands: []Kind{Value, Code}, Permutes: true, Prompts: []string{"-cmd"}, Options: options(
		set{Flag, "-batch -bail -readonly -safe -json -csv -line -list -header -noheader"},
		set{Path, "-init"},
		set{Code, "-cmd"},
	)},
	"psql": {Syntax: Getopt, Operands: []Kind{Value}, Permutes: true, Options: options(
		set{Flag, "-a -A -b -e -E -n -q -s -S -t -w -W -x -X -1 --no-psqlrc"},
		set{Value, "-d --dbname -h --host -p --port -U --username"},
		set{Script, "-f --file"},
		set{Code, "-c --command"},
	)},
	"mysql": {Syntax: Getopt, Operands: []Kind{Value}, Permutes: true, Options: options(
		set{Flag, "-B --batch -N --skip-column-names -s --silent -t --table -v --verbose"},
		set{Value, "-h --host -u --user -P --port -D --database -S --socket"},
		set{Path, "--defaults-file --defaults-extra-file"},
		set{Code, "-e --execute"},
	)},

	// The service tools' operands are names unless they name a file, and the unit file or script that a name finds is
	// not judged here, by design: internal/host/rootreach's scans judge it. systemctl's -H runs ssh by name, and its
	// --root and --image change which unit files it acts on.
	"systemctl": {Syntax: Getopt, Operands: []Kind{Name}, Permutes: true, Options: options(
		set{Flag, "-a --all -r --recursive --reverse --after --before -l --full --value --show-types -i --ignore-inhibitors --dry-run -q --quiet --no-warn --wait --no-block --user --system --failed --no-wall --global --no-reload --no-ask-password --runtime -f --force --now --plain --no-pager --no-legend --firmware-setup --read-only --mkdir --marked -T --show-transaction --with-dependencies -h --help --version"},
		set{Value, "-t --type --state -p --property -P --job-mode --check-inhibitors -s --signal --kill-whom --kill-value --what -n --lines -o --output -M --machine -C --capsule --preset-mode --boot-loader-menu --boot-loader-entry --reboot-argument --timestamp --message --when --legend --drop-in"},
		set{Unjudged, "-H --host --root --image --image-policy"},
	)},
	"journalctl": {Syntax: Getopt, Operands: []Kind{Name}, Permutes: true, Options: options(
		set{Flag, "-a --all -f --follow -e --pager-end -r --reverse -x --catalog -q --quiet -m --merge -k --dmesg --utc --no-hostname --no-full -l --full --no-pager --no-tail --show-cursor --disk-usage --list-boots --list-catalog --dump-catalog --flush --rotate --sync --verify --header --system --user -N --fields --list-namespaces --relinquish-var --smart-relinquish-var --truncate-newline --setup-keys --force -h --help --version"},
		set{Glued, "-b --boot -n --lines --case-sensitive"},
		set{Value, "-u --unit --user-unit -t --identifier -T --exclude-identifier -p --priority --facility -g --grep -S --since -U --until -c --cursor --after-cursor -o --output --output-fields -F --field -D --directory -i --file -M --machine --root --image --image-policy --namespace --vacuum-size --vacuum-files --vacuum-time --interval --verify-key"},
		set{Unjudged, "--cursor-file"},
	)},
	"service": {Syntax: Getopt, Operands: []Kind{Name, Value}, Options: options(
		set{Flag, "--status-all --full-restart -h --help --version -d -e -l -r -R -v"}, set{Value, "-j"}, set{Unjudged, "-E"},
	)},

	// env's -S is unjudged because GNU env appends the operands after it to the split command, so judging its value
	// alone would let those operands pass as data.
	"env": runner(0, set{Flag, "-i --ignore-environment -0 --null -v --debug"},
		set{Value, "-u --unset -C --chdir"}, set{Unjudged, "-S --split-string"}),
	"nice":    runner(0, set{Value, "-n --adjustment"}),
	"nohup":   runner(0),
	"chronic": runner(0, set{Flag, "-e -v"}),
	"timeout": runner(1, set{Flag, "--preserve-status --foreground -v --verbose"},
		set{Value, "-s --signal -k --kill-after"}),
	"flock": runner(1, set{Flag, "-s --shared -x -e --exclusive -n --nb --nonblock -u --unlock -o --close -F --no-fork --verbose"},
		set{Value, "-w --timeout -E --conflict-exit-code"}, set{Command, "-c --command"}),
	"lockf":  runner(1, set{Flag, "-k -n -s -w"}, set{Value, "-t"}),
	"ionice": runner(0, set{Flag, "-t --ignore"}, set{Value, "-c --class -n --classdata"}),
	"chrt": runner(1, set{Flag, "-a --all-tasks -b --batch -d --deadline -f --fifo -i --idle -o --other -r --rr -R --reset-on-fork -m --max -v --verbose"},
		set{Value, "-T --sched-runtime -P --sched-period -D --sched-deadline"}),
	"taskset": runner(1, set{Flag, "-a --all-tasks -c --cpu-list"}),
	"stdbuf":  runner(0, set{Value, "-i --input -o --output -e --error"}),
	"setsid":  runner(0, set{Flag, "-c --ctty -f --fork -w --wait"}),
	"systemd-cat": runner(0, set{Flag, "--level-prefix"},
		set{Value, "-t --identifier -p --priority --stderr-priority"}),
	// nsenter enters another mount namespace only with -m or -a, and changes its root or working directory with -r and
	// -w, which the table leaves out, so the paths that its command names are this namespace's.
	"nsenter": runner(0, set{Flag, "-n --net -u --uts -i --ipc -p --pid -U --user -C --cgroup -T --time -F --no-fork --preserve-credentials"},
		set{Value, "-t --target -S --setuid -G --setgid"}, set{Unjudged, "-W --wdns"}),
	"unshare": runner(0, set{Flag, "-m --mount -u --uts -i --ipc -n --net -p --pid -U --user -C --cgroup -T --time -f --fork -r --map-root-user --kill-child"},
		set{Unjudged, "-R --root -w --wd"}),
	"xargs": func() Program {
		p := runner(0, set{Flag, "-0 --null -r --no-run-if-empty -t --verbose -p --interactive -x --exit -o --open-tty"},
			set{Glued, "-e -i -l"},
			set{Value, "-a --arg-file -d --delimiter -E -I -L -n --max-args -P --max-procs -s --max-chars"})
		p.Feeds, p.Default = true, "echo"
		return p
	}(),
	"time": runner(0, set{Flag, "-a --append -p --portability -v --verbose -q --quiet"}, set{Value, "-f --format -o --output"}),
	"sudo": runner(0, set{Flag, "-n --non-interactive -H --set-home -P --preserve-groups -S --stdin -k --reset-timestamp -b --background"},
		set{Value, "-u --user -g --group -C --close-from -h --host -p --prompt -r --role -t --type -T --command-timeout -U --other-user"},
		set{Unjudged, "-D --chdir -R --chroot"}),
	"doas":   runner(0, set{Flag, "-n"}, set{Value, "-u"}),
	"pkexec": runner(0, set{Flag, "--disable-internal-agent --keep-cwd"}, set{Value, "--user"}),
	"su":     su, "runuser": su,
	// chroot's first operand is the root that its command is found and run in, which no table follows.
	"chroot": {Syntax: Getopt, Operands: []Kind{Unjudged, Starts}, Options: options(
		set{Flag, "--skip-chdir"}, set{Value, "--userspec --groups"},
	)},
	// watch runs its command through sh -c unless -x is given, and finds it on the PATH either way.
	"watch": runner(0, set{Flag, "-b --beep -c --color -e --errexit -g --chgexit -p --precise -t --no-title -w --no-wrap -x --exec"},
		set{Glued, "-d"}, set{Value, "-n --interval"}),
	// strace's -E sets the environment of the command that it starts.
	"strace": runner(0, set{Flag, "-c -C -d -D -f -F -i -k -n -q -r -t -T -v -V -w -x -y -z -Z"},
		set{Value, "-a -b -e -I -o -O -p -P -s -S -u -X"}, set{Unjudged, "-E"}),
	"ltrace": runner(0, set{Flag, "-b -c -C -D -f -h -i -r -S -t -T -V"},
		set{Value, "-a -e -l -L -n -o -p -s -u -w"}),
	"setpriv": runner(0, set{Flag, "--clear-groups --init-groups --keep-groups --no-new-privs --reset-env -d --dump"},
		set{Value, "--reuid --regid --ruid --rgid --euid --egid --groups --inh-caps --ambient-caps --bounding-set --securebits --pdeathsig --selinux-label --apparmor-profile --landlock-access --landlock-rule"}),
	"prlimit": runner(0, set{Flag, "--raw --noheadings -v --verbose"},
		set{Glued, "-c -d -e -f -i -l -m -n -q -r -s -t -u -v -x -y"}, set{Value, "-p --pid -o --output"}),
	"systemd-run": runner(0, set{Flag, "--scope -r --remain-after-exit -t --pty -P --pipe -q --quiet --wait -G --collect --no-block --no-ask-password -S --shell"},
		set{Value, "-p --property -u --unit --description --slice --uid --gid --nice -H --host -M --machine"},
		set{Unjudged, "-E --setenv --working-directory -d --same-dir"}),
	"rlwrap":    runner(0, set{Flag, "-A --ansi-colour-aware -c --complete-filenames -i --case-insensitive -r --remember"}),
	"ssh-agent": runner(0, set{Flag, "-c -d -D -s"}, set{Value, "-a -E -O -P -t"}),
	"script": {Syntax: Getopt, Operands: []Kind{Value}, Permutes: true, Options: options(
		set{Flag, "-a --append -e --return -f --flush -q --quiet"},
		set{Value, "-E --echo -m --logging-format -T --log-timing -O --log-out"},
		set{Command, "-c --command"},
	)},
	"xterm": {Syntax: Words, Options: options(
		set{Value, "-T -title -n -geometry -fn -fg -bg -display"}, set{Starts, "-e"},
	)},
	"screen": opaque, "tmux": opaque, "parallel": opaque,
	"busybox": {Syntax: Getopt, Operands: []Kind{Applet}},
	"run-parts": {Syntax: Getopt, Operands: []Kind{Each}, Permutes: true, Options: options(
		set{Flag, "--test --list --report -v --verbose --exit-on-error --lsbsysinit --new-session --reverse"},
		set{Value, "-a --arg -u --umask --regex"},
	)},

	"ld-linux-x86-64": ldso, "ld-linux-aarch64": ldso, "ld-linux": ldso, "ld.so": ldso,
	"ld-musl-x86_64": ldso, "ld-musl-aarch64": ldso,
	"ld-elf": rtld, "ld-elf32": rtld,
}
