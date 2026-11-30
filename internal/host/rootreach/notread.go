package rootreach

// NotRead lists, in a fixed order, the forms that the scan does not read: each is a way into root that an account can
// use without the scan finding it. It is the 1 list of them.
var NotRead = []string{
	"A setuid or setgid file is not read, so an account that reaches root through one is not judged.",
	"A file capability is not read, so an account that reaches root through one is not judged.",
	"Polkit rules are not read, so an account that reaches root through one is not judged.",
	"`pam_wheel` with `trust` is not read, so an account that reaches root through it is not judged.",
	"Root's configuration files beyond the sources the scan reads are not read, so an account that changes one is not judged.",
	"The authorized_keys of an account with uid 0 is not read, so an account that can change it is not judged.",
	"A group password in gshadow is not read, so an account that joins a group by its password is not judged.",
	"The programs of systemd's generators are not read, so an account that can change one is not judged.",
	"What a script that root runs calls inside it is not read, so a program that the script calls is not judged. An rc.d," +
		" init.d or cron.daily script is judged as a file, with its directory.",
	"The modules that python, node and php find beside a script that root runs are not read, so an account that can write" +
		" one is not judged here. The sudo path check judges them (accounts' sudopath.go).",
	"A directory service that `id` reads short while it exits 0 is not detected, so a group that the service gives an" +
		" account is not judged.",
	"A unit's drop-ins that 2 basenames cross in opposite directions are judged under the most-specific and the" +
		" least-specific order only, so a combination that neither order produces is not judged.",
	"An unknown word in RUBYOPT or PERL5OPT, such as `$X`, is read as a switch and skipped, so what it loads is not judged" +
		" and no danger line names it.",
	"The code variables that the files of an EnvironmentFile= path with a `%` specifier would set are not read, so a root" +
		" unit that gets one from such a file is not judged.",
	"A here-string given to a shell (`sh <<< 'cmd'`) is not read as commands, so what it runs is not judged.",
	"A command substitution that holds a quoted parenthesis, or a backquote inside another, is not read to its end, so a" +
		" command after that point is not judged.",
	"A command inside a parameter expansion `${...}`, such as `${DEST:-$(cmd)}` or `${x:+$(cmd)}`, is not read, so what it" +
		" runs is not judged.",
	"A command inside `$((...))`, such as `$(( $(cmd) ))`, is not read, so what it runs is not judged.",
	"The directory that `env -C DIR` changes to is not followed, so a relative path after it is judged from the wrong" +
		" directory.",
	"A `cd` with no directory, `cd -` and `popd` are not followed, so a relative path after one is judged from the" +
		" directory before it.",
	"The links of a `.upholds` directory are not read, so a root unit that one starts is not judged.",
	"A default ACL on a directory is not read, so an account that it lets write the files root creates there is not" +
		" judged.",
	"A capability in AmbientCapabilities= that is written as a number is not read, so a unit that keeps a root-like" +
		" capability that way is not judged as running as root.",
	"ExtensionDirectories=, ExtensionImages= and MountImages= are not read, so the files they put into a root unit's tree" +
		" are not judged.",
}
