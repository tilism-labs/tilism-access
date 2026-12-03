package accounts

import (
	"strings"
	"testing"
	"testing/fstest"
)

const rockyEnvKeep = `Defaults    env_reset
Defaults    env_keep =  "COLORS DISPLAY HOSTNAME HISTSIZE KDEDIR LS_COLORS"
Defaults    env_keep += "MAIL PS1 PS2 QTDIR USERNAME LANG LC_ADDRESS LC_CTYPE"
Defaults    env_keep += "LC_COLLATE LC_IDENTIFICATION LC_MEASUREMENT LC_MESSAGES"
Defaults    env_keep += "LC_MONETARY LC_NAME LC_NUMERIC LC_PAPER LC_TELEPHONE"
Defaults    env_keep += "LC_TIME LC_ALL LANGUAGE LINGUAS _XKB_CHARSET XAUTHORITY"
`

func TestDefaultsForLeavesOutWhatTheHostsSudoersLetTheCallerChoose(t *testing.T) {
	const ours = "/usr/sbin:/usr/bin"
	for _, row := range []struct {
		name  string
		files map[string]string
		whole string
	}{
		{name: "env_reset off", files: map[string]string{"etc/sudoers": "# a comment\nDefaults !env_reset\n"},
			whole: "/etc/sudoers:2 turns env_reset off"},
		{name: "setenv on", files: map[string]string{"etc/sudoers": "Defaults setenv\n"}, whole: "/etc/sudoers:1 turns setenv on"},
		{name: "env_keep of a variable that is not inert", files: map[string]string{"etc/sudoers": "Defaults env_keep += \"LANG TZ\"\n"},
			whole: `/etc/sudoers:1 keeps the caller's "TZ"`},
		{name: "RHEL's stock env_keep, which names every variable that is not inert and the line that removes them", files: map[string]string{"etc/sudoers": rockyEnvKeep},
			whole: `/etc/sudoers:2 keeps the caller's "KDEDIR"; /etc/sudoers:3 keeps the caller's "MAIL"; /etc/sudoers:3 keeps the caller's "PS1"; ` +
				`/etc/sudoers:3 keeps the caller's "PS2"; /etc/sudoers:3 keeps the caller's "QTDIR"; the check does not know them to be inert. ` +
				`Add Defaults env_keep -= "KDEDIR MAIL PS1 PS2 QTDIR" after every line that keeps them, a Defaults:user line or a drop-in too, to remove those`},
		{name: "a variable kept as PS1=*, which a -= of PS1 does not remove", files: map[string]string{"etc/sudoers": "Defaults env_keep += \"PS1=*\"\nDefaults env_keep -= \"PS1\"\n"},
			whole: `/etc/sudoers:1 keeps the caller's "PS1=*"; the check does not know them to be inert. Add Defaults env_keep -= "PS1=*" after`},
		{name: "a user's Defaults before a generic one, which overrides it", files: map[string]string{"etc/sudoers": "Defaults:web env_reset\nDefaults !env_reset\n"},
			whole: "/etc/sudoers:2 turns env_reset off"},
		{name: "env_keep of a pattern other than LC_*, whose name alone is inert", files: map[string]string{"etc/sudoers": "Defaults env_keep+=TERM*\n"},
			whole: `/etc/sudoers:1 keeps the caller's "TERM*"`},
		{name: "env_check of a variable that is not inert", files: map[string]string{"etc/sudoers": "Defaults env_check += PYTHONPATH\n"},
			whole: `/etc/sudoers:1 keeps the caller's "PYTHONPATH"; the check does not know them to be inert. A variable that env_check keeps stays kept by a -= line`},
		{name: "env_check narrowed", files: map[string]string{"etc/sudoers": "Defaults env_check -= LANG\n"}, whole: "narrows or replaces env_check"},
		{name: "runchroot", files: map[string]string{"etc/sudoers": "Defaults runchroot=*\n"}, whole: "/etc/sudoers:1 sets runchroot"},
		{name: "env_file", files: map[string]string{"etc/sudoers": "Defaults env_file=/etc/x\n"}, whole: "/etc/sudoers:1 sets env_file"},
		{name: "exempt_group, whose members keep their own PATH", files: map[string]string{"etc/sudoers": "Defaults exempt_group=staff\n"},
			whole: "/etc/sudoers:1 sets exempt_group"},
		{name: "umask negated", files: map[string]string{"etc/sudoers": "Defaults !umask\n"}, whole: "/etc/sudoers:1 lets a command's umask lack"},
		{name: "umask 0777", files: map[string]string{"etc/sudoers": "Defaults umask=0777\n"}, whole: "/etc/sudoers:1 lets a command's umask lack"},
		{name: "a umask without the group's 020 bit", files: map[string]string{"etc/sudoers": "Defaults umask=0002\n"}, whole: "/etc/sudoers:1 lets a command's umask lack"},
		{name: "a umask that is not a number", files: map[string]string{"etc/sudoers": "Defaults umask=x\n"}, whole: "/etc/sudoers:1 sets umask in a way"},
		{name: "a Defaults bound to a run-as user", files: map[string]string{"etc/sudoers": "Defaults>root setenv\n"},
			whole: "/etc/sudoers:1 sets the environment of a host, a run-as user or a command"},
		{name: "a Defaults bound to a command that sets a secure_path of its own", files: map[string]string{"etc/sudoers": "Defaults!/bin/ls secure_path=/tmp\n"},
			whole: "/etc/sudoers:1 sets the environment of a host, a run-as user or a command"},
		{name: "a Defaults bound to a command that sets Tilism Access's secure_path and another setting to the same value", files: map[string]string{
			"etc/sudoers": "Defaults!/bin/ls secure_path=/usr/sbin:/usr/bin, env_file=/usr/sbin:/usr/bin\n",
		}, whole: "/etc/sudoers:1 sets the environment of a host, a run-as user or a command"},
		{name: "a Defaults bound to a group that may hold the account", files: map[string]string{"etc/sudoers": "Defaults:%admin setenv\n"},
			whole: "turns setenv on"},
		{name: "a -= under a list that only may hold the account, which removes for its members and not for every account", files: map[string]string{
			"etc/sudoers": "Defaults env_keep += \"PS1\"\nDefaults:%wheel env_keep -= \"PS1\"\n",
		}, whole: `/etc/sudoers:1 keeps the caller's "PS1"`},
		{name: "a line in an included directory", files: map[string]string{
			"etc/sudoers":     "@includedir /etc/sudoers.d\n",
			"etc/sudoers.d/x": "\nDefaults \\\n !env_reset\n",
		}, whole: "/etc/sudoers.d/x:2 turns env_reset off"},
		{name: "a Defaults line that cannot be read", files: map[string]string{"etc/sudoers": "Defaults secure_path=\"/usr/bin\n"},
			whole: "/etc/sudoers:1 is a Defaults line that the check cannot read"},
		{name: "a loop of includes", files: map[string]string{"etc/sudoers": "#include /etc/sudoers\n"}, whole: "cannot be read"},
		{name: "an include by a name that sudo expands", files: map[string]string{
			"etc/sudoers": "@include /etc/sudoers.%h\n", "etc/sudoers.%h": "Defaults !env_reset\n",
		}, whole: "cannot be read"},
		{name: "sudo-rs's own file, which it reads in place of sudoers", files: map[string]string{"etc/sudoers-rs": "Defaults !env_reset\n"},
			whole: "/etc/sudoers-rs:1 turns env_reset off"},
		{name: "both sudo's file and sudo-rs's", files: map[string]string{"etc/sudoers": "\n", "etc/sudoers-rs": "\n"}, whole: "are both there"},
		{name: "a comment that ends in a backslash, which ends at its newline", files: map[string]string{"etc/sudoers": "# a note \\\nDefaults !env_reset\n"},
			whole: "/etc/sudoers:2 turns env_reset off"},
		{name: "a continuation with blanks and a CR after its backslash", files: map[string]string{"etc/sudoers": "Defaults:web \\  \r\n setenv\r\n"},
			whole: "/etc/sudoers:1 turns setenv on"},
		{name: "a continuation between Defaults and its setting, which are 2 words", files: map[string]string{"etc/sudoers": "Defaults\\\n!env_reset\n"},
			whole: "/etc/sudoers:1 turns env_reset off"},
		{name: "an indented #include, which sudo reads as a comment", files: map[string]string{"etc/sudoers": " #include /etc/x\n"}, whole: "/etc/sudoers:1 is a line that sudo and sudo-rs may read differently"},
		{name: "a continued line with a # that may start a comment", files: map[string]string{"etc/sudoers": "Defaults env_reset # x \\\nDefaults !env_reset\n"},
			whole: "/etc/sudoers:1 is a line that sudo and sudo-rs may read differently"},
		{name: "a line that ends in 2 backslashes", files: map[string]string{"etc/sudoers": "Defaults env_reset \\\\\n"}, whole: "/etc/sudoers:1 is a line that sudo"},
		{name: "a continued line that starts with a uid, which is no comment", files: map[string]string{"etc/sudoers": "#1000 ALL=(ALL) ALL, \\\n /bin/x\n"},
			whole: "/etc/sudoers:1 is a line that sudo"},

		{name: "no sudoers file"},
		{name: "a host secure_path, and Tilism Access's own drop-ins with their secure_path", files: map[string]string{
			"etc/sudoers":                 "Defaults env_reset, env_keep+=\"LC_* LANG\"\nDefaults secure_path=\"/tmp\"\n@includedir sudoers.d\n",
			"etc/sudoers.d/tlmaccess-rt":  sudoersHeader + "Defaults:rt !requiretty\nrt ALL=(ALL) NOPASSWD: ALL\n",
			"etc/sudoers.d/tlmaccess-web": Access{Sudo: []string{"/bin/ls -l", "/bin/df"}}.sudoers("web", ours),
		}},
		{name: "RHEL's stock env_keep with the line that the refusal prints, which leaves HISTSIZE and USERNAME", files: map[string]string{
			"etc/sudoers": rockyEnvKeep + "Defaults env_keep -= \"KDEDIR MAIL PS1 PS2 QTDIR\"\n",
		}},
		{name: "a umask with the 022 bits, which umask_override uses alone", files: map[string]string{"etc/sudoers": "Defaults umask=0027, umask_override\n"}},
		{name: "a Defaults bound to another account only", files: map[string]string{"etc/sudoers": "Defaults:bob, carol setenv\n"}},
		{name: "a user's Defaults after a generic one, which overrides it", files: map[string]string{
			"etc/sudoers": "Defaults !env_reset\nDefaults:web env_reset\n",
		}},
		{name: "a continuation inside a quoted string, which drops the next line's leading blanks", files: map[string]string{
			"etc/sudoers": "Defaults env_keep += \"LC_\\\n    ALL\"\n",
		}},
		{name: "a file that includedir skips", files: map[string]string{
			"etc/sudoers":              "@includedir /etc/sudoers.d\n",
			"etc/sudoers.d/x.dpkg-old": "Defaults !env_reset\n",
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			host := fstest.MapFS{}
			for p, content := range row.files {
				host[p] = &fstest.MapFile{Data: []byte(content)}
			}
			lines, err := readSudoersDefaults(host, "/etc/sudoers")
			got := defaultsFor(lines, err, "web", ours)
			if !strings.Contains(got, row.whole) || row.whole == "" && got != "" {
				t.Errorf("defaultsFor = %q; want %q", got, row.whole)
			}
		})
	}
}
