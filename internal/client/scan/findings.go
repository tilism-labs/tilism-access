package scan

import (
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var remoteDaemons = map[string]string{
	"telnetd": "telnet", "in.telnetd": "telnet",
	"Xvnc": "VNC", "x11vnc": "VNC", "Xtigervnc": "VNC", "vncserver": "VNC", "vino-server": "VNC", "wayvnc": "VNC",
	"xrdp": "remote desktop (RDP)", "xrdp-sesman": "remote desktop (RDP)",
	"cockpit-ws": "the Cockpit web console", "miniserv.pl": "Webmin", "webmin": "Webmin",
	"ttyd": "a web terminal", "wetty": "a web terminal", "shellinabox": "a web terminal",
	"code-server": "a web code editor", "jupyter-notebook": "Jupyter", "jupyter-lab": "Jupyter", "jupyterhub": "Jupyter",
	"mosh-server": "mosh", "teamviewerd": "TeamViewer", "anydesk": "AnyDesk", "rustdesk": "RustDesk",
}

var remotePorts = map[string]string{
	"23": "telnet", "3389": "remote desktop (RDP)", "9090": "the Cockpit web console", "10000": "Webmin", "2375": "the Docker API",
}

// cloudAgents are the providers' agents that run commands or add ssh keys on the host, keyed by process name and by
// service name, which differ (google_guest_agent runs as google-guest-agent.service).
var cloudAgents = map[string]string{
	"amazon-ssm-agent": "AWS Systems Manager agent", "ssm-agent-worker": "AWS Systems Manager agent",
	"google_guest_agent": "Google guest agent", "google-guest-agent": "Google guest agent",
	"google_osconfig_agent": "Google OS Config agent", "google-osconfig-agent": "Google OS Config agent",
	"waagent": "Azure Linux agent", "walinuxagent": "Azure Linux agent", "oracle-cloud-agent": "Oracle Cloud agent",
	"droplet-agent": "DigitalOcean agent", "qemu-ga": "QEMU guest agent",
}

// commLen is how many characters of a process name `ps -o comm=` shows, and the kernel keeps no more.
const commLen = 15

// cloudAgent is the label of the agent that a process or service name stands for. A process name of commLen characters may
// be the start of a longer one, so it matches the agent whose name begins with it.
func cloudAgent(name string) (string, bool) {
	if label, ok := cloudAgents[name]; ok {
		return label, true
	}
	if len(name) == commLen {
		for full, label := range cloudAgents {
			if strings.HasPrefix(full, name) {
				return label, true
			}
		}
	}
	return "", false
}

func listener(l string) (addr, port, program string, ok bool) {
	f := strings.Fields(l)
	local := 4
	if len(f) > 1 {
		if _, err := strconv.Atoi(f[1]); err == nil {
			local = 3
		}
	}
	if len(f) <= local {
		return "", "", "", false
	}
	if addr, port, ok = cutLast(f[local], ":"); !ok {
		return "", "", "", false
	}
	if _, rest, ok := strings.Cut(l, `(("`); ok {
		program, _, _ = strings.Cut(rest, `"`)
	} else if pid, name, ok := strings.Cut(f[len(f)-1], "/"); ok && pid != "" && strings.Trim(pid, digits) == "" {
		program = name
	}
	return addr, port, program, true
}

// remoteWays finds the remote-access daemons that listen beyond this machine, and the cloud agents that run. Each is a way
// in once, however many sockets it has.
func remoteWays(listening, procs []string) []Way {
	var ways []Way
	add := func(w Way) {
		if !slices.ContainsFunc(ways, func(o Way) bool { return o.Kind == w.Kind && o.Name == w.Name }) {
			ways = append(ways, w)
		}
	}
	for _, l := range listening {
		addr, port, program, ok := listener(l)
		if !ok || strings.HasPrefix(addr, "127.") || addr == "[::1]" || addr == "::1" {
			continue
		}
		label := remotePorts[port]
		if remoteDaemons[program] != "" {
			label = remoteDaemons[program]
		}
		if label == "" && len(port) == 4 && port >= "5900" && port <= "5909" {
			label = "VNC"
		}
		if label != "" {
			add(Way{Account: "any account it logs in", Kind: "remote access", Name: label + " on port " + port})
		}
	}
	for _, p := range procs {
		if label, ok := cloudAgent(path.Base(strings.TrimSuffix(strings.TrimSpace(p), ".service"))); ok {
			add(Way{Account: "the cloud provider", Kind: "cloud agent", Name: label})
		}
	}
	return ways
}

func cutLast(s, sep string) (before, after string, ok bool) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+len(sep):], true
}

// standardSetuid are the names of setuid programs that a distribution ships, not worth a report line when they sit where
// the distribution puts them.
var standardSetuid = []string{
	"su", "sudo", "mount", "umount", "passwd", "chsh", "chfn", "newgrp", "gpasswd", "ping", "ping6", "fusermount", "fusermount3",
	"chage", "expiry", "unix_chkpwd", "ssh-keysign", "dbus-daemon-launch-helper", "pkexec", "mount.nfs", "umount.nfs", "crontab",
	"at", "ntfs-3g", "pppd", "traceroute6.iputils", "Xorg.wrap", "newuidmap", "newgidmap", "doas", "polkit-agent-helper-1",
	"bwrap", "sudo.ws", "sudoedit", "snap-confine", "mount.cifs", "sg", "staprun", "vmware-user-suid-wrapper",
}

var (
	systemBinDirs  = []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin"}
	systemLibTrees = []string{"/usr/lib", "/usr/lib32", "/usr/lib64", "/usr/libexec"}
)

// standardSetuidFile says whether p is a setuid program that a distribution ships: a standard name in a system directory.
// The name alone is not enough, since a user can copy a shell to /home/alice/sudo and set its owner and bit.
func standardSetuidFile(p string) bool {
	dir := path.Dir(p)
	inSystemDir := slices.Contains(systemBinDirs, dir) || slices.ContainsFunc(systemLibTrees, func(t string) bool { return dir == t || strings.HasPrefix(dir, t+"/") })
	return inSystemDir && slices.Contains(standardSetuid, path.Base(p))
}

// noSetuidTypes are the filesystem types that hold no setuid file that a user could run. A type that is not here is
// reported, which only over-reports.
var noSetuidTypes = []string{
	"proc", "sysfs", "devtmpfs", "devpts", "cgroup", "cgroup2", "mqueue", "debugfs", "tracefs", "securityfs", "pstore", "bpf",
	"configfs", "fusectl", "hugetlbfs", "binfmt_misc", "efivarfs", "autofs", "nsfs", "rpc_pipefs", "devfs", "fdescfs", "procfs",
	"linprocfs", "linsysfs", "vfat", "msdos", "exfat",
}

// unwalkedFilesystems are the mount points that allow setuid files and that the setuid walk did not enter, since find stays
// on the root filesystem with -xdev. read is false when no line had the fields, which says that the list was not read, and
// never that there are no mounts.
func unwalkedFilesystems(mounts []string) (points []string, read bool) {
	for _, l := range mounts {
		f := strings.Fields(l)
		if len(f) < 4 {
			continue
		}
		read = true
		point, fsType, options := f[1], f[2], strings.Split(f[3], ",")
		if point != "/" && !slices.Contains(options, "nosuid") && !slices.Contains(noSetuidTypes, fsType) && !slices.Contains(points, point) {
			points = append(points, point)
		}
	}
	return points, read
}

var riskyCaps = []string{"cap_setuid", "cap_setgid", "cap_dac_override", "cap_dac_read_search", "cap_sys_admin", "cap_sys_ptrace", "cap_chown", "cap_fowner",
	"cap_sys_module", "cap_setfcap", "cap_sys_rawio"}

// everyCap matches a clause of getcap's text that has no capability names before its operator, or has "all", which is every
// capability: "=ep" and "all=ep".
var everyCap = regexp.MustCompile(`(?:^|\s)(?:all)?[=+][eip]+(?:\s|$)`)

func riskyCapability(granted string) string {
	if everyCap.MatchString(granted) {
		return "every capability"
	}
	if c := slices.IndexFunc(riskyCaps, func(c string) bool { return strings.Contains(granted, c) }); c >= 0 {
		return "the " + riskyCaps[c] + " capability"
	}
	return ""
}

// localFindings are the polkit rules, setuid files and capabilities that can lead to root without a way in of their own.
// Only a rule that an administrator added (under /etc) counts: the distribution's own rules grant narrow, named actions.
func localFindings(polkit []File, setuid, caps []string) []Finding {
	var out []Finding
	for _, f := range polkit {
		granted := slices.ContainsFunc(f.Lines, func(l string) bool {
			low := strings.ToLower(l)
			return strings.Contains(l, "polkit.Result.YES") || strings.Contains(low, "resultany=yes") ||
				strings.Contains(low, "resultactive=yes") || strings.Contains(low, "resultinactive=yes")
		})
		if granted && strings.HasPrefix(f.Path, "/etc/") {
			out = append(out, Finding{Kind: "polkit", Text: "polkit rule " + f.Path + " lets matching users act without a password",
				Advice: "Read the rule, and remove it or limit it to the group that needs it."})
		}
	}
	for _, p := range setuid {
		if p = strings.TrimSpace(p); p != "" && !standardSetuidFile(p) {
			out = append(out, Finding{Kind: "setuid", Text: p + " runs as its owner whoever starts it (setuid)",
				Advice: "Remove the setuid bit with chmod u-s if nothing needs it."})
		}
	}
	for _, l := range caps {
		file, granted, ok := strings.Cut(strings.TrimSpace(l), " ")
		if !ok {
			continue
		}
		if what := riskyCapability(granted); what != "" {
			out = append(out, Finding{Kind: "capability", Text: file + " has " + what,
				Advice: "Remove it with setcap -r if nothing needs it."})
		}
	}
	return out
}
