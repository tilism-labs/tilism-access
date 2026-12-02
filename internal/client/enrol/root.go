package enrol

import "github.com/tilism-labs/tilism-access/packaging"

// What the owner's device runs as root on a host is 1 `sudo -n /bin/sh -c '...'` that first sets [rootPath] and names
// programs by directory, never letting a PATH find one: Debian's secure_path starts at /usr/local/sbin, which group staff
// can write. Each script holds no single quote, newline or `!`, because the host's login shell reads the command as 1 word.
const (
	// rootPath is the directories of the host's own programs, the same on Linux, FreeBSD and OPNsense. /usr/local/sbin,
	// where FreeBSD and OPNsense keep tlmaccess-apply, is not among them.
	rootPath  = "/usr/sbin:/usr/bin:/sbin:/bin"
	rootShell = "sudo -n /bin/sh -c 'PATH=" + rootPath + "; export PATH; "
	rootEnd   = "'"

	// sbinSelect sets b to the directory of the host's tlmaccess-apply: [packaging.LinuxSbin] on Linux, and /usr/local/sbin on
	// FreeBSD and OPNsense.
	sbinSelect  = `case $(uname -s) in FreeBSD) b=/usr/local/sbin;; *) b=` + packaging.LinuxSbin + `;; esac`
	applyAsRoot = rootShell + sbinSelect + `; "$b"/tlmaccess-apply `

	// caAsRoot opens a root script that runs tlmaccess-ca, which only the Linux release carries, so it is named by its Linux
	// directory. exec makes ssh's exit status tlmaccess-ca's own, and the shell's 127 is a host with no such file.
	caAsRoot           = rootShell + "exec " + packaging.LinuxSbin + "/tlmaccess-ca "
	caInstallCommand   = caAsRoot + "--install" + rootEnd
	caUninstallCommand = caAsRoot + "--uninstall" + rootEnd
	caInstalledCommand = caAsRoot + "--installed" + rootEnd
)
