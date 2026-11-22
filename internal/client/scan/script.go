// Package scan reads servers over the owner's own ssh, with 1 read-only collector that runs on each host, and parses what it
// collects on this machine. Nothing is installed or written on a host.
package scan

import (
	_ "embed"
	"slices"
	"strconv"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/host/platform"
	"github.com/tilism-labs/tilism-access/internal/host/platform/freebsd"
	"github.com/tilism-labs/tilism-access/internal/host/platform/linux"
	"github.com/tilism-labs/tilism-access/internal/sshdlog"
)

//go:embed collect.sh
var collector string

// Loader is the command that ssh runs on the host. The shell reads the whole script from standard input before it runs any
// of it, so the script is never written to the host's disk and a dropped connection cannot leave half of it running.
const Loader = `/bin/sh -c 'eval "$(/bin/cat)"'`

// rootLists are the collector's words for the root-run paths, each from the host platforms' [platform.RootSources], so
// the collector keeps no list of its own.
var rootLists = []struct {
	word string
	of   func(platform.RootSources) []string
}{
	{"@UNIT_DIRS@", func(s platform.RootSources) []string { return s.UnitDirs }},
	{"@DROPIN_DIRS@", func(s platform.RootSources) []string { return s.DropInDirs }},
	{"@CRON_PATHS@", func(s platform.RootSources) []string { return slices.Concat(s.Crontabs, s.RootCrontabs, s.Anacrontabs) }},
	{"@SCRIPT_DIRS@", func(s platform.RootSources) []string { return s.ScriptDirs }},
	{"@SOCKETS@", func(s platform.RootSources) []string { return s.Sockets }},
	{"@DOAS_FILES@", doasFiles},
}

func doasFiles(s platform.RootSources) []string { return s.Doas }

type hostPlatform struct {
	def   platform.OS
	roots platform.RootSources
}

// platforms is the 1 list that every path of the script is taken from, so that a platform added here has its sudoers
// directories and its root paths together.
func platforms() []hostPlatform {
	return []hostPlatform{
		{linux.OS(nil), (&linux.Linux{}).RootSources()},
		{freebsd.OS(), (&freebsd.FreeBSD{}).RootSources()},
	}
}

// sudoersDirs are the directories of sudoers files that the collector reads, which is also what parse.go takes `#includedir`
// to have read. A profile that does not decode is a programmer error, and a script with no directory would make find read
// the current one.
func sudoersDirs() []string {
	var dirs []string
	for _, plat := range platforms() {
		for _, variant := range plat.def.Variants {
			profile, err := platform.DecodeProfile(variant.Profile)
			if err != nil {
				panic("scan: an embedded platform profile does not decode: " + err.Error())
			}
			dirs = append(dirs, profile.SudoersDir)
		}
	}
	slices.Sort(dirs)
	return slices.Compact(dirs)
}

// sectionCaps are the sections that the collector cuts at a size: it reads size + 1, and parse.go marks a section with more
// than size as cut, so a list that an account padded never reads as complete. A cap needs an entry here when an account
// other than root can grow its data.
var sectionCaps = []struct {
	kind, word string
	size, skip int
	bytes      bool
	list       string
}{
	{"setuid", "@SETUID_CAP@", 60000, 0, true, "the whole list of setuid files"},
	{"caps", "@CAPS_CAP@", 200, 0, false, "the whole list of file capabilities"},
	{"listening", "@LISTENING_CAP@", 200, 0, false, "the whole list of listening ports"},
	{"procs", "@PROCS_CAP@", 500, 0, false, "the whole list of running processes"},
	{"authfile", "@AUTHFILE_CAP@", 200000, 2, true, "the keys after the size limit of a key file"},
	{"authlog", "@AUTHLOG_CAP@", 3000, 0, false, "the logins after the size limit of a login log"},
	{"authlog-file", "@AUTHLOG_FILE_CAP@", 3000, 0, false, "the logins after the size limit of a login log file"},
	{"mounts", "@MOUNTS_CAP@", 500, 0, false, "the whole list of mounted filesystems"},
}

// journalMatch is the words that select sshd's own lines in the journal, from [sshdlog.Match], so that the scan trusts
// exactly the lines that the host's login reports do. [CheckReadOnly] takes its fixed list for journalctl from the same
// function.
func journalMatch() []string {
	return sshdlog.Match(linux.SshdExes())
}

// hostPath is the PATH of the collector. The host's own PATH may name a directory that its user can write, and then
// every command that the collector runs, as root too, would be that user's. [CheckReadOnly] accepts an assignment to PATH
// only when it is this literal.
const hostPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// loginDigest is the 1 awk program that [CheckReadOnly] lets the collector run. It turns an auth log into "OLDEST|time"
// and "LAST|user|method|key fingerprint|CA fingerprint|time" lines, so that no address or other log text leaves the host.
const loginDigest = `
  function ts(  t) { if ($1 ~ /^[0-9][0-9][0-9][0-9]-/) t = $1; else t = $1 " " $2 " " $3; return t }
  NR == 1 { print "OLDEST|" ts() }
  /Accepted (publickey|password|keyboard-interactive)/ {
    u = ""; m = ""; fp = "-"; ca = "-"
    for (i = 1; i <= NF; i++) {
      if ($i == "Accepted") m = $(i + 1)
      if ($i == "for") u = $(i + 1)
      if ($i ~ /^SHA256:/ && fp == "-") fp = $i
      if ($i == "CA" && $(i + 2) ~ /^SHA256:/) ca = $(i + 2)
    }
    last[u "|" m "|" fp "|" ca] = ts()
  }
  END { for (k in last) print "LAST|" k "|" last[k] }`

// Script is exactly what runs on a host: the line that sets PATH, and then the collector with its words filled in. The
// paths are those of every platform, since the host's own is not known before it runs.
func Script() string { return scriptOn(hostPath) }

func scriptOn(path string) string {
	words := []string{"@LOGIN_DIGEST@", loginDigest, "@JOURNAL_MATCH@", strings.Join(journalMatch(), " "), "@SUDOERS_DIRS@", strings.Join(sudoersDirs(), " ")}
	for _, list := range rootLists {
		words = append(words, list.word, strings.Join(union(list.of), " "))
	}
	for _, c := range sectionCaps {
		words = append(words, c.word, strconv.Itoa(c.size+1))
	}
	return "PATH='" + path + "'\n" + strings.NewReplacer(words...).Replace(collector)
}

func union(of func(platform.RootSources) []string) []string {
	var all []string
	for _, plat := range platforms() {
		all = append(all, of(plat.roots)...)
	}
	slices.Sort(all)
	return slices.Compact(all)
}
