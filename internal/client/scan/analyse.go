package scan

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

// Way is one way into a host: a key, a certificate authority, a password, a command that hands out keys, a remote-access
// daemon or a cloud agent.
type Way struct {
	Account     string
	Kind        string // "key", "certificate authority", "password", "command that hands out keys", "remote access", "cloud agent"
	Name        string
	Fingerprint string
	File        string
	Detail      string
	Last        Last
	RootWhy     string // why it reaches root, in plain words, from the [RootJudge]; "" if it does not or was not judged
	Advice      string
}

// Finding is a local way to root that is not a way in by itself: a polkit rule, a setuid file, a capability.
type Finding struct{ Kind, Text, Advice string }

type HostReport struct {
	Name       string
	OS         string
	Skipped    string
	User       string
	Root       bool
	Sudo       bool
	RootJudged bool // a [RootJudge] decided RootWhy of each way, so that an empty one means "does not reach root"
	Ways       []Way
	Local      []Finding
	Settings   []string
	CantRead   []Unread
	Oldest     time.Time
	HaveLogs   bool
}

// Unread is something that a scan did not read in full. What is in plain words and safe to print on a terminal. Why can
// hold the host's own error text, so only the HTML report shows it, where html/template escapes it.
type Unread struct{ What, Why string }

type unreadSet map[string]string

func (u unreadSet) add(what, why string) {
	if _, ok := u[what]; !ok {
		u[what] = why
	}
}

func (u unreadSet) list() []Unread {
	out := make([]Unread, 0, len(u))
	for what, why := range u {
		out = append(out, Unread{what, why})
	}
	slices.SortFunc(out, func(a, b Unread) int { return strings.Compare(a.What, b.What) })
	return out
}

// RootJudge says why a way into h reaches root, in plain words, or "" when it does not. Without a judge a report says
// that it did not judge, and never that nothing reaches root.
type RootJudge func(h *Host, w Way) string

func (r HostReport) ToRoot() int {
	return len(slices.DeleteFunc(slices.Clone(r.Ways), func(w Way) bool { return w.RootWhy == "" }))
}

// Analyse judges 1 host's facts into its report. now fixes the year of the log lines that carry none.
func Analyse(h Host, judge RootJudge, now time.Time) HostReport {
	if h.Skipped != "" {
		return HostReport{Name: h.Name, Skipped: h.Skipped}
	}
	r := HostReport{Name: h.Name, OS: h.Meta["os"], User: h.Meta["user"], Root: h.Meta["uid"] == "0", Sudo: h.Meta["sudo"] == "1", RootJudged: judge != nil}
	logs := loginLogs(h, now)
	r.HaveLogs, r.Oldest = logs.have, logs.oldest
	cant := unreadSet{}
	if logs.claims {
		cant.add("which logins really happened", "the only login log is a file that any account on the server can write to")
	}
	setuidOnOtherFilesystems(h.Raw["mounts"], cant)
	readAll := r.Root || r.Sudo
	if !readAll {
		cant.add("other users' keys", "this login can read only its own files")
		cant.add("setuid files, file capabilities and polkit rules in directories this login cannot enter", "only root can list the directories that hold some of them")
		if !logs.have {
			cant.add("the login logs", "none of them could be read")
		}
		if !sudoersReadable(h.Sudoers) {
			cant.add("sudoers", "this login cannot read it")
		}
	}
	if len(h.UnreadIncludes()) > 0 {
		cant.add("the files that sudoers includes", "the scan reads only sudoers and its own directories")
	}
	for _, c := range sectionCaps {
		if slices.Contains(h.Cut, c.kind) {
			cant.add(c.list, "it is longer than the scan reads")
		}
	}
	if len(h.Raw["listening"]) == 0 {
		cant.add("the listening ports", "neither ss nor netstat listed any")
	}
	if h.sshdSettingsUnknown() {
		cant.add("sshd settings that need sshd -T", "sshd -T gave nothing, which takes root, and the config files are unreadable, or read only as far as the first Match")
	}
	shadow := parseShadow(h.Raw["shadow"])
	if shadow == nil {
		cant.add("who has a password", "the password database could not be read")
	}
	var passwordOn bool
	r.Settings, passwordOn = h.risks()
	for _, a := range h.Accounts {
		r.Ways = append(r.Ways, h.accountWays(a, passwordOn && shadow[a.Name] == "hash", logs, cant)...)
	}
	r.Ways = append(r.Ways, h.sshdWays(logs, cant)...)
	r.Ways = append(r.Ways, remoteWays(h.Raw["listening"], h.Raw["procs"])...)
	r.Ways = append(r.Ways, tailscaleWay(h.Raw["tailscale"], cant)...)
	r.Local = localFindings(h.Polkit, h.Raw["setuid"], h.Raw["caps"])
	for i := range r.Ways {
		if judge != nil {
			r.Ways[i].RootWhy = judge(&h, r.Ways[i])
		}
		r.Ways[i].Advice = advice(r.Ways[i])
	}
	r.CantRead = cant.list()
	return r
}

const maxMountsShown = 10

// setuidOnOtherFilesystems adds the filesystems that allow setuid files and are mounted off the root filesystem, which the
// setuid walk did not search. The mount points are host text, so they stand only in the reason, quoted and clipped.
func setuidOnOtherFilesystems(mounts []string, cant unreadSet) {
	const what = "setuid files on other filesystems"
	points, read := unwalkedFilesystems(mounts)
	switch {
	case !read:
		cant.add(what, "the list of mounted filesystems could not be read")
	case len(points) > 0:
		shown := make([]string, 0, maxMountsShown)
		for _, p := range points[:min(len(points), maxMountsShown)] {
			shown = append(shown, canon.Quote([]byte(p)))
		}
		why := "the scan looks for them only on the root filesystem, and these others allow setuid files: " + strings.Join(shown, ", ")
		if more := len(points) - len(shown); more > 0 {
			why += " and " + strconv.Itoa(more) + " more"
		}
		cant.add(what, why)
	}
}

// accountWays are the keys of an account's authorized_keys files, and its password when password login is on and it has one.
// A file that was not read leaves the account's keys unknown, and says so by the account's name, since it is not "no keys".
func (h Host) accountWays(a Account, hasPassword bool, logs logSummary, cant unreadSet) []Way {
	var ways []Way
	for _, f := range a.AuthFiles {
		if f.Error != "" {
			cant.add("the keys of the account "+canon.Quote([]byte(a.Name)), f.Error)
		}
		for _, k := range f.Keys {
			w := Way{Account: a.Name, Kind: "key", Name: keyName(k.Comment), Fingerprint: k.Fingerprint, File: f.Path, Last: logs.lastKey(a.Name, k.Fingerprint, k.CA)}
			if k.CA {
				w.Kind = "certificate authority"
			}
			for _, o := range k.Options {
				if cmd, ok := strings.CutPrefix(o, "command="); ok {
					w.Detail = "runs only " + strings.Trim(cmd, `"`)
				}
			}
			ways = append(ways, w)
		}
	}
	if hasPassword {
		ways = append(ways, Way{Account: a.Name, Kind: "password", Name: "password", Last: logs.lastPassword(a.Name)})
	}
	return ways
}

// sshdWays are the ways that sshd's own configuration adds. Each account has its own sshd -T -C values, which differ where
// a Match block applies, so every account is judged.
func (h Host) sshdWays(logs logSummary, cant unreadSet) []Way {
	var ways []Way
	for _, cmd := range h.sshdValues("authorizedkeyscommand") {
		ways = append(ways, Way{Account: "any account the command names", Kind: "command that hands out keys", Name: cmd.value, Detail: cmd.scope(len(h.Accounts))})
	}
	for _, ca := range h.sshdValues("trustedusercakeys") {
		keys := h.CAFiles[ca.value].Keys
		if len(keys) == 0 {
			cant.add("the certificate authority file", "no key could be read from it")
		}
		for _, k := range keys {
			ways = append(ways, Way{Account: "any account its certificates name", Kind: "certificate authority", Name: keyName(k.Comment),
				Fingerprint: k.Fingerprint, File: ca.value, Detail: ca.scope(len(h.Accounts)), Last: logs.lastKey("", k.Fingerprint, true)})
		}
	}
	return ways
}

type accountsWith struct {
	value string
	names []string
}

func (g accountsWith) scope(n int) string {
	if len(g.names) == n {
		return ""
	}
	return "only for the accounts " + strings.Join(g.names, ", ")
}

func (h Host) sshdValues(key string) []accountsWith {
	groups := make([]accountsWith, 0, len(h.Accounts))
	for _, a := range h.Accounts {
		v := h.setting(a, key)
		if v == "" || v == "none" {
			continue
		}
		if i := slices.IndexFunc(groups, func(g accountsWith) bool { return g.value == v }); i >= 0 {
			groups[i].names = append(groups[i].names, a.Name)
		} else {
			groups = append(groups, accountsWith{v, []string{a.Name}})
		}
	}
	return groups
}

// sshdSettingsUnknown says whether the settings of some account, which sshd -T did not give, are not all in the config
// lines that [Host.setting] reads. [Host.configLinesComplete] decides that, and it is the only place that does.
func (h Host) sshdSettingsUnknown() bool {
	return slices.ContainsFunc(h.Accounts, func(a Account) bool { return !a.sshdAnswered() }) && !h.configLinesComplete()
}

// configLinesComplete says whether the config lines hold every setting that [Host.setting] can return. They are not complete
// when a Match or an Include hides a value, nor when there are none, since a file that this login cannot read sends no
// lines.
func (h Host) configLinesComplete() bool {
	return len(h.ConfigLines) > 0 && !slices.ContainsFunc(h.ConfigLines, func(l string) bool {
		f := strings.Fields(l)
		return len(f) > 0 && (strings.EqualFold(f[0], "match") || strings.EqualFold(f[0], "include"))
	})
}

func tailscaleWay(lines []string, cant unreadSet) []Way {
	switch {
	case slices.ContainsFunc(lines, func(l string) bool { return strings.Contains(l, `"RunSSH": true`) }):
		return []Way{{Account: "any account the tailnet's SSH policy allows", Kind: "remote access", Name: "Tailscale SSH",
			Detail: "the tailnet's policy decides who gets in, and as which account"}}
	case slices.Contains(lines, "unreadable"):
		cant.add("whether Tailscale SSH is on", "its settings could not be read")
	}
	return nil
}

// parseShadow reads "account:state" lines, where the state is hash, empty or locked, and returns nil when the collector
// could not read the shadow database.
func parseShadow(lines []string) map[string]string {
	var m map[string]string
	for _, l := range lines {
		if user, state, ok := strings.Cut(l, ":"); ok {
			if m == nil {
				m = map[string]string{}
			}
			m[user] = state
		}
	}
	return m
}

func (h Host) risks() (risks []string, passwordOn bool) {
	known := slices.ContainsFunc(h.Accounts, Account.sshdAnswered)
	rootLogin := ""
	for _, a := range h.Accounts {
		if a.Name == "root" || rootLogin == "" {
			rootLogin = h.flag(a, "permitrootlogin")
		}
		pw := h.flag(a, "passwordauthentication")
		kb := h.flag(a, "kbdinteractiveauthentication")
		if kb == "" {
			kb = h.flag(a, "challengeresponseauthentication")
		}
		passwordOn = passwordOn || pw == "yes" || (pw == "" && !known) || (kb == "yes" && h.flag(a, "usepam") == "yes")
	}
	if passwordOn {
		risks = append(risks, "password login is on")
	}
	if rootLogin == "yes" && passwordOn {
		risks = append(risks, "root login with a password is on")
	}
	return risks, passwordOn
}

func (h Host) flag(a Account, key string) string { return strings.ToLower(h.setting(a, key)) }

// sshdAnswered says whether sshd -T gave the account's settings. A map that holds only lines that start with "error" is no
// answer, so a host whose sshd -T failed reads as unread and not as known.
func (a Account) sshdAnswered() bool {
	for k := range a.SSHD {
		if !strings.HasPrefix(strings.ToLower(k), "error") {
			return true
		}
	}
	return false
}

// setting is the account's value of an sshd option: the effective one from sshd -T, else the first one in the config files
// before any Match block, which is the one sshd takes.
func (h Host) setting(a Account, key string) string {
	if v, ok := a.SSHD[key]; ok {
		return strings.TrimSpace(v)
	}
	for _, l := range h.ConfigLines {
		f := strings.Fields(l)
		switch {
		case len(f) == 0:
		case strings.EqualFold(f[0], "match"):
			return ""
		case strings.EqualFold(f[0], key) && len(f) > 1:
			return strings.Join(f[1:], " ")
		}
	}
	return ""
}

func sudoersReadable(files []File) bool {
	return len(files) > 0 && !slices.ContainsFunc(files, func(f File) bool { return slices.ContainsFunc(f.Lines, unreadable) })
}

func keyName(comment string) string {
	if comment == "" {
		return "(no name)"
	}
	return comment
}

func advice(w Way) string {
	switch {
	case w.Kind == "password":
		return "Turn password login off once your keys work, or lock this account's password."
	case w.Kind == "command that hands out keys":
		return "Check what this command returns, and who can change it."
	case w.Kind == "certificate authority":
		return "Check who holds this certificate authority's private key, and remove it if nobody uses it."
	case w.Kind == "cloud agent":
		return "Keep it if you use the provider's console to reach this server; otherwise remove it."
	case w.Kind == "remote access":
		return "Remove it, or make it listen only on this machine, if nobody needs it."
	case w.RootWhy != "" && w.Last.State == lastNone:
		return "Remove this key: it reaches root and has not been used in the logs."
	case w.RootWhy != "":
		return "Check that you still use this key; it reaches root."
	case w.Last.State == lastNone:
		return "Remove this key if you no longer use it."
	}
	return "Keep it if you still use it."
}
