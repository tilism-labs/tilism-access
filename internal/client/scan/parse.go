package scan

import (
	"encoding/hex"
	"errors"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"
)

// ErrBadOutput is the refusal of collector output that is not whole: empty, without its "=== end" head, or holding a line
// that is neither a head nor od's hex. Any of these would otherwise read as a smaller server.
var ErrBadOutput = errors.New("scan: the collector output is cut short or is not the collector's")

const maxOptionLen = 160

// Key is a public key of an authorized_keys or certificate authority file. The key material is dropped after its
// fingerprint is taken.
type Key struct {
	Type        string   `json:"type"`
	Fingerprint string   `json:"fingerprint"`
	Comment     string   `json:"comment,omitempty"`
	Options     []string `json:"options,omitempty"`
	CA          bool     `json:"cert_authority,omitempty"`
}

// KeyFile is what 1 authorized_keys or certificate authority file held. An Error says that the file was not read in full,
// and never that it holds no keys, so the keys that were parsed stay in Keys beside it.
type KeyFile struct {
	Path     string `json:"path"`
	Keys     []Key  `json:"keys"`
	Unparsed []int  `json:"unparsed_lines,omitempty"` // line numbers only, never their text
	Error    string `json:"error,omitempty"`
	Cut      bool   `json:"cut,omitempty"` // the file held more than the collector reads, so keys after that are not in Keys
}

type Account struct {
	Name      string            `json:"name"`
	UID       string            `json:"uid"`
	Shell     string            `json:"shell"`
	Home      string            `json:"home"`
	Groups    []string          `json:"groups,omitempty"`
	GIDs      []string          `json:"gids,omitempty"`
	SSHD      map[string]string `json:"sshd"`
	AuthFiles []KeyFile         `json:"authorized_keys_files,omitempty"`
}

// File is 1 file whose text the collector sent. For a sudoers or doas file the lines are its rules and directives, with
// blank lines and comments dropped.
type File struct {
	Path  string   `json:"path"`
	Lines []string `json:"lines,omitempty"`
}

type RootRun struct {
	Kind  string   `json:"kind"`
	Path  string   `json:"path"`
	Real  string   `json:"real_path"`
	Lines []string `json:"lines,omitempty"`
}

// Host is what the collector found on 1 host. Cut names the kinds of section that passed the size at which the collector
// stops, so that their lists are not complete.
type Host struct {
	Name        string              `json:"name"`
	Target      string              `json:"target"`
	CollectedAt string              `json:"collected_at"`
	Skipped     string              `json:"skipped,omitempty"`
	Meta        map[string]string   `json:"meta,omitempty"`
	Accounts    []Account           `json:"accounts,omitempty"`
	ConfigLines []string            `json:"sshd_config_lines,omitempty"`
	CAFiles     map[string]KeyFile  `json:"ca_and_revocation_files,omitempty"`
	Sudoers     []File              `json:"sudoers_files,omitempty"`
	Polkit      []File              `json:"polkit_rules,omitempty"`
	RootRuns    []RootRun           `json:"root_runs,omitempty"`
	Raw         map[string][]string `json:"sections,omitempty"`
	Cut         []string            `json:"cut_sections,omitempty"`
}

type section struct {
	kind, arg string
	data      []byte
}

// splitSections reads the collector's output into its sections. Every line is a head or hex, because only od and the heads
// of the collector write to its output, so any other line is not the collector's.
func splitSections(raw string) ([]section, error) {
	var secs []section
	for _, line := range strings.Split(raw, "\n") {
		if head, ok := strings.CutPrefix(line, "=== "); ok {
			kind, arg, _ := strings.Cut(head, " ")
			secs = append(secs, section{kind: kind, arg: arg})
			continue
		}
		hexText := strings.Join(strings.Fields(line), "")
		if hexText == "" {
			continue
		}
		if len(secs) == 0 {
			return nil, ErrBadOutput
		}
		last := &secs[len(secs)-1]
		data, err := hex.AppendDecode(last.data, []byte(hexText))
		if err != nil {
			return nil, ErrBadOutput
		}
		last.data = data
	}
	if len(secs) == 0 || secs[len(secs)-1].kind != "end" {
		return nil, ErrBadOutput
	}
	return secs, nil
}

// Parse reads the collector's output. Every byte that the host supplied is hex under a head of the collector's, and a
// section's values are apart by NULs, so nothing in it can end a section, forge one or move a field.
func Parse(raw string) (Host, error) {
	secs, err := splitSections(raw)
	if err != nil {
		return Host{}, err
	}
	p := parser{h: Host{Meta: map[string]string{}, CAFiles: map[string]KeyFile{}, Raw: map[string][]string{}}, byName: map[string]int{}}
	for _, s := range secs {
		data := string(s.data)
		if read, ok := sectionReaders[s.kind]; ok {
			read(&p, s.arg, data)
		}
		if reachedCap(s.kind, data) && !slices.Contains(p.h.Cut, s.kind) {
			p.h.Cut = append(p.h.Cut, s.kind)
		}
	}
	if p.h.Meta["os"] == "" {
		p.h.Meta["os"], _, _ = strings.Cut(p.h.Meta["kernel"], " ")
	}
	return p.h, nil
}

type parser struct {
	h      Host
	byName map[string]int
}

// sectionReaders read each kind of section. A kind that is not here is not the collector's, and is skipped.
var sectionReaders = map[string]func(p *parser, arg, data string){
	"meta":       func(p *parser, arg, data string) { p.h.Meta[arg] = strings.TrimSpace(data) },
	"os-release": func(p *parser, _, data string) { p.h.Meta["os"] = prettyName(data) },
	"passwd":     (*parser).readPasswd,
	"account":    (*parser).readAccount,
	"authfile": func(p *parser, _, data string) {
		if f, ok := fields(data, 3); ok {
			file := parseKeyFile(f[1], lines(f[2]))
			file.Cut = reachedCap("authfile", data)
			p.addKeyFile(f[0], file)
		}
	},
	"authpattern": keyFileNotRead("the path holds a token that the collector does not expand"),
	"authlink":    keyFileNotRead("the path is or goes through a link, or is deeper than the collector looks, so it was not read"),
	"authunread":  keyFileNotRead("the file is not a regular file, or this account cannot reach it"),
	"authdrop": keyFileNotRead("the file was not read: a scan as root reads an account's file as that account, with setpriv on Linux or " +
		"chroot -u on FreeBSD, and this host is another platform, lacks the tool, or the account cannot read the file"),
	"authroot": keyFileNotRead("a scan as root reads the file of an account with uid 0 only directly in the .ssh of /root or of /, when only root can " +
		"write both, and never reads that of an account whose uid or gid has 10 digits or more, and this file is not that"),
	"cafile":      fileReader(func(p *parser, path string, l []string) { p.h.CAFiles[path] = parseKeyFile(path, l) }),
	"sshd-config": fileReader(func(p *parser, _ string, l []string) { p.h.ConfigLines = append(p.h.ConfigLines, l...) }),
	"sudoers": fileReader(func(p *parser, path string, l []string) {
		p.h.Sudoers = append(p.h.Sudoers, File{Path: path, Lines: sudoersLines(path, l)})
	}),
	"polkit": fileReader(func(p *parser, path string, l []string) { p.h.Polkit = append(p.h.Polkit, File{path, l}) }),
	"rootrun": func(p *parser, kind, data string) {
		if f, ok := fields(data, 3); ok && f[0] != "" && strings.TrimSpace(f[1]) != "/dev/null" { // a masked unit runs nothing
			p.h.RootRuns = append(p.h.RootRuns, RootRun{Kind: kind, Path: f[0], Real: strings.TrimSpace(f[1]), Lines: lines(f[2])})
		}
	},
	"shadow": (*parser).readShadow,
	"setuid": func(p *parser, _, data string) {
		names := strings.Split(data, "\x00")
		p.h.Raw["setuid"] = append(p.h.Raw["setuid"], names[:len(names)-1]...)
	},
	"services": func(p *parser, _, data string) {
		for _, l := range lines(data) {
			if f := strings.Fields(l); len(f) > 0 {
				p.h.Raw["procs"] = append(p.h.Raw["procs"], f[0])
			}
		}
	},
	"tailscale": func(p *parser, _, data string) {
		p.h.Raw["tailscale"] = lines(data)
		if len(p.h.Raw["tailscale"]) == 0 {
			p.h.Raw["tailscale"] = []string{"unreadable"}
		}
	},
	"caps":         rawLines("caps"),
	"listening":    rawLines("listening"),
	"procs":        rawLines("procs"),
	"rootrun-stat": rawLines("rootrun-stat"),
	"authlog":      rawLines("authlog"),
	"authlog-file": rawLines("authlog-file"),
	"mounts":       rawLines("mounts"),
}

// keyFileNotRead reads a section for a key file that the collector did not read. The file stays in the account's files
// with reason as its error, so the account never reads as having no keys.
func keyFileNotRead(reason string) func(*parser, string, string) {
	return func(p *parser, _, data string) {
		if f, ok := fields(data, 2); ok {
			p.addKeyFile(f[0], KeyFile{Path: f[1], Error: reason})
		}
	}
}

// reachedCap says whether a section of this kind and data holds more than the size at which the collector cuts it, which is
// all that a collector reading 1 more than the size can send of a longer one.
func reachedCap(kind, data string) bool {
	for _, c := range sectionCaps {
		if c.kind != kind {
			continue
		}
		for range c.skip {
			_, data, _ = strings.Cut(data, "\x00")
		}
		size := len(data)
		if !c.bytes {
			size = strings.Count(data, "\n")
		}
		return size > c.size
	}
	return false
}

func fileReader(add func(p *parser, path string, lines []string)) func(*parser, string, string) {
	return func(p *parser, _, data string) {
		if f, ok := fields(data, 2); ok {
			add(p, f[0], lines(f[1]))
		}
	}
}

func rawLines(kind string) func(*parser, string, string) {
	return func(p *parser, _, data string) { p.h.Raw[kind] = append(p.h.Raw[kind], lines(data)...) }
}

var sudoersInclude = regexp.MustCompile(`^[#@]include(dir)?[ \t]+(\S+)`)

// sudoersLines are the lines of a sudoers or doas file that hold a rule or a directive, trimmed. In sudoers `#` followed
// by a digit is a rule for that uid and `#include` and `#includedir` are directives, while in doas.conf every `#` line is
// a comment.
func sudoersLines(path string, text []string) []string {
	doas := slices.Contains(union(doasFiles), path)
	var kept []string
	for _, l := range text {
		t := strings.TrimSpace(l)
		if rest, comment := strings.CutPrefix(t, "#"); t == "" || comment && (doas || !startsSudoersToken(rest)) {
			continue
		}
		kept = append(kept, t)
	}
	return kept
}

func startsSudoersToken(rest string) bool {
	return rest != "" && strings.IndexByte(digits, rest[0]) >= 0 || strings.HasPrefix(rest, "include")
}

// UnreadIncludes are the targets of the `#include` and `#includedir` directives of the sudoers files that the collector
// did not read. They are host text, so a caller that shows one clips it.
func (h Host) UnreadIncludes() []string {
	var unread []string
	dirs := sudoersDirs()
	for _, f := range h.Sudoers {
		for _, l := range f.Lines {
			m := sudoersInclude.FindStringSubmatch(l)
			if m == nil {
				continue
			}
			target := strings.Trim(m[2], `"`)
			read := slices.Contains(dirs, strings.TrimRight(target, "/"))
			if m[1] == "" {
				read = slices.ContainsFunc(h.Sudoers, func(s File) bool { return s.Path == target })
			}
			if !read {
				unread = append(unread, target)
			}
		}
	}
	return unread
}

func (p *parser) readPasswd(_, data string) {
	for _, l := range lines(data) {
		f := strings.Split(l, ":")
		if len(f) != 7 {
			continue
		}
		p.byName[f[0]] = len(p.h.Accounts)
		p.h.Accounts = append(p.h.Accounts, Account{Name: f[0], UID: f[2], Shell: f[6], Home: f[5], SSHD: map[string]string{}})
	}
}

func (p *parser) readAccount(_, data string) {
	f, ok := fields(data, 4)
	if !ok {
		return
	}
	if i, known := p.byName[f[0]]; known {
		a := &p.h.Accounts[i]
		a.Groups, a.GIDs, a.SSHD = strings.Fields(f[1]), strings.Fields(f[2]), sshdSettings(lines(f[3]))
	}
}

func (p *parser) addKeyFile(user string, f KeyFile) {
	if i, known := p.byName[user]; known {
		p.h.Accounts[i].AuthFiles = append(p.h.Accounts[i].AuthFiles, f)
	}
}

func (p *parser) readShadow(_, data string) {
	for _, l := range lines(data) {
		name, mark, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		state := "hash"
		switch mark {
		case "":
			state = "empty"
		case "!", "*":
			state = "locked"
		}
		p.h.Raw["shadow"] = append(p.h.Raw["shadow"], name+":"+state)
	}
}

func fields(data string, n int) ([]string, bool) {
	f := strings.SplitN(data, "\x00", n)
	return f, len(f) == n
}

func lines(text string) []string {
	if text == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(text, "\n"), "\n")
}

func prettyName(text string) string {
	for _, l := range lines(text) {
		if v, ok := strings.CutPrefix(l, "PRETTY_NAME="); ok {
			return strings.Trim(v, `"`)
		}
	}
	return ""
}

// sshdSettings reads sshd -T lines. A key that repeats (hostkey) keeps all its values, and the host's own error line is a
// setting called "error".
func sshdSettings(lines []string) map[string]string {
	m := map[string]string{}
	for _, l := range lines {
		k, v, _ := strings.Cut(l, " ")
		if prev, ok := m[k]; ok {
			v = prev + " " + v
		}
		m[k] = v
	}
	return m
}

// unreadable says whether a line is the reader's own refusal. It goes by the prefix that cat gives its messages, and not
// by words inside the line, since the owner of a file could put those in a comment to keep a key out of the report.
func unreadable(line string) bool {
	return strings.HasPrefix(line, "cat: ")
}

func parseKeyFile(path string, lines []string) KeyFile {
	f := KeyFile{Path: path}
	for i, l := range lines {
		text := strings.TrimSpace(l)
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		if unreadable(text) {
			f.Error = text
			continue
		}
		pub, comment, opts, _, err := ssh.ParseAuthorizedKey([]byte(text))
		if err != nil {
			f.Unparsed = append(f.Unparsed, i+1)
			continue
		}
		k := Key{Type: pub.Type(), Fingerprint: ssh.FingerprintSHA256(pub), Comment: comment}
		for _, o := range opts {
			k.CA = k.CA || o == "cert-authority"
			k.Options = append(k.Options, o[:min(len(o), maxOptionLen)])
		}
		f.Keys = append(f.Keys, k)
	}
	return f
}
