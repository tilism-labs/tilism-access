package scan

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

type SharedKey struct{ Name, Fingerprint, Last string }

// Shared finds the keys that are on every server that was read, when it read 2 or more. Last words the key's newest use on
// any of them, else the earliest "not used since", else "unknown".
func Shared(reports []HostReport, now time.Time) []SharedKey {
	read := slices.DeleteFunc(slices.Clone(reports), func(r HostReport) bool { return r.Skipped != "" })
	if len(read) < 2 {
		return nil
	}
	type seen struct {
		name  string
		lasts []Last
	}
	byPrint := map[string]*seen{}
	for _, r := range read {
		onThis := map[string]bool{}
		for _, w := range r.Ways {
			if w.Kind != "key" || w.Fingerprint == "" || onThis[w.Fingerprint] {
				continue
			}
			onThis[w.Fingerprint] = true
			s := byPrint[w.Fingerprint]
			if s == nil {
				s = &seen{name: w.Name}
				byPrint[w.Fingerprint] = s
			}
			s.lasts = append(s.lasts, w.Last)
		}
	}
	var out []SharedKey
	for fp, s := range byPrint {
		if len(s.lasts) == len(read) {
			out = append(out, SharedKey{Name: s.name, Fingerprint: fp, Last: mergeLast(s.lasts).Short(now)})
		}
	}
	slices.SortFunc(out, func(a, b SharedKey) int { return strings.Compare(a.Name+a.Fingerprint, b.Name+b.Fingerprint) })
	return out
}

func mergeLast(lasts []Last) Last {
	var out Last
	for _, l := range lasts {
		switch {
		case l.State == lastUsed && (out.State != lastUsed || l.At.After(out.At)):
			out = l
		case l.State == lastNone && out.State != lastUsed && (out.State == lastUnknown || l.Oldest.Before(out.Oldest)):
			out = l
		}
	}
	return out
}

// Show is what --show-commands prints for host: the ssh line as a shell would take it, and the script that ssh is given on its
// standard input.
func Show(ctx context.Context, environ []string, host string, sudo bool) string {
	argv := Command(ctx, environ, host, sudo)
	for i, a := range argv {
		if a == "" || strings.Trim(a, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"+digits+"@%+=:,./_-") != "" {
			argv[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
	}
	return "$ " + strings.Join(argv, " ") + " < script\n--- script ---\n" + Script() + "--- end of script ---\n"
}

type totals struct {
	ways, root, servers, local int
	judged                     bool
}

func countReports(reports []HostReport) totals {
	t := totals{judged: true}
	for _, r := range reports {
		if r.Skipped == "" {
			t.servers++
			t.ways, t.root, t.local = t.ways+len(r.Ways), t.root+r.ToRoot(), t.local+len(r.Local)
			t.judged = t.judged && r.RootJudged
		}
	}
	return t
}

// sentence is the opening line of both outputs. It never says "0 of them lead to root" of servers that were not read or not
// judged.
func (t totals) sentence() string {
	rootText := "Which of them reach root is not judged yet."
	switch {
	case t.servers == 0:
		rootText = "No server could be read."
	case t.judged:
		rootText = plural(t.root, "of them leads", "of them lead") + " to root."
	}
	return fmt.Sprintf("Found %s across %s. %s", plural(t.ways, "way in", "ways in"), plural(t.servers, "server", "servers"), rootText)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

// Summary is the text that a scan prints. Text that a host supplied (a key's name) goes through [canon.Quote], which
// escapes and clips it.
func Summary(reports []HostReport, reportPath string, now time.Time) string {
	var b strings.Builder
	t := countReports(reports)
	b.WriteString(t.sentence() + "\n")
	for _, r := range reports {
		b.WriteString("  " + r.Name + "   " + serverLine(r) + "\n")
	}
	if shared := Shared(reports, now); len(shared) > 0 {
		fmt.Fprintf(&b, "\n%s on every server, including %s, %s.\n", plural(len(shared), "key is", "keys are"), canon.Quote([]byte(shared[0].Name)), shared[0].Last)
	}
	if t.local > 0 {
		fmt.Fprintf(&b, "%s on the servers could also lead to root (polkit rules, setuid files, capabilities); the report lists them.\n", plural(t.local, "thing", "things"))
	}
	if reportPath != "" {
		b.WriteString("Full report: " + reportPath + "\n")
	}
	return b.String()
}

func serverLine(r HostReport) string {
	if r.Skipped != "" {
		return "not read: " + r.Skipped
	}
	line := plural(len(r.Ways), "way in", "ways in")
	if r.RootJudged {
		line += ", " + strconv.Itoa(r.ToRoot()) + " to root"
	}
	if len(r.Settings) > 0 {
		line += ", " + strings.Join(r.Settings, ", ")
	}
	if len(r.CantRead) > 0 {
		what := make([]string, len(r.CantRead))
		for i, u := range r.CantRead {
			what[i] = u.What // the reasons can hold host text, which the report shows escaped and a terminal does not
		}
		line += "; could not read " + strings.Join(what, ", ")
		if !r.Root && !r.Sudo {
			line += " (--sudo may read more)"
		}
	}
	return line
}
