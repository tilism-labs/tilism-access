package scan

import (
	"slices"
	"strings"
	"time"
)

type lastState int

const (
	lastUnknown lastState = iota
	lastUsed
	lastNone
)

// Last is when a way in was last used, as far as the host's auth logs can say. It never claims "never used": a log that
// starts on 3 Aug can only say "not used since 3 Aug".
type Last struct {
	State  lastState
	At     time.Time
	Oldest time.Time
}

func (l Last) Short(now time.Time) string {
	switch l.State {
	case lastUsed:
		return "last used " + dayText(l.At, now)
	case lastNone:
		return "not used since " + dayText(l.Oldest, now)
	case lastUnknown:
	}
	return "unknown"
}

func dayText(t, now time.Time) string {
	if t.Year() != now.Year() {
		return t.Format("2 Jan 2006")
	}
	return t.Format("2 Jan")
}

type logSummary struct {
	have   bool
	cut    bool // the digest passed its size, and the collector sends its LAST lines in no order, so the dropped ones are any
	claims bool // the digest is of log files that any account can write, so its logins are claims and prove nothing
	oldest time.Time
	last   map[[4]string]time.Time
}

// loginLogs is the digest that a report judges logins by: the journal's when it has an oldest line, otherwise the log
// files', marked as claims since any account can write their lines. The files are never merged into a journal that was read,
// because a forged line would then move a key's last use.
func loginLogs(h Host, now time.Time) logSummary {
	if journal := newLogSummary(h.Raw["authlog"], now, slices.Contains(h.Cut, "authlog")); journal.have {
		return journal
	}
	files := newLogSummary(h.Raw["authlog-file"], now, slices.Contains(h.Cut, "authlog-file"))
	files.claims = files.have
	return files
}

func newLogSummary(lines []string, now time.Time, cut bool) logSummary {
	s := logSummary{cut: cut, last: map[[4]string]time.Time{}}
	for _, l := range lines {
		f := strings.Split(strings.TrimSpace(l), "|")
		switch {
		case f[0] == "OLDEST" && len(f) == 2:
			if t, ok := parseLogTime(f[1], now); ok {
				if !s.have || t.Before(s.oldest) {
					s.oldest = t
				}
				s.have = true
			}
		case f[0] == "LAST" && len(f) == 6:
			if t, ok := parseLogTime(f[5], now); ok {
				k := [4]string{f[1], f[2], f[3], f[4]}
				if t.After(s.last[k]) {
					s.last[k] = t
				}
			}
		}
	}
	return s
}

// newest is the newest login that match accepts, as the way's Last. A cut digest may have dropped the way's logins, so it
// never says that there were none.
func (s logSummary) newest(match func(k [4]string) bool) Last {
	var at time.Time
	for k, t := range s.last {
		if match(k) && t.After(at) {
			at = t
		}
	}
	switch {
	case !s.have:
		return Last{}
	case at.IsZero() && s.cut:
		return Last{}
	case at.IsZero():
		return Last{State: lastNone, Oldest: s.oldest}
	}
	return Last{State: lastUsed, At: at}
}

func (s logSummary) lastKey(user, fp string, ca bool) Last {
	return s.newest(func(k [4]string) bool {
		return k[1] == "publickey" && (user == "" || k[0] == user) && (k[2] == fp || (ca && k[3] == fp))
	})
}

func (s logSummary) lastPassword(user string) Last {
	return s.newest(func(k [4]string) bool {
		return k[0] == user && (k[1] == "password" || k[1] == "keyboard-interactive")
	})
}

var logLayouts = []string{"2006-01-02T15:04:05.999999999Z07:00", "2006-01-02T15:04:05-0700", "2006-01-02T15:04:05Z07:00"}

func parseLogTime(s string, now time.Time) (time.Time, bool) {
	s = strings.TrimSpace(s)
	for _, layout := range logLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	t, err := time.ParseInLocation("Jan _2 15:04:05", strings.Join(strings.Fields(s), " "), now.Location())
	if err != nil {
		return time.Time{}, false
	}
	t = time.Date(now.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, now.Location())
	if t.After(now.Add(24 * time.Hour)) {
		t = t.AddDate(-1, 0, 0)
	}
	return t, true
}
