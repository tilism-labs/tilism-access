package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

type Kind string

const (
	KindLoginAlarm       Kind = "login-alarm"
	KindLoginUnverified  Kind = "login-unverified"
	KindRowAlarm         Kind = "row-alarm"
	KindRowUnverifiable  Kind = "row-unverifiable"
	KindWithheld         Kind = "withheld"
	KindNotCoveredRun    Kind = "not-covered-run"
	KindLostLogin        Kind = "lost-login"
	KindNotCoveredPeriod Kind = "not-covered-period"
	KindReusedNumbers    Kind = "reused-numbers"
	KindClock            Kind = "clock"
	KindGap              Kind = "gap"
	KindRefusal          Kind = "refusal"
	KindDropAlarm        Kind = "drop-alarm"
	KindDropNotice       Kind = "drop-notice"

	// kindOverflow is the kind that the overflow alarm's ID is made from. No group has it.
	kindOverflow Kind = "overflow"
)

const (
	tierAlarm      = "alarm"
	tierUnverified = "unverified"
	tierNotice     = "notice"
	noTier         = ""
)

const (
	// MaxGroups is the most open groups that the device keeps, and MaxDetails the most entries of a group that keep their
	// details. The `max=` of the tags below spells the same numbers.
	MaxGroups  = 4096
	MaxDetails = 64

	groupIDPrefix    = "a-"
	groupIDDigits    = 32
	groupIDHashBytes = groupIDDigits / 2
	groupDayLayout   = "2006-01-02"
	groupKeySep      = "\x00"
)

type kindInfo struct {
	tier    string
	hasHost bool
}

var kinds = map[Kind]kindInfo{
	KindLoginAlarm:       {tierAlarm, true},
	KindLoginUnverified:  {tierUnverified, true},
	KindRowAlarm:         {tierAlarm, false},
	KindRowUnverifiable:  {tierUnverified, false},
	KindWithheld:         {tierAlarm, true},
	KindNotCoveredRun:    {tierUnverified, true},
	KindLostLogin:        {tierAlarm, true},
	KindNotCoveredPeriod: {noTier, true},
	KindReusedNumbers:    {tierAlarm, true},
	KindClock:            {tierAlarm, false},
	KindGap:              {noTier, false},
	KindRefusal:          {noTier, false},
	KindDropAlarm:        {tierAlarm, false},
	KindDropNotice:       {tierNotice, false},
}

// Tier is the tier of a group of kind k: "alarm", "unverified", "notice", or "" for none. A kind that is not 1 of the 14 is
// ok false.
func (k Kind) Tier() (tier string, ok bool) {
	info, ok := kinds[k]
	return info.tier, ok
}

// Entry is the detail of 1 open entry: a member that its kind does not have is its zero value, and the group's kind decides
// which are read. Times are UTC microseconds, and a time that the device has no value for is 0.
type Entry struct {
	Account   string      `bundle:"account,omitempty"`
	At        uint64      `bundle:"at"`
	KeyID     string      `bundle:"key_id,omitempty"`
	Late      []LateLogin `bundle:"late,omitempty,max=500"`
	Reason    string      `bundle:"reason,omitempty"`
	ReportKey string      `bundle:"report_key,omitempty"`
	SeqFrom   uint64      `bundle:"seq_from,omitempty"`
	SeqTo     uint64      `bundle:"seq_to,omitempty"`
	Serial    uint64      `bundle:"serial,omitempty,decimal"`
	Since     uint64      `bundle:"since,omitempty"`
	To        uint64      `bundle:"to,omitempty"`
}

// LateLogin is what the login check listed for a login of a report that a withheld run listed as missing and that a later run
// read. It is kept in the run's entry and not in a group of its own, so that the run keeps its tier.
type LateLogin struct {
	Account string `bundle:"account"`
	At      uint64 `bundle:"at"`
	KeyID   string `bundle:"key_id"`
	Reason  string `bundle:"reason,omitempty"`
}

const (
	// MaxLatePerEntry is the most late logins of 1 entry, and MaxLate the most across all entries, so that a flood of late
	// reports can't grow the state past its cap. A late login that [OpenSet.addLate] has no room for is listed in a group of its
	// own, which over-reports and never hides it.
	MaxLatePerEntry = hostreport.MaxBatch
	MaxLate         = 4096
)

// Group is the open entries of 1 host, 1 kind and 1 UTC day, with their count and the details of the first 64 of them. A
// flood on 1 host and 1 day grows Count and nothing else.
type Group struct {
	Count   uint64  `bundle:"count"`
	Day     string  `bundle:"day"`
	Entries []Entry `bundle:"entries,max=64"`
	Host    string  `bundle:"host,omitempty"`
	Kind    Kind    `bundle:"kind"`
}

// OpenSet is the open entries of the device: at most [MaxGroups] groups in the order that they were made, which keeps the oldest,
// and the 1 overflow alarm.
type OpenSet struct {
	Groups []Group `bundle:"groups,omitempty,max=4096"`
	// Overflow is the number of entries that the groups past the cap would have held. It names no host, account, key ID or
	// time.
	Overflow uint64 `bundle:"overflow,omitempty"`
}

var ErrNoGroup = errors.New("audit: no open group has that ID")

// ErrEntry is an entry that no group can hold: a kind that does not exist, a host that the kind does not take or lacks, or a
// time of no day.
var ErrEntry = errors.New("audit: entry has no group")

func dayOf(at uint64) string {
	return time.UnixMicro(int64(at)).UTC().Format(groupDayLayout) //nolint:gosec // G115: at is held to 2^53-1 by the state's decode
}

// GroupID is the ID that `tilism audit dismiss` takes: "a-" and the first 32 hexadecimal digits of the SHA-256 of the host, 1
// NUL, the kind, 1 NUL and the day. It is the 1 spelling, so a group has the same ID whenever it exists.
func GroupID(host string, kind Kind, day string) string {
	sum := sha256.Sum256([]byte(host + groupKeySep + string(kind) + groupKeySep + day))
	return groupIDPrefix + hex.EncodeToString(sum[:groupIDHashBytes])
}

func OverflowID() string { return GroupID("", kindOverflow, "") }

func ValidGroupID(s string) bool {
	digits, ok := strings.CutPrefix(s, groupIDPrefix)
	return ok && len(digits) == groupIDDigits && !strings.ContainsFunc(digits, func(r rune) bool {
		return (r < '0' || r > '9') && (r < 'a' || r > 'f')
	})
}

func (g Group) ID() string { return GroupID(g.Host, g.Kind, g.Day) }

func checkKey(host string, kind Kind, day string) error {
	info, known := kinds[kind]
	switch {
	case !known:
		return fmt.Errorf("%w: the kind %q is none of the kinds", ErrEntry, string(kind))
	case info.hasHost && !names.ValidHost(host):
		return fmt.Errorf("%w: the kind %s needs a host name", ErrEntry, kind)
	case !info.hasHost && host != "":
		return fmt.Errorf("%w: the kind %s names no host", ErrEntry, kind)
	}
	if t, err := time.Parse(groupDayLayout, day); err != nil || t.Format(groupDayLayout) != day {
		return fmt.Errorf("%w: %q is not a UTC date", ErrEntry, day)
	}
	return nil
}

// Add lists an entry in the group of its day, raising its count even at the cap, and keeps its details only while the group
// holds fewer than 64. Past 4,096 groups an entry of a new group is counted in the overflow alarm and nowhere else, so that a
// flood can't push out what was listed first. It refuses an entry that no group can hold, and changes nothing then.
func (o *OpenSet) Add(host string, kind Kind, e Entry) error {
	day := dayOf(e.At)
	if err := checkKey(host, kind, day); err != nil {
		return err
	}
	i := slices.IndexFunc(o.Groups, func(g Group) bool { return g.Host == host && g.Kind == kind && g.Day == day })
	if i < 0 {
		if len(o.Groups) >= MaxGroups {
			o.Overflow++
			return nil
		}
		o.Groups = append(o.Groups, Group{Day: day, Host: host, Kind: kind})
		i = len(o.Groups) - 1
	}
	g := &o.Groups[i]
	g.Count++
	if len(g.Entries) < MaxDetails {
		g.Entries = append(g.Entries, e)
	}
	return nil
}

func (o OpenSet) lateCount() int {
	n := 0
	for _, g := range o.Groups {
		for _, e := range g.Entries {
			n += len(e.Late)
		}
	}
	return n
}

// addLate adds l to the entry of the withheld run of host that lists the report seq of reportKey, and reports whether it did. It
// does not when the owner dismissed the run, the run's entry has no detail, or the entry or the device holds all the late logins
// that it may, and the caller then lists the login in a group of its own.
func (o *OpenSet) addLate(host, reportKey string, seq uint64, l LateLogin) bool {
	if o.lateCount() >= MaxLate {
		return false
	}
	for gi := range o.Groups {
		g := &o.Groups[gi]
		if g.Host != host || g.Kind != KindWithheld {
			continue
		}
		for ei := range g.Entries {
			if e := &g.Entries[ei]; e.ReportKey == reportKey && e.SeqFrom <= seq && seq <= e.SeqTo && len(e.Late) < MaxLatePerEntry {
				// The entry's list may be shared with the state that the run was given, so the append must copy.
				e.Late = append(e.Late[:len(e.Late):len(e.Late)], l)
				return true
			}
		}
	}
	return false
}

// Dismiss removes the group that id names, or the overflow alarm when it names that, and nothing else. An ID that no open
// group has is [ErrNoGroup] and changes nothing.
func (o *OpenSet) Dismiss(id string) error {
	if id == OverflowID() && o.Overflow > 0 {
		o.Overflow = 0
		return nil
	}
	i := slices.IndexFunc(o.Groups, func(g Group) bool { return g.ID() == id })
	if i < 0 {
		return ErrNoGroup
	}
	o.Groups = slices.Delete(o.Groups, i, i+1)
	return nil
}

func (g Group) validate() error {
	if err := checkKey(g.Host, g.Kind, g.Day); err != nil {
		return err
	}
	if g.Count == 0 || uint64(len(g.Entries)) != min(g.Count, MaxDetails) {
		return fmt.Errorf("audit: group %s has a count of %d and %d entries", g.ID(), g.Count, len(g.Entries))
	}
	for _, e := range g.Entries {
		if dayOf(e.At) != g.Day {
			return fmt.Errorf("audit: group %s holds an entry of another day", g.ID())
		}
		if e.ReportKey != "" && !names.ValidFingerprint(e.ReportKey) {
			return fmt.Errorf("audit: group %s holds an entry whose report key is no fingerprint", g.ID())
		}
		if len(e.Late) > 0 && g.Kind != KindWithheld {
			return fmt.Errorf("audit: group %s holds late logins, which only a withheld run takes", g.ID())
		}
	}
	return nil
}

func (o OpenSet) validate() error {
	if len(o.Groups) > MaxGroups {
		return fmt.Errorf("audit: %d open groups, and the cap is %d", len(o.Groups), MaxGroups)
	}
	if n := o.lateCount(); n > MaxLate {
		return fmt.Errorf("audit: %d late logins, and the cap is %d", n, MaxLate)
	}
	seen := make(map[string]bool, len(o.Groups))
	for _, g := range o.Groups {
		if err := g.validate(); err != nil {
			return err
		}
		if seen[g.ID()] {
			return fmt.Errorf("audit: 2 open groups have the ID %s", g.ID())
		}
		seen[g.ID()] = true
	}
	return nil
}
