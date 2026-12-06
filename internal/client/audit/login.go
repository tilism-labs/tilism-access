package audit

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// loginLeeway is how long past a row's valid_before a login's time may fall and still hold the row. No other leeway exists.
const loginLeeway = 5 * time.Second

const (
	reasonNotTied       = "not-tied"
	reasonRowDropped    = "row-dropped"
	reasonBeforeStart   = "before-start"
	reasonFirstCheckRow = "first-check-row"
)

type caClass int

const (
	// caJudged is a login under a routine CA that a verified policy version named with the vendor as its operator.
	caJudged caClass = iota
	// caSkipped is a login under an admin key, a delegation's key, or a routine CA that the owner runs.
	caSkipped
	// caOutside is a login under any other CA, which is shown as outside Tilism Access with no alarm.
	caOutside
)

// outcome is what the login check lists for 1 login: kind is [KindLoginAlarm] or [KindLoginUnverified] with its reason, or "" for a
// login that is cleared or skipped. outside is a login under a CA that no version named, which is counted and not listed.
type outcome struct {
	kind    Kind
	reason  string
	outside bool
}

type rowID struct {
	ca     string
	serial uint64
	keyID  string
}

// loginCheck is the 1 owner of the verdict on a login, and reads policy only through [policydoc.RoutineCovers].
type loginCheck struct {
	state            *State
	archive          Archive
	versions, scopes []version
	vendor, skipped  map[string]bool
	byRow            map[rowID][]int
}

// newLoginCheck must run once the issuance check has kept the run's rows and noted the routine CA keys of its versions.
func newLoginCheck(s *State, archive Archive, versions []version) *loginCheck {
	c := &loginCheck{state: s, archive: archive, versions: versions, vendor: map[string]bool{}, skipped: map[string]bool{}}
	for _, ca := range s.RoutineCAs {
		if ca.Operator == "" {
			c.vendor[ca.Fingerprint] = true
		} else {
			c.skipped[ca.Fingerprint] = true
		}
	}
	for _, v := range versions {
		for fp := range v.signers {
			c.skipped[fp] = true
		}
	}
	return c
}

// classify judges a key that any version named as the vendor's routine CA, whatever else another version named it as.
func (c *loginCheck) classify(ca string) caClass {
	switch {
	case c.vendor[ca]:
		return caJudged
	case c.skipped[ca]:
		return caSkipped
	}
	return caOutside
}

func (c *loginCheck) judge(ctx context.Context, h Host, l hostreport.Login) (outcome, error) {
	switch c.classify(l.CA) {
	case caSkipped:
		return outcome{}, nil
	case caOutside:
		return outcome{outside: true}, nil
	case caJudged:
	}
	passed, failed := c.rowsFor(l)
	switch {
	case len(passed) > 0 && l.CertFP == "":
		return outcome{kind: KindLoginUnverified, reason: reasonNotTied}, nil
	case len(passed) == 0:
		return c.tier(h, l, failed, true), nil
	}
	covered, err := c.covered(ctx, passed, h.Name, l)
	if err != nil || covered {
		return outcome{}, err
	}
	return c.tier(h, l, passed, false), nil
}

// rowsFor are the kept rows of the login's CA, serial and key ID, and of its `cert_fp` when it names one, whose validity holds its
// `at`, split by whether the row passed the issuance check.
func (c *loginCheck) rowsFor(l hostreport.Login) (passed, failed []KeptRow) {
	for _, i := range c.index()[rowID{l.CA, l.Serial, l.KeyID}] {
		row := c.state.Kept[i]
		if (l.CertFP != "" && row.CertFP != l.CertFP) || !row.validAt(l.At) {
			continue
		}
		if row.Passed {
			passed = append(passed, row)
		} else {
			failed = append(failed, row)
		}
	}
	return passed, failed
}

func (r KeptRow) validAt(at uint64) bool {
	t := satMicros(at)
	return satMicros(r.ValidAfter) <= t && t <= satAdd(satMicros(r.ValidBefore), micros(loginLeeway))
}

func (c *loginCheck) index() map[rowID][]int {
	if c.byRow == nil {
		c.byRow = make(map[rowID][]int, len(c.state.Kept))
		for i, row := range c.state.Kept {
			id := rowID{row.CA, row.Serial, row.KeyID}
			c.byRow[id] = append(c.byRow[id], i)
		}
	}
	return c.byRow
}

// covered reports whether some version in the scope of some row that passed covers the agent that key_id names, the report's
// host and the login's user by [policydoc.RoutineCovers]. A scope that the archive can't give whole is an error that ends the
// run, and never a clean verdict.
func (c *loginCheck) covered(ctx context.Context, rows []KeptRow, host string, l hostreport.Login) (bool, error) {
	for _, row := range rows {
		scope, err := c.scopeOf(ctx, row)
		if err != nil {
			return false, err
		}
		if slices.ContainsFunc(scope, func(v version) bool { return policydoc.RoutineCovers(v.doc, l.KeyID, host, l.User) }) {
			return true, nil
		}
	}
	return false, nil
}

func (c *loginCheck) scopeOf(ctx context.Context, row KeptRow) ([]version, error) {
	all, err := c.scopeVersions(ctx)
	if err != nil {
		return nil, err
	}
	from := scopeOf(all, row.ScopeFrom)
	span := row.ScopeTo - row.ScopeFrom + 1
	if span > uint64(len(from)) || from[0].number != row.ScopeFrom || from[span-1].number != row.ScopeTo {
		return nil, fmt.Errorf("%w: it lacks a version of %d to %d, the scope of a kept row", ErrArchive, row.ScopeFrom, row.ScopeTo)
	}
	return from[:span], nil
}

// scopeVersions are the versions from the oldest scope of a kept row to the newest. A row of an earlier run may reach below the
// held head's floor.
func (c *loginCheck) scopeVersions(ctx context.Context) ([]version, error) {
	if c.scopes != nil {
		return c.scopes, nil
	}
	from := c.versions[0].number
	for _, row := range c.state.Kept {
		from = min(from, row.ScopeFrom)
	}
	if from == c.versions[0].number {
		c.scopes = c.versions
		return c.scopes, nil
	}
	docs, err := c.archive.Versions(ctx, from)
	if err != nil {
		return nil, fmt.Errorf("audit: the policy versions of a kept row's scope could not be read: %w", err)
	}
	if c.scopes, err = readVersions(docs); err != nil {
		return nil, err
	}
	return c.scopes, nil
}

// tier gives a login that failed an unverified outcome for the first reason that holds, and an alarm when none does.
func (c *loginCheck) tier(h Host, l hostreport.Login, rows []KeptRow, failedIssuance bool) outcome {
	return outcome{kind: KindLoginAlarm}.withReason(c.reason(h, l, rows, failedIssuance))
}

func (o outcome) withReason(reason string) outcome {
	if reason == "" {
		return o
	}
	return outcome{kind: KindLoginUnverified, reason: reason}
}

// reason is why a login is unverified, or "" for none. The drop mark and the start only excuse a login that has no row to
// match, and the first check's row excuses either failure.
func (c *loginCheck) reason(h Host, l hostreport.Login, rows []KeptRow, failedIssuance bool) string {
	at := satMicros(l.At)
	switch {
	case failedIssuance && h.DropMark != 0 && satSub(at, micros(loginLeeway)) <= satMicros(h.DropMark):
		return reasonRowDropped
	case failedIssuance && satSub(at, micros(routineLifetime)) < c.state.Start:
		return reasonBeforeStart
	case len(rows) > 0 && !slices.ContainsFunc(rows, func(r KeptRow) bool { return !r.FirstCheck }):
		return reasonFirstCheckRow
	}
	return ""
}

type freshLogin struct {
	id    string
	login hostreport.Login
}

// freshLogins are the logins of doc's report that the device has not counted, in the report's order, and counts raised to cover
// the report. A login counts as the most times its [hostreport.LoginID] appears in any 1 report, so a login that a crash made the
// host log again adds nothing.
func freshLogins(host string, doc *loginDoc, counts map[string]int) ([]freshLogin, error) {
	own, err := hostreport.CountLogins(host, [][]byte{doc.payload})
	if err != nil {
		return nil, fmt.Errorf("audit: the login report %d of %s could not be counted: %w", doc.report.Seq, host, err)
	}
	var fresh []freshLogin
	seen := make(map[string]int, len(own))
	for _, l := range doc.report.Logins.All() {
		id := hostreport.LoginID(host, l)
		if seen[id]++; seen[id] > counts[id] {
			fresh = append(fresh, freshLogin{id, l})
		}
	}
	for id, n := range own {
		counts[id] = max(counts[id], n)
	}
	return fresh, nil
}

// countsOf are the device's login counts of a host as a map. A report holds at most [hostreport.MaxBatch] of 1 login, so a larger
// count in a damaged file is held to that, which can only make a later report judge more.
func countsOf(list []LoginCount) map[string]int {
	counts := make(map[string]int, len(list))
	for _, c := range list {
		counts[c.ID] = int(min(c.Times, uint64(hostreport.MaxBatch)))
	}
	return counts
}

// listOf is the counts that the device keeps, in the order of their IDs, and at most [maxList] of them. A count that is left out
// makes a later report judge that login again, which over-reports and hides nothing.
func listOf(counts map[string]int, limit int) []LoginCount {
	ids := make([]string, 0, len(counts))
	for id := range counts {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	ids = ids[:min(len(ids), limit)]
	out := make([]LoginCount, 0, len(ids))
	for _, id := range ids {
		out = append(out, LoginCount{ID: id, Times: uint64(counts[id])}) //nolint:gosec // G115: a count of [hostreport.CountLogins] is at least 1
	}
	return out
}

// judgeLogins runs the login check over the plan's reports in ascending report `seq`, listing an alarm or an unverified login
// for each login that it finds, and notes in r.outside each login under a CA that no version named.
func (r *run) judgeLogins(ctx context.Context, c *covering, p plan) error {
	counts := countsOf(c.h.Counts)
	for _, item := range p.judge {
		fresh, err := freshLogins(c.h.Name, item.doc, counts)
		if err != nil {
			return err
		}
		for _, f := range fresh {
			out, err := r.logins.judge(ctx, *c.h, f.login)
			if err != nil {
				return err
			}
			if out.outside {
				r.outside[f.id] = true
				continue
			}
			if err := r.listLogin(c, item, f.login, out); err != nil {
				return err
			}
		}
	}
	return nil
}

// listLogin lists a late login of a report that the withheld run listed as missing in that run's entry, so that the run keeps
// its tier, and any other login, or a late one with no room there, in a group of its own.
func (r *run) listLogin(c *covering, item judgeItem, l hostreport.Login, out outcome) error {
	if out.kind == "" {
		return nil
	}
	at := entryTime(l.At)
	if item.late && r.state.Open.addLate(c.h.Name, c.key, item.doc.report.Seq, LateLogin{Account: l.User, At: at, KeyID: l.KeyID, Reason: out.reason}) {
		return nil
	}
	return r.state.Open.Add(c.h.Name, out.kind, Entry{Account: l.User, At: at, KeyID: l.KeyID, Reason: out.reason})
}

// entryTime is a login's time held to the largest time that the state keeps, so that a login stamped past it is listed, and not
// a refusal to store the state.
func entryTime(at uint64) uint64 { return min(satMicros(at), canon.MaxSafeInt) }
