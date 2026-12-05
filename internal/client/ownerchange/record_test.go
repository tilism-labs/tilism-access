package ownerchange

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

func changeAt(t *testing.T, n int, ts uint64) Change {
	t.Helper()
	c, err := Parse(listed(give, func(c *ownerv1.OwnerChange) { c.Id, c.Ts = fmt.Sprintf("o-%032x", n), ts }))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func lacking(t *testing.T) policydoc.Doc {
	t.Helper()
	return head(t, policydoc.Grant{Who: "bot", As: "deploy", On: "db1"})
}

func decides(end Ended, calls *int) func([]Seen) map[string]Ended {
	return func(due []Seen) map[string]Ended {
		*calls++
		ends := map[string]Ended{}
		for _, s := range due {
			ends[s.Change.ID] = end
		}
		return ends
	}
}

func TestRecordDecidesAChangeOnceAndNeverAgain(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	c := changeAt(t, 1, askedTS)
	approved := Ended{End: EndApproved, At: asked.Add(time.Minute), Device: "laptop"}
	expired := Ended{End: EndExpired, At: c.ExpiresAt()}
	calls := 0
	reads := []struct {
		listed []Change
		end    Ended
	}{
		{[]Change{c, c}, expired},
		{nil, approved},
		{[]Change{c}, expired},
		{nil, expired},
	}
	for i, read := range reads {
		r, err := LoadRecord(dir)
		if err != nil {
			t.Fatal(err)
		}
		r = r.Update(read.listed, lacking(t), false, asked.Add(time.Duration(i)*time.Minute), decides(read.end, &calls))
		if err := r.Save(dir); err != nil {
			t.Fatal(err)
		}
	}
	r, err := LoadRecord(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Answered(); calls != 1 || len(got) != 1 || got[0].Change.ID != c.ID || got[0].Ended != approved {
		t.Errorf("after 4 reads, decide ran %d times and answered is %+v, want 1 run and %s approved", calls, got, c.ID)
	}
}

func TestRecordWaitsForAChangeUntilItHasAnEnd(t *testing.T) {
	t.Parallel()
	c := changeAt(t, 1, askedTS)
	holding, lacks := head(t), lacking(t)
	type read struct {
		more bool
		now  time.Time
		head policydoc.Doc
	}
	tests := []struct {
		name    string
		reads   []read
		logDown bool
		calls   int
		want    string
		waits   int
	}{
		{"a page with more, before the expiry", []read{{true, c.ExpiresAt(), lacks}}, false, 0, "", 1},
		{"a page with more, past the expiry", []read{{true, c.ExpiresAt().Add(time.Second), lacks}}, false, 1, EndExpired, 0},
		{"the last page, before the expiry", []read{{false, asked, lacks}}, false, 1, "", 1},
		{"an approval that lands after the read", []read{{false, asked, lacks}, {false, asked.Add(time.Minute), holding}}, false, 2, EndApproved, 0},
		{"a change that no end decides, a day past its expiry", []read{{false, c.ExpiresAt().Add(keep + time.Second), lacks}}, true, 1, "", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := Record{}.Update([]Change{c}, lacks, false, asked, nil)
			calls := 0
			for _, rd := range tc.reads {
				r = r.Update(nil, rd.head, rd.more, rd.now, func(due []Seen) map[string]Ended {
					calls++
					ends := map[string]Ended{}
					for _, s := range due {
						if e, ok := Answer(s, nil, Head{Doc: rd.head}, rd.now); ok && !tc.logDown {
							ends[s.Change.ID] = e
						}
					}
					return ends
				})
			}
			got := ""
			if a := r.Answered(); len(a) == 1 {
				got = a[0].Ended.End
			}
			if calls != tc.calls || got != tc.want || len(r.waiting) != tc.waits {
				t.Errorf("decide ran %d times, the end is %q and %d changes wait, want %d, %q and %d", calls, got, len(r.waiting), tc.calls, tc.want, tc.waits)
			}
		})
	}
}

func TestRecordKeepsTheFirstReadWhoseHeadHeldAChange(t *testing.T) {
	t.Parallel()
	c := changeAt(t, 1, askedTS)
	holding, lacks := head(t), lacking(t)
	tests := []struct {
		name  string
		heads []policydoc.Doc
		want  time.Time
	}{
		{"held while it waited", []policydoc.Doc{lacks, holding, holding, holding}, asked.Add(time.Minute)},
		{"held first when it was gone", []policydoc.Doc{lacks, lacks, holding}, asked.Add(2 * time.Minute)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			var got []Seen
			for i, h := range tc.heads {
				listed := []Change{c}
				if i == len(tc.heads)-1 {
					listed = nil
				}
				r, err := LoadRecord(dir)
				if err != nil {
					t.Fatal(err)
				}
				r = r.Update(listed, h, false, asked.Add(time.Duration(i)*time.Minute), func(due []Seen) map[string]Ended {
					got = due
					return map[string]Ended{c.ID: {End: EndApproved}}
				})
				if err := r.Save(dir); err != nil {
					t.Fatal(err)
				}
			}
			if len(got) != 1 || !got[0].HeldAt.Equal(tc.want) {
				t.Errorf("decide got %+v, want %s held at %s", got, c.ID, tc.want)
			}
		})
	}
}

func TestRecordLoadsAFileWithNoHeldAt(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	c := changeAt(t, 1, askedTS)
	raw, err := protojson.Marshal(c.wire)
	if err != nil {
		t.Fatal(err)
	}
	file := `{"waiting": [` + string(raw) + `], "ended": []}`
	if err := localstate.WriteFile(filepath.Join(dir, localstate.OwnerChangesFile), []byte(file)); err != nil {
		t.Fatal(err)
	}
	r, err := LoadRecord(dir)
	if err != nil || len(r.waiting) != 1 || r.waiting[0].Change.ID != c.ID || !r.waiting[0].HeldAt.IsZero() {
		t.Errorf("LoadRecord = %+v, %v, want %s waiting with no HeldAt", r.waiting, err, c.ID)
	}
}

func TestSaveHoldsEachRoomToItsOwnBytes(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	var r Record
	approve := func(c Change) {
		r.ended = append(r.ended, Answered{Change: c, Ended: Ended{End: EndApproved, At: asked, Device: "laptop"}, decided: asked, unheld: true})
	}
	moveTo := func(n int, relay string) Change {
		c, err := Parse(listed(caMove, func(c *ownerv1.OwnerChange) { c.Id, c.CaHost.RelayKey = fmt.Sprintf("o-%032x", n), relay }))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	relay1, _ := keyOf(t, 1)
	relay2, _ := keyOf(t, 2)
	approve(moveTo(0, relay1))
	approve(moveTo(1, relay2))
	for i := 2; i < 20; i++ {
		c, err := Parse(listed(give, func(c *ownerv1.OwnerChange) {
			c.Id, c.Agent = fmt.Sprintf("o-%032x", i), proto.String(fmt.Sprintf("agent-%d", i))
		}))
		if err != nil {
			t.Fatal(err)
		}
		approve(c)
	}
	approve(moveTo(50_000, relay1+" another-spelling"))
	for i := range 4_000 {
		r.ended = append(r.ended, Answered{Change: changeAt(t, 20_000+i, askedTS), Ended: Ended{End: EndDenied, At: asked, Console: true, SessionKey: "SHA256:mdW5ANCr4nE91OeGshvvpZAxcd7GrGSX2Y1JgmZxKJI"}, decided: asked.Add(time.Minute)})
	}
	for i := range 16_000 {
		r.waiting = append(r.waiting, Seen{Change: changeAt(t, 100+i, askedTS+uint64(16_000-i))})
	}
	if err := r.Save(dir); err != nil {
		t.Fatal(err)
	}
	back, err := LoadRecord(dir)
	if err != nil {
		t.Fatal(err)
	}
	newest := back.waiting[len(back.waiting)-1].Change.AskedAt
	approved := 0
	for _, a := range back.ended {
		if a.Ended.End == EndApproved {
			approved++
		}
	}
	if approved != 20 || len(back.ended) == 4_021 || len(back.waiting) == 0 || len(back.waiting) == 16_000 || !newest.Before(r.waiting[0].Change.AskedAt) {
		t.Errorf("the record keeps %d approvals of %d ends and %d of 16,000 changes, the newest asked at %s, want the 20 distinct approvals among fewer than 4,021 ends and the changes asked first", approved, len(back.ended), len(back.waiting), newest)
	}
}

func TestAnsweredListsTheEndsOfTheLastDayNewestFirst(t *testing.T) {
	t.Parallel()
	waiting := make([]Change, 22)
	for n := range waiting {
		waiting[n] = changeAt(t, n, askedTS+uint64(n))
	}
	r := Record{}.Update(waiting, lacking(t), false, asked, nil)
	expire := func(due []Seen) map[string]Ended {
		ends := map[string]Ended{}
		for _, s := range due {
			ends[s.Change.ID] = Ended{End: EndExpired, At: s.Change.ExpiresAt()}
		}
		return ends
	}
	r = r.Update(nil, lacking(t), false, asked, expire)
	got := r.Answered()
	if len(got) != 20 || got[0].Change.ID != waiting[21].ID || got[19].Change.ID != waiting[2].ID {
		t.Errorf("answered holds %d ends from %s, want 20 from %s to %s", len(got), got[0].Change.ID, waiting[21].ID, waiting[2].ID)
	}
	if r = r.Update(nil, lacking(t), false, asked.Add(keep), nil); len(r.Answered()) != 0 {
		t.Errorf("a day later, answered holds %d ends, want none", len(r.Answered()))
	}
}

func TestLoadRecordRefusesADamagedFileWithItsRemedy(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, localstate.OwnerChangesFile)
	if err := localstate.WriteFile(path, []byte(`{"waiting": [`)); err != nil {
		t.Fatal(err)
	}
	remedy := "removing it loses the answered entries of the last 24 hours and the ends still to be decided"
	if _, err := LoadRecord(dir); err == nil || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), remedy) {
		t.Errorf("LoadRecord = %v, want an error that names %s and says %q", err, path, remedy)
	}
}
