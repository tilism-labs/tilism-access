package ownerchange

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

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
		name  string
		reads []read
		calls int
		want  string
	}{
		{"a page with more, before the expiry", []read{{true, c.ExpiresAt(), lacks}}, 0, ""},
		{"a page with more, past the expiry", []read{{true, c.ExpiresAt().Add(time.Second), lacks}}, 1, EndExpired},
		{"the last page, before the expiry", []read{{false, asked, lacks}}, 1, ""},
		{"an approval that lands after the read", []read{{false, asked, lacks}, {false, asked.Add(time.Minute), holding}}, 2, EndApproved},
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
						if e, ok := Answer(s, nil, Head{Doc: rd.head}, rd.now); ok {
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
			if calls != tc.calls || got != tc.want {
				t.Errorf("decide ran %d times and the end is %q, want %d and %q", calls, got, tc.calls, tc.want)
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
