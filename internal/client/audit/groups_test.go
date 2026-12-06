package audit

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"testing"
)

func hostN(n int) string { return fmt.Sprintf("h%d", n) }

func fullOpen(t *testing.T) OpenSet {
	t.Helper()
	var o OpenSet
	for i := range MaxGroups {
		if err := o.Add(hostN(i), KindLoginAlarm, Entry{At: testAt, Account: "deploy", KeyID: "k"}); err != nil {
			t.Fatal(err)
		}
	}
	return o
}

func TestAddPastTheCapKeepsTheOldestAndCountsTheRest(t *testing.T) {
	o := fullOpen(t)
	if err := o.Add(hostN(MaxGroups), KindLoginAlarm, Entry{At: testAt, Account: "late-account", KeyID: "late-key"}); err != nil {
		t.Fatal(err)
	}
	if len(o.Groups) != MaxGroups || o.Overflow != 1 || o.Groups[0].Host != hostN(0) || o.Groups[MaxGroups-1].Host != hostN(MaxGroups-1) {
		t.Fatalf("after 4,097 groups: %d groups, overflow %d, first %q, last %q", len(o.Groups), o.Overflow, o.Groups[0].Host, o.Groups[MaxGroups-1].Host)
	}
}

func TestAddToAnExistingGroupAtTheCapIsNotOverflow(t *testing.T) {
	o := fullOpen(t)
	if err := o.Add(hostN(0), KindLoginAlarm, Entry{At: testAt + 1, Account: "again", KeyID: "k"}); err != nil {
		t.Fatal(err)
	}
	if o.Overflow != 0 || o.Groups[0].Count != 2 || len(o.Groups[0].Entries) != 2 {
		t.Fatalf("overflow %d, count %d, entries %d; want 0, 2, 2", o.Overflow, o.Groups[0].Count, len(o.Groups[0].Entries))
	}
}

func TestAnEntryWithNoHostIsGroupedByKindAndDay(t *testing.T) {
	var o OpenSet
	for _, at := range []uint64{testAt, testAt + 3_600_000_000} {
		if err := o.Add("", KindGap, Entry{At: at, To: at + 1}); err != nil {
			t.Fatal(err)
		}
	}
	if err := o.Add("", KindGap, Entry{At: testAt + 86_400_000_000}); err != nil {
		t.Fatal(err)
	}
	if len(o.Groups) != 2 || o.Groups[0].Count != 2 || o.Groups[1].Count != 1 || o.Groups[0].Host != "" {
		t.Fatalf("groups = %+v; want 1 group of count 2 on the first day and 1 of count 1 on the next", o.Groups)
	}
}

func TestAGroupKeepsTheDetailsOfItsFirst64Entries(t *testing.T) {
	var o OpenSet
	for i := range MaxDetails + 5 {
		if err := o.Add("s2", KindLoginAlarm, Entry{At: testAt + uint64(i), Account: "deploy"}); err != nil {
			t.Fatal(err)
		}
	}
	g := o.Groups[0]
	if g.Count != MaxDetails+5 || len(g.Entries) != MaxDetails || g.Entries[0].At != testAt || g.Entries[MaxDetails-1].At != testAt+MaxDetails-1 {
		t.Fatalf("count %d, %d entries, first at %d, last at %d", g.Count, len(g.Entries), g.Entries[0].At, g.Entries[len(g.Entries)-1].At)
	}
}

func TestAddRefusesAnEntryThatNoGroupCanHold(t *testing.T) {
	cases := []struct {
		name string
		host string
		kind Kind
	}{
		{"a kind that is none", "s2", "login-wrong"},
		{"the overflow kind, which no group has", "", kindOverflow},
		{"a kind that names a host, with none", "", KindLoginAlarm},
		{"a kind that names a host, with a name that is none", "S 2", KindLoginAlarm},
		{"a kind that names none, with a host", "s2", KindGap},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var o OpenSet
			if err := o.Add(c.host, c.kind, Entry{At: testAt}); !errors.Is(err, ErrEntry) {
				t.Fatalf("Add = %v, want ErrEntry", err)
			}
			if !reflect.DeepEqual(o, OpenSet{}) {
				t.Fatalf("a refused entry changed the open entries: %+v", o)
			}
		})
	}
}

func TestOverflowNamesNoHostAccountKeyIDOrTime(t *testing.T) {
	o := fullOpen(t)
	if err := o.Add("overflowed-host", KindLoginAlarm, Entry{At: testAt, Account: "overflowed-account", KeyID: "overflowed-key"}); err != nil {
		t.Fatal(err)
	}
	s := New()
	s.Open = o
	raw := canonical(t, s)
	for _, word := range []string{"overflowed-host", "overflowed-account", "overflowed-key"} {
		if bytes.Contains(raw, []byte(word)) {
			t.Fatalf("the overflow alarm holds %q", word)
		}
	}
	if !bytes.Contains(raw, []byte(`"overflow":1`)) {
		t.Fatalf("the overflow alarm lacks its count: %s", raw)
	}
}

func TestDismissRemovesOneGroupAndNothingElse(t *testing.T) {
	var o OpenSet
	for _, host := range []string{"a", "b", "c"} {
		if err := o.Add(host, KindLoginAlarm, Entry{At: testAt}); err != nil {
			t.Fatal(err)
		}
	}
	if err := o.Dismiss(GroupID("b", KindLoginAlarm, "2026-11-27")); err != nil {
		t.Fatal(err)
	}
	if len(o.Groups) != 2 || o.Groups[0].Host != "a" || o.Groups[1].Host != "c" {
		t.Fatalf("groups after a dismiss of b = %+v", o.Groups)
	}
}

func TestDismissOfAnIDNoGroupHasIsAnErrorAndChangesNothing(t *testing.T) {
	cases := []struct {
		name string
		id   string
	}{
		{"an ID of another group", GroupID("z", KindLoginAlarm, "2026-11-27")},
		{"the overflow ID while no overflow is open", OverflowID()},
		{"text that is no ID", "b"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var o OpenSet
			if err := o.Add("a", KindLoginAlarm, Entry{At: testAt}); err != nil {
				t.Fatal(err)
			}
			before := reflect.ValueOf(o).Interface()
			if err := o.Dismiss(c.id); !errors.Is(err, ErrNoGroup) {
				t.Fatalf("Dismiss = %v, want ErrNoGroup", err)
			}
			if !reflect.DeepEqual(o, before) {
				t.Fatalf("a refused dismiss changed the open entries: %+v", o)
			}
		})
	}
}

func TestDismissOfTheOverflowIDClearsOnlyTheOverflow(t *testing.T) {
	o := fullOpen(t)
	if err := o.Add(hostN(MaxGroups), KindLoginAlarm, Entry{At: testAt}); err != nil {
		t.Fatal(err)
	}
	if err := o.Dismiss(OverflowID()); err != nil || o.Overflow != 0 || len(o.Groups) != MaxGroups {
		t.Fatalf("Dismiss = %v, overflow %d, %d groups", err, o.Overflow, len(o.Groups))
	}
}
