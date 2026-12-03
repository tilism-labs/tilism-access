package policydoc

import (
	"errors"
	"testing"
)

func TestSameGrantComparesWhatAGrantMeans(t *testing.T) {
	routine := Grant{Who: "agent-m", As: "logs", On: "tag:web"}
	envelope := Grant{Who: "agent-m", As: "root", On: "*", TTL: 600, Envelope: true, Commands: NewList("/a", "/b")}
	with := func(g Grant, f func(*Grant)) Grant { f(&g); return g }
	for _, row := range []struct {
		name string
		a, b Grant
		same bool
	}{
		{"no ttl_s beside a ttl_s of 3,600", routine, with(routine, func(g *Grant) { g.TTL = DefaultTTL }), true},
		{"2 ttl_s values", with(routine, func(g *Grant) { g.TTL = 1800 }), with(routine, func(g *Grant) { g.TTL = DefaultTTL }), false},
		{"a command beside none", routine, with(routine, func(g *Grant) { g.Command = "/usr/bin/uptime" }), false},
		{"envelope commands in another order", envelope, with(envelope, func(g *Grant) { g.Commands = NewList("/b", "/a") }), true},
		{"envelope commands with 1 written twice", envelope, with(envelope, func(g *Grant) { g.Commands = NewList("/a", "/b", "/a") }), true},
		{"an approval grant with no ttl_s beside a routine grant", with(routine, func(g *Grant) { g.Approval, g.Max = "required", 600 }), routine, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			if got := SameGrant(row.a, row.b); got != row.same {
				t.Errorf("SameGrant = %t, want %t", got, row.same)
			}
		})
	}
}

func TestCheckNoNewSameGrantRefusesOnlyWhatTheHeadDoesNotCarry(t *testing.T) {
	untimed := Grant{Who: "agent-m", As: "logs", On: "tag:web"}
	timed := Grant{Who: "agent-m", As: "logs", On: "tag:web", TTL: DefaultTTL}
	for _, row := range []struct {
		name         string
		grants, held List[Grant]
		at           string
	}{
		{"a new pair", NewList(untimed, timed), NewList[Grant](), "grants[0]"},
		{"a pair whose later grant the head lacks", NewList(untimed, timed), NewList(untimed), "grants[1]"},
		{"a pair whose first grant the head lacks", NewList(untimed, timed), NewList(timed), "grants[0]"},
		{"a pair with a copy more than the head holds", NewList(untimed, timed, timed), NewList(untimed, timed), "grants[2]"},
		{"a pair that the head holds", NewList(untimed, timed), NewList(untimed, timed), ""},
	} {
		t.Run(row.name, func(t *testing.T) {
			err := CheckNoNewSameGrant(row.grants, row.held)
			var fe *FieldError
			switch {
			case row.at == "" && err != nil:
				t.Errorf("CheckNoNewSameGrant = %v, want none", err)
			case row.at != "" && (!errors.Is(err, ErrInvalid) || !errors.As(err, &fe) || fe.Path != row.at):
				t.Errorf("CheckNoNewSameGrant = %v, want Invalid at %s", err, row.at)
			}
		})
	}
}
