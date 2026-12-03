package policydoc

import "testing"

func TestAHeadHoldsAnOwnerChangeByTheListOfProtoMd(t *testing.T) {
	head := func(grants ...Grant) Doc {
		d := baseDoc()
		d.Roles = ents(
			Entry[Role]{Name: "deploy", Value: Role{Account: "deploy"}},
			Entry[Role]{Name: "logs", Value: Role{Account: "logs"}},
			Entry[Role]{Name: "ops", Value: Role{Account: "deploy"}},
		)
		d.Grants = NewList(grants...)
		return d
	}
	access := func(action ChangeAction, as string, ttl uint64, on ...string) Change {
		return Change{Action: action, Agent: "agent-m", As: as, On: NewList(on...), TTL: ttl}
	}
	caHost := func(name, relayKey string) Change {
		return Change{Action: ActionCAServer, CAHost: CAHost{Name: name, RelayKey: relayKey}}
	}
	onS1 := Grant{Who: "agent-m", As: "deploy", On: "s1"}
	rows := []struct {
		name   string
		head   Doc
		change Change
		holds  bool
	}{
		{"removal of an agent that the head lacks", head(), Change{Action: ActionAgentRemove, Agent: "agent-x"}, true},
		{"removal of an agent that the head has", head(), Change{Action: ActionAgentRemove, Agent: "agent-m"}, false},

		{"give that the head's grant is", head(onS1), access(ActionAccessGive, "deploy", 0, "s1"), true},
		{"give whose grant has another role of the account", head(Grant{Who: "agent-m", As: "ops", On: "s1"}), access(ActionAccessGive, "deploy", 0, "s1"), true},
		{"give whose grant has a role of another account", head(Grant{Who: "agent-m", As: "logs", On: "s1"}), access(ActionAccessGive, "deploy", 0, "s1"), false},
		{"give whose grant is another agent's", head(Grant{Who: "agent-n", As: "deploy", On: "s1"}), access(ActionAccessGive, "deploy", 0, "s1"), false},
		{"give of a role that the head lacks", head(onS1), access(ActionAccessGive, "admin", 0, "s1"), false},
		{"give whose ttl_s the grant lacks", head(onS1), access(ActionAccessGive, "deploy", 600, "s1"), false},
		{"give with no ttl_s whose grant has the 3,600 that it means", head(Grant{Who: "agent-m", As: "deploy", On: "s1", TTL: DefaultTTL}), access(ActionAccessGive, "deploy", 0, "s1"), true},
		{"give whose grant has a command", head(Grant{Who: "agent-m", As: "deploy", On: "s1", Command: "/usr/bin/uptime"}), access(ActionAccessGive, "deploy", 0, "s1"), false},
		{"give that only a grant on * reaches", head(Grant{Who: "agent-m", As: "deploy", On: "*"}), access(ActionAccessGive, "deploy", 0, "s1"), false},
		{"give of 2 entries that the head gives 1 of", head(onS1), access(ActionAccessGive, "deploy", 0, "s1", "s2"), false},

		{"take where the agent's grant covers another host", head(Grant{Who: "agent-m", As: "deploy", On: "s2"}), access(ActionAccessTake, "deploy", 0, "s1"), true},
		{"take where a grant on a tag covers the host", head(Grant{Who: "agent-m", As: "deploy", On: "tag:web"}), access(ActionAccessTake, "deploy", 0, "s1"), false},
		{"take of a tag that covers the grant's host", head(Grant{Who: "agent-m", As: "deploy", On: "s2"}), access(ActionAccessTake, "deploy", 0, "tag:db"), false},
		{"take where the grant has a command", head(Grant{Who: "agent-m", As: "deploy", On: "s1", Command: "/usr/bin/uptime"}), access(ActionAccessTake, "deploy", 0, "s1"), false},
		{"take where a grant of another role of the account covers", head(Grant{Who: "agent-m", As: "ops", On: "s1"}), access(ActionAccessTake, "deploy", 0, "s1"), false},
		{"take of a tag that no host carries while a grant on it stays", head(Grant{Who: "agent-m", As: "deploy", On: "tag:ci"}), access(ActionAccessTake, "deploy", 0, "tag:ci"), false},
		{"take of a role that the head lacks", head(onS1), access(ActionAccessTake, "admin", 0, "s1"), true},

		{"CA host with the relay key in another spelling", head(), caHost("ca.example.test", keyN(6)+" relay@ca"), true},
		{"CA host of another name", head(), caHost("CA.example.test", keyN(6)), false},
		{"CA host with another relay key", head(), caHost("ca.example.test", keyN(7)), false},

		{"change with no action", head(), Change{Agent: "agent-x"}, false},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			if got := Holds(r.head, r.change); got != r.holds {
				t.Errorf("Holds = %t, want %t", got, r.holds)
			}
		})
	}
}

func TestLacksRefusesAGiveThatNamesWhatTheHeadLacks(t *testing.T) {
	head := baseDoc()
	head.Roles = ents(Entry[Role]{Name: "deploy", Value: Role{Account: "deploy"}})
	give := func(agent, as string, on ...string) Change {
		return Change{Action: ActionAccessGive, Agent: agent, As: as, On: NewList(on...)}
	}
	rows := []struct {
		name   string
		change Change
		lack   Lack
		named  string
	}{
		{"a give of names the head has, with * and a tag", give("agent-m", "deploy", "s1", "*", "tag:none"), LacksNothing, ""},
		{"a give to an agent the head lacks", give("agent-x", "admin", "s9"), LacksAgent, "agent-x"},
		{"a give as a role the head lacks", give("agent-m", "admin", "s9"), LacksRole, "admin"},
		{"a give on a server the head lacks", give("agent-m", "deploy", "s1", "s9"), LacksHost, "s9"},
		{"a take of a role the head lacks", Change{Action: ActionAccessTake, Agent: "agent-m", As: "admin", On: NewList("s1")}, LacksNothing, ""},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			if lack, named := Lacks(head, r.change); lack != r.lack || named != r.named {
				t.Errorf("Lacks = %d %q, want %d %q", lack, named, r.lack, r.named)
			}
		})
	}
}
