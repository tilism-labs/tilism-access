package ownerchange

import (
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

const (
	changeID   = "o-00112233445566778899aabbccddeeff"
	sessionKey = "SHA256:mdW5ANCr4nE91OeGshvvpZAxcd7GrGSX2Y1JgmZxKJI"
	botKey     = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	policyYAML = "hosts:\n  web1: {tags: [web]}\n  db1: {}\nroles:\n  deploy: {account: deploy}\nagents:\n  bot: {key: " + botKey + "}\n" +
		"grants:\n  - {who: bot, as: deploy, on: web1}\n"
)

const askedTS uint64 = 1_800_000_000

var asked = time.Unix(1_800_000_000, 0).UTC()

func head(t *testing.T, grants ...policydoc.Grant) policydoc.Doc {
	t.Helper()
	hosts, err := policydoc.NewEntries(
		policydoc.Entry[policydoc.Host]{Name: "web1", Value: policydoc.Host{Tags: policydoc.NewList("web")}},
		policydoc.Entry[policydoc.Host]{Name: "db1"},
	)
	if err != nil {
		t.Fatal(err)
	}
	roles, err := policydoc.NewEntries(policydoc.Entry[policydoc.Role]{Name: "deploy", Value: policydoc.Role{Account: "deploy"}})
	if err != nil {
		t.Fatal(err)
	}
	agents, err := policydoc.NewEntries(policydoc.Entry[policydoc.Agent]{Name: "bot", Value: policydoc.Agent{Key: botKey}})
	if err != nil {
		t.Fatal(err)
	}
	if grants == nil {
		grants = []policydoc.Grant{{Who: "bot", As: "deploy", On: "web1"}}
	}
	return policydoc.Doc{Hosts: hosts, Roles: roles, Agents: agents, Grants: policydoc.NewList(grants...)}
}

func listed(action ownerv1.OwnerChangeAction, mutate func(*ownerv1.OwnerChange)) *ownerv1.OwnerChange {
	c := &ownerv1.OwnerChange{Id: changeID, Ts: askedTS, State: ownerv1.RequestState_REQUEST_STATE_PENDING, Action: action, SessionKey: sessionKey}
	switch action {
	case ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_AGENT_REMOVE:
		c.Agent = proto.String("bot")
	case ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_CA_SERVER:
		c.CaHost = &ownerv1.OwnerChangeCaHost{Name: "db1", RelayKey: botKey}
	case ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_ACCESS_GIVE, ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_ACCESS_TAKE:
		c.Agent, c.As, c.On = proto.String("bot"), proto.String("deploy"), []string{"web1"}
	case ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_UNSPECIFIED:
	}
	if mutate != nil {
		mutate(c)
	}
	return c
}

var (
	remove = ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_AGENT_REMOVE
	give   = ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_ACCESS_GIVE
	take   = ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_ACCESS_TAKE
	caMove = ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_CA_SERVER
)

func TestBuildEndsOrRefusesAChangeThatItCanNotBuild(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		head      policydoc.Doc
		change    *ownerv1.OwnerChange
		now       time.Time
		want      error
		coveredBy string
	}{
		{"a take that the head holds, which the service lists as approved", head(t, policydoc.Grant{Who: "bot", As: "deploy", On: "db1"}),
			listed(take, func(c *ownerv1.OwnerChange) { c.State = ownerv1.RequestState_REQUEST_STATE_APPROVED }), asked, ErrAlready, ""},
		{"a change that the service lists as expired", head(t), listed(remove, func(c *ownerv1.OwnerChange) { c.State = ownerv1.RequestState_REQUEST_STATE_EXPIRED }), asked, StopExpired, ""},
		{"a pending change past its end by this device's clock", head(t), listed(remove, nil), asked.Add(life + time.Second), StopExpired, ""},
		{"a change that the service lists as denied", head(t), listed(remove, func(c *ownerv1.OwnerChange) { c.State = ownerv1.RequestState_REQUEST_STATE_DENIED }), asked, StopNotFound, ""},
		{"a give to an agent that the head lacks", head(t), listed(give, func(c *ownerv1.OwnerChange) { c.Agent = proto.String("mallory") }), asked, StopNoAgent, ""},
		{"a give as a role that the head lacks", head(t), listed(give, func(c *ownerv1.OwnerChange) { c.As = proto.String("root") }), asked, StopNoRole, ""},
		{"a give on a server that the head lacks", head(t), listed(give, func(c *ownerv1.OwnerChange) { c.On = []string{"tag:web", "evil1"} }), asked, StopNoHost, ""},
		{"a take that a grant on a tag still reaches", head(t, policydoc.Grant{Who: "bot", As: "deploy", On: "web1"}, policydoc.Grant{Who: "bot", As: "deploy", On: "tag:web"}),
			listed(take, nil), asked, StopStillCovered, "tag:web"},
		{"a CA server", head(t), listed(caMove, nil), asked, StopCAHost, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, err := Parse(tc.change)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			edit, err := Build(tc.head, c, tc.now)
			if built := edit.Apply != nil || edit.Revoke != ""; !errors.Is(err, tc.want) || built {
				t.Errorf("Build = %v, %v, want no edit and %v", built, err, tc.want)
			}
			if stop := (*Stop)(nil); errors.As(err, &stop) && stop.CoveredBy != tc.coveredBy {
				t.Errorf("the stop names %q as what still covers, want %q", stop.CoveredBy, tc.coveredBy)
			}
		})
	}
}

func TestBuildEditsPolicyYAMLSoThatTheHeadHoldsTheChange(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		change *ownerv1.OwnerChange
		want   string
	}{
		{"a give writes 1 grant for each entry that the head does not give yet, with its ttl",
			listed(give, func(c *ownerv1.OwnerChange) { c.On, c.TtlS = []string{"web1", "tag:web"}, proto.Uint32(1800) }),
			policyYAML + "  - {who: bot, as: deploy, on: web1, ttl: 30m}\n  - {who: bot, as: deploy, on: 'tag:web', ttl: 30m}\n"},
		{"a give with no ttl skips the entry that the head gives", listed(give, func(c *ownerv1.OwnerChange) { c.On = []string{"web1", "db1"} }),
			policyYAML + "  - {who: bot, as: deploy, on: db1}\n"},
		{"a take removes the grant that matches and the grants key it empties", listed(take, nil),
			"hosts:\n  web1: {tags: [web]}\n  db1: {}\nroles:\n  deploy: {account: deploy}\nagents:\n  bot: {key: " + botKey + "}\n"},
		{"a take that also names a server that the head lacks takes the grant that it holds", listed(take, func(c *ownerv1.OwnerChange) { c.On = []string{"web1", "gone1"} }),
			"hosts:\n  web1: {tags: [web]}\n  db1: {}\nroles:\n  deploy: {account: deploy}\nagents:\n  bot: {key: " + botKey + "}\n"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, err := Parse(tc.change)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			edit, err := Build(head(t), c, asked)
			if err != nil {
				t.Fatalf("Build: %v", err)
			}
			got, err := edit.Apply([]byte(policyYAML))
			if err != nil {
				t.Fatalf("the edit: %v", err)
			}
			if string(got) != tc.want {
				t.Errorf("policy.yaml after the edit is\n%s\nwant\n%s", got, tc.want)
			}
		})
	}
}

func TestParseRefusesAChangeThatTheDocumentCanNotShow(t *testing.T) {
	t.Parallel()
	c := listed(remove, func(c *ownerv1.OwnerChange) { c.Ts = 253_402_300_799 })
	if _, err := Parse(c); !errors.Is(err, ErrMalformed) || !strings.Contains(err.Error(), "past the last time") {
		t.Errorf("Parse = %v, want %v for a ts past the last time that the document spells", err, ErrMalformed)
	}
}
