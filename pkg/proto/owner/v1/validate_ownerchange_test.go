package ownerv1_test

import (
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

const changeID = "o-" + hexID

const (
	removeAgent = ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_AGENT_REMOVE
	giveAccess  = ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_ACCESS_GIVE
	takeAccess  = ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_ACCESS_TAKE
	nameCA      = ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_CA_SERVER
)

func ownerChange(t *testing.T, action ownerv1.OwnerChangeAction, edit func(*ownerv1.OwnerChange)) *ownerv1.OwnerChange {
	t.Helper()
	c := &ownerv1.OwnerChange{Id: changeID, Ts: 1, State: ownerv1.RequestState_REQUEST_STATE_PENDING, Action: action, SessionKey: fingerprint}
	carry := map[ownerv1.OwnerChangeAction]func(){
		removeAgent: func() { c.Agent = ptr("web1") },
		giveAccess:  func() { c.Agent, c.As, c.On = ptr("web1"), ptr("deploy"), []string{"*", "db1.example.com", "tag:prod"} },
		nameCA:      func() { c.CaHost = &ownerv1.OwnerChangeCaHost{Name: "ca1.example.com", RelayKey: edLines(t, 1)[0]} },
	}
	carry[takeAccess] = carry[giveAccess]
	if fill := carry[action]; fill != nil {
		fill()
	}
	if edit != nil {
		edit(c)
	}
	return c
}

func listedChange(c *ownerv1.OwnerChange) *ownerv1.ListedRequest {
	return &ownerv1.ListedRequest{Kind: &ownerv1.ListedRequest_OwnerChange{OwnerChange: c}}
}

func TestOwnerChangeIsHeldToItsActionsFieldsAndGrammars(t *testing.T) {
	ttl := func(s uint32) func(*ownerv1.OwnerChange) {
		return func(c *ownerv1.OwnerChange) { c.TtlS = ptr(s) }
	}
	on := func(entries ...string) func(*ownerv1.OwnerChange) {
		return func(c *ownerv1.OwnerChange) { c.On = entries }
	}
	runValidateRows(t, []validateRow{
		{"removal of an agent", ownerChange(t, removeAgent, nil), ""},
		{"gift of access with no ttl_s", ownerChange(t, giveAccess, nil), ""},
		{"gift of access at the longest ttl_s", ownerChange(t, giveAccess, ttl(policydoc.MaxTTL)), ""},
		{"gift of access with 16 entries of on", ownerChange(t, giveAccess, on(distinctHosts(16)...)), ""},
		{"taking of access", ownerChange(t, takeAccess, nil), ""},
		{"naming of the CA host", ownerChange(t, nameCA, nil), ""},

		{"id of an agent's request", ownerChange(t, removeAgent, func(c *ownerv1.OwnerChange) { c.Id = hexID }), "id"},
		{"ts of 0", ownerChange(t, removeAgent, func(c *ownerv1.OwnerChange) { c.Ts = 0 }), "ts"},
		{"ts past 2^53-1", ownerChange(t, removeAgent, func(c *ownerv1.OwnerChange) { c.Ts = canon.MaxSafeInt + 1 }), "ts"},
		{"unspecified state", ownerChange(t, removeAgent, func(c *ownerv1.OwnerChange) { c.State = 0 }), "state"},
		{"action that names no value", ownerChange(t, removeAgent, func(c *ownerv1.OwnerChange) { c.Action = 9 }), "action"},
		{"unspecified action", ownerChange(t, removeAgent, func(c *ownerv1.OwnerChange) { c.Action = 0 }), "action"},

		{"taking that carries a ttl_s", ownerChange(t, takeAccess, ttl(60)), "ttl_s set"},
		{"gift that lacks its on", ownerChange(t, giveAccess, on()), "on missing"},

		{"agent named owner", ownerChange(t, removeAgent, func(c *ownerv1.OwnerChange) { c.Agent = ptr("owner") }), "agent"},
		{"role that is no account name", ownerChange(t, giveAccess, func(c *ownerv1.OwnerChange) { c.As = ptr("Deploy") }), "as is"},
		{"17 entries of on", ownerChange(t, giveAccess, on(distinctHosts(17)...)), "17 on entries"},
		{"2 equal entries of on", ownerChange(t, giveAccess, on("db1", "db1")), "repeats"},
		{"entry of on with an upper-case host name", ownerChange(t, giveAccess, on("DB1")), "on 0"},
		{"ttl_s of 59", ownerChange(t, giveAccess, ttl(policydoc.MinTTL-1)), "ttl_s 59"},
		{"ttl_s of 86,401", ownerChange(t, giveAccess, ttl(policydoc.MaxTTL+1)), "ttl_s 86401"},
		{"CA host with no name", ownerChange(t, nameCA, func(c *ownerv1.OwnerChange) { c.CaHost.Name = "" }), "ca_host: name"},
		{"session key that is no fingerprint", ownerChange(t, removeAgent, func(c *ownerv1.OwnerChange) { c.SessionKey = "x" }), "session_key"},
	})
}

func TestOwnerChangeCaHostIsHeldToAHostNameAndAKeyLine(t *testing.T) {
	caHost := func(name, relay string) *ownerv1.OwnerChangeCaHost {
		return &ownerv1.OwnerChangeCaHost{Name: name, RelayKey: relay}
	}
	line := edLines(t, 1)[0]
	runValidateRows(t, []validateRow{
		{"CA host with an upper-case host name", caHost("CA1.example.com", line), ""},
		{"CA host named by a number", caHost("167772161", line), "name"},
		{"CA host with a relay key that is no key line", caHost("ca1", "x"), "relay_key"},
	})
}

func TestListedRequestHoldsExactlyOneValidMember(t *testing.T) {
	runValidateRows(t, []validateRow{
		{"an agent's request", ownerv1.ListedAccess(access(ownerv1.RequestState_REQUEST_STATE_PENDING, nil)), ""},
		{"an owner change", listedChange(ownerChange(t, removeAgent, nil)), ""},
		{"no member", &ownerv1.ListedRequest{}, "kind is not set"},
		{"an agent's request that fails its check", ownerv1.ListedAccess(&ownerv1.AccessRequest{}), "access"},
		{"an owner change that fails its check", listedChange(&ownerv1.OwnerChange{}), "owner_change"},
		{"an owner change member that holds no message", listedChange(nil), "owner change is missing"},
		{"a page that holds an owner change", &ownerv1.OwnerServiceListRequestsResponse{Requests: []*ownerv1.ListedRequest{listedChange(ownerChange(t, takeAccess, nil))}}, ""},
		{"a page that lists 1 owner change id twice", &ownerv1.OwnerServiceListRequestsResponse{Requests: []*ownerv1.ListedRequest{
			listedChange(ownerChange(t, takeAccess, nil)), listedChange(ownerChange(t, removeAgent, nil)),
		}}, "request 1 has the id of request 0"},
		{"an answer that holds an owner change", &ownerv1.OwnerServiceGetRequestResponse{Request: listedChange(ownerChange(t, takeAccess, nil))}, ""},
	})
}

func TestRequestIDsOfGetAndDenyTakeAnOwnerChangeID(t *testing.T) {
	runValidateRows(t, []validateRow{
		{"request of an owner change", &ownerv1.OwnerServiceGetRequestRequest{Id: changeID}, ""},
		{"denial of an owner change", &ownerv1.DenyRequestRequest{Id: changeID}, ""},
		{"denial of an owner change with a note", &ownerv1.DenyRequestRequest{Id: changeID, Note: ptr("no")}, "owner change"},
	})
}

func distinctHosts(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = "host" + string(rune('a'+i))
	}
	return out
}
