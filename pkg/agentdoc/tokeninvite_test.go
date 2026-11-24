package agentdoc

import (
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

type takeToken = func(raw []byte, inviteHash [sha256.Size]byte, tenant, inviteID string) (TokenInvite, error)

func tokenOf(t testing.TB, take takeToken, raw []byte, tenant, inviteID string) TokenInvite {
	t.Helper()
	got, err := take(raw, sha256.Sum256(raw), tenant, inviteID)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestTokenInvitesAreHeldToStep1OfTheAgentsWait(t *testing.T) {
	agent, device := exampleInvite(t), exampleDeviceInvite(t)
	for _, kind := range []struct {
		name            string
		take            takeToken
		raw, other      []byte
		tenant, id      string
		maxBytes        int
		flow            Flow
		otherKindDecode error
	}{
		{"agent invite", TokenAgentInvite, encode(t, agent), encode(t, device), agent.Tenant, agent.InviteID, MaxInvite, FlowAgentInvite, canon.ErrMissingField},
		{"device invite", TokenDeviceInvite, encode(t, device), encode(t, agent), device.Tenant, device.InviteID, MaxDeviceInvite, FlowDeviceInvite, canon.ErrUnknownField},
	} {
		t.Run(kind.name, func(t *testing.T) {
			over := pad(kind.maxBytes + 1)(kind.raw)
			for _, row := range []struct {
				name   string
				raw    []byte
				hashed []byte
				tenant string
				id     string
				want   error
			}{
				{"the invite of the token", kind.raw, kind.raw, kind.tenant, kind.id, nil},
				{"bytes over the cap, whose hash the token carries", over, over, kind.tenant, kind.id, bundle.ErrLimit},
				{"bytes over the cap that hash to another invite, where the cap comes first", over, kind.other, kind.tenant, kind.id, bundle.ErrLimit},
				{"bytes that hash to another invite", kind.raw, kind.other, kind.tenant, kind.id, bundle.ErrChain},
				{"the invite of the other kind, whose hash the token carries", kind.other, kind.other, kind.tenant, kind.id, kind.otherKindDecode},
				{"an invite of another tenant", kind.raw, kind.raw, "1b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", kind.id, bundle.ErrScope},
				{"an invite of another invite_id", kind.raw, kind.raw, kind.tenant, "2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f", bundle.ErrScope},
			} {
				t.Run(row.name, func(t *testing.T) {
					got, err := kind.take(row.raw, sha256.Sum256(row.hashed), row.tenant, row.id)
					if !errors.Is(err, row.want) || (err == nil && got.Flow() != kind.flow) {
						t.Errorf("got %q and %v, want %v", got.Flow(), err, row.want)
					}
				})
			}
		})
	}
}

func TestATokenInviteKeepsTheKindItWasTakenAsAndHoldsRevealsToItsFlow(t *testing.T) {
	inv := exampleDeviceInvite(t)
	got := tokenOf(t, TokenDeviceInvite, encode(t, inv), inv.Tenant, inv.InviteID)
	if d, ok := got.DeviceInvite(); !ok || d.Label != inv.Label {
		t.Errorf("the device invite is %+v and %v", d, ok)
	}
	if a, ok := got.Invite(); ok {
		t.Errorf("a device invite reads as the agent invite %+v", a)
	}
	if err := got.CheckReveal("laptop", nonceOf(0x11)); err != nil {
		t.Errorf("laptop's reveal of the worked example misses its device-invite commitment: %v", err)
	}
	if err := (TokenInvite{}).CheckReveal("laptop", nonceOf(0x11)); !errors.Is(err, bundle.ErrScope) {
		t.Errorf("the zero TokenInvite: got %v, want %v", err, bundle.ErrScope)
	}
}
