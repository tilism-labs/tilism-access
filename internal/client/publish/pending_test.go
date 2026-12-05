package publish

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func (f *coordinatorFake) ListJoinRequests(context.Context, *ownerv1.ListJoinRequestsRequest) (*ownerv1.ListJoinRequestsResponse, error) {
	if f.joinRequestsFail != nil {
		return nil, f.joinRequestsFail
	}
	if f.joinRequests == nil {
		return &ownerv1.ListJoinRequestsResponse{}, nil
	}
	return f.joinRequests, nil
}

func (w *inviteWorld) signedJoinRequest(t *testing.T, head policydoc.Parsed, edit func(*agentdoc.JoinRequest), signedBy ssh.Signer) (*ownerv1.StoredJoinRequest, agentdoc.JoinRequest) {
	t.Helper()
	key, keyLine := ed25519Signer(t)
	_, readLine := ed25519Signer(t)
	r := agentdoc.JoinRequest{
		Commit: strings.Repeat("ab", 32), Head: head.Hash(), Key: keyLine, Kind: "software", Label: "phone", ReadKey: readLine,
		RequestID: strings.Repeat("2f", 16), SealKey: sealKeyNamed(t, "joiner"), Tenant: tenant,
		TS: uint64(w.clock.Now().Unix()), Version: head.Doc().Version, //nolint:gosec // G115: the test clock is after 1970
	}
	if edit != nil {
		edit(&r)
	}
	raw, err := canon.Encode(r)
	if err != nil {
		t.Fatal(err)
	}
	if signedBy == nil {
		signedBy = key
	}
	sig, err := sshsig.Sign(signedBy, agentdoc.NamespaceJoinRequest, raw)
	if err != nil {
		t.Fatal(err)
	}
	email := "ada@example.com"
	return &ownerv1.StoredJoinRequest{
		Request:  &commonv1.Signed{Payload: raw, Sig: sig},
		State:    ownerv1.JoinRequestState_JOIN_REQUEST_STATE_OPEN,
		Identity: &ownerv1.JoinIdentity{MethodId: strings.Repeat("4a", 16), Method: names.MethodApple, Email: &email},
	}, r
}

func (w *inviteWorld) inviterOf(t *testing.T, head policydoc.Parsed) string {
	t.Helper()
	for _, k := range head.Doc().ReadKeys.All() {
		if names.SameKey(k.Key, lineOf(w.read.PublicKey())) {
			return k.Device
		}
	}
	t.Fatal("no read key of the head is this device's")
	return ""
}

func TestDevicePendingListsWhatAnAppMayActOn(t *testing.T) {
	t.Parallel()
	otherHead := "sha256:" + strings.Repeat("2f", 32)
	tests := []struct {
		name    string
		world   func(t *testing.T) *inviteWorld
		prepare func(t *testing.T, w *inviteWorld, head policydoc.Parsed) Pending
		wantErr string
	}{
		{name: "a joined device invite and a request on this device's head, with an agent's invite beside them",
			prepare: func(t *testing.T, w *inviteWorld, head policydoc.Parsed) Pending {
				d := w.holdDeviceInvite(t, head, "", "")
				w.started(t)
				stored, req := w.signedJoinRequest(t, head, nil, nil)
				w.co.joinRequests = &ownerv1.ListJoinRequestsResponse{Requests: []*ownerv1.StoredJoinRequest{stored}}
				inv, err := agentdoc.DecodeDeviceInvite(d.doc)
				if err != nil {
					t.Fatal(err)
				}
				email := "ada@example.com"
				return Pending{
					Invites: []PendingInvite{{ID: d.id, Label: deviceLabel, Expires: time.Unix(d.expires.Unix(), 0), InvitedBy: w.inviterOf(t, head), InvitedAt: time.Unix(int64(inv.TS), 0)}}, //nolint:gosec // G115: DecodeDeviceInvite holds ts to 2^53-1
					Requests: []PendingRequest{{
						RequestID: req.RequestID, Label: req.Label, Kind: req.Kind, TS: time.Unix(int64(req.TS), 0), Version: req.Version, Head: req.Head, OwnHead: true, //nolint:gosec // G115: the test clock is after 1970
						Identity: PendingIdentity{MethodID: strings.Repeat("4a", 16), Method: names.MethodApple, Email: &email},
					}},
				}
			}},
		{name: "a request whose signature fails",
			prepare: func(t *testing.T, w *inviteWorld, head policydoc.Parsed) Pending {
				other, _ := ed25519Signer(t)
				stored, _ := w.signedJoinRequest(t, head, nil, other)
				w.co.joinRequests = &ownerv1.ListJoinRequestsResponse{Requests: []*ownerv1.StoredJoinRequest{stored}}
				return Pending{Refused: []PendingRefused{{Of: ofRequest, N: 1, Why: whyInvalid}}}
			}},
		{name: "a request of another tenant",
			prepare: func(t *testing.T, w *inviteWorld, head policydoc.Parsed) Pending {
				stored, _ := w.signedJoinRequest(t, head, func(r *agentdoc.JoinRequest) { r.Tenant = otherTenant }, nil)
				w.co.joinRequests = &ownerv1.ListJoinRequestsResponse{Requests: []*ownerv1.StoredJoinRequest{stored}}
				return Pending{Refused: []PendingRefused{{Of: ofRequest, N: 1, Why: whyTenant}}}
			}},
		{name: "an invite of another tenant is invalid, because tenant is a request's word",
			prepare: func(t *testing.T, w *inviteWorld, head policydoc.Parsed) Pending {
				d := w.holdDeviceInvite(t, head, "", "")
				inv, err := agentdoc.DecodeDeviceInvite(d.doc)
				if err != nil {
					t.Fatal(err)
				}
				inv.Tenant = otherTenant
				doc, err := canon.Encode(inv)
				if err != nil {
					t.Fatal(err)
				}
				sig, err := sshsig.Sign(w.read, agentdoc.NamespaceDeviceInvite, doc)
				if err != nil {
					t.Fatal(err)
				}
				w.inv.mu.Lock()
				w.inv.stored[d.id].Invite = &commonv1.Signed{Payload: doc, Sig: sig}
				w.inv.mu.Unlock()
				return Pending{Refused: []PendingRefused{{Of: ofInvite, N: 1, Why: whyInvalid}}}
			}},
		{name: "a request that names this version with another hash",
			prepare: func(t *testing.T, w *inviteWorld, head policydoc.Parsed) Pending {
				stored, req := w.signedJoinRequest(t, head, func(r *agentdoc.JoinRequest) { r.Head = otherHead }, nil)
				w.co.joinRequests = &ownerv1.ListJoinRequestsResponse{Requests: []*ownerv1.StoredJoinRequest{stored}}
				email := "ada@example.com"
				return Pending{Requests: []PendingRequest{{
					RequestID: req.RequestID, Label: req.Label, Kind: req.Kind, TS: time.Unix(int64(req.TS), 0), Version: req.Version, Head: otherHead, OwnHead: false, //nolint:gosec // G115: the test clock is after 1970
					Identity: PendingIdentity{MethodID: strings.Repeat("4a", 16), Method: names.MethodApple, Email: &email},
				}}}
			}},
		{name: "a request that this device published is listed as kept, with its ts and the end of its life",
			world: func(t *testing.T) *inviteWorld { return inviteWorldOn(t, sealedWorld(t)) },
			prepare: func(t *testing.T, w *inviteWorld, head policydoc.Parsed) Pending {
				stored, j := w.joinRequestOf(t, head, nil)
				w.co.joinRuns, w.co.joinBlocks = &joinRequestFake{stored: stored}, &joinBlockFake{}
				w.publishedRun(t, j)
				w.clock.advance(631 * time.Second)
				ts := time.Unix(int64(j.req.TS), 0) //nolint:gosec // G115: the test clock is after 1970
				return Pending{Kept: []PendingKept{{RequestID: j.req.RequestID, Label: j.req.Label, TS: ts, Until: ts.Add(join.ConfirmLife)}}}
			}},
		{name: "a kept request of a device that the head does not hold is not listed",
			prepare: func(t *testing.T, w *inviteWorld, head policydoc.Parsed) Pending {
				stranger, j := w.joinRequestOf(t, head, nil)
				if _, err := join.OpenRequestPins(w.paths.Owner, w.clock.Now()); err != nil {
					t.Fatal(err)
				}
				w.plantKeptRequest(t, otherRequestID, &ownerv1.StoredJoinRequest{Request: stranger.GetRequest(), Reveal: j.nonce, Identity: stranger.GetIdentity()})
				return Pending{}
			}},
		{name: "an invite listing with a next page", wantErr: "lists more than the",
			prepare: func(t *testing.T, w *inviteWorld, head policydoc.Parsed) Pending {
				w.holdDeviceInvite(t, head, "", "")
				w.inv.listAnswer = func(_ int, rows []*ownerv1.InviteRow) *ownerv1.ListInvitesResponse {
					next := "more"
					return &ownerv1.ListInvitesResponse{Invites: rows, Next: &next}
				}
				return Pending{}
			}},
		{name: "a join request listing that fails", wantErr: "join requests could not be listed",
			prepare: func(t *testing.T, w *inviteWorld, _ policydoc.Parsed) Pending {
				w.co.joinRequestsFail = connect.NewError(connect.CodeUnavailable, "down")
				return Pending{}
			}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			newWorld := tc.world
			if newWorld == nil {
				newWorld = newInviteWorld
			}
			w := newWorld(t)
			want := tc.prepare(t, w, w.followed(t))
			got, err := w.publisher().DevicePending(w.context(t))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) || !reflect.DeepEqual(got, Pending{}) {
					t.Fatalf("DevicePending = %+v, %v, want the error %q and nothing listed", got, err, tc.wantErr)
				}
				return
			}
			want.ReadAt = w.clock.Now()
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("DevicePending = %+v, %v\nwant %+v", got, err, want)
			}
		})
	}
}
