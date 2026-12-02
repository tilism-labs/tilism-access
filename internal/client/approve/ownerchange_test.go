package approve

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/ownerchange"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

const (
	giveID     = "o-00112233445566778899aabbccddeeff"
	takeID     = "o-ffeeddccbbaa99887766554433221100"
	badID      = "o-0123456789abcdef0123456789abcdef"
	deniedID   = "o-fedcba9876543210fedcba9876543210"
	lapsedID   = "o-0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f"
	sessionKey = "SHA256:mdW5ANCr4nE91OeGshvvpZAxcd7GrGSX2Y1JgmZxKJI"
)

func ownerChangeOf(id string, action ownerv1.OwnerChangeAction) *ownerv1.OwnerChange {
	return &ownerv1.OwnerChange{
		Id: id, Ts: epochTS - 120, State: ownerv1.RequestState_REQUEST_STATE_PENDING, Action: action,
		Agent: proto.String("agent-m"), As: proto.String("ops"), On: []string{"s1"}, SessionKey: sessionKey,
	}
}

func TestPendingListsOwnerChangesAfterTheRequestsByTheirPlaceInThePage(t *testing.T) {
	w := newWorld(t)
	malformed := ownerChangeOf(badID, ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_ACCESS_GIVE)
	malformed.Ts = 253_402_300_799
	denied := ownerChangeOf(deniedID, ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_ACCESS_GIVE)
	denied.State = ownerv1.RequestState_REQUEST_STATE_DENIED
	lapsed := ownerChangeOf(lapsedID, ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_ACCESS_GIVE)
	lapsed.Ts = epochTS - 901
	w.co.mu.Lock()
	w.co.changes = []*ownerv1.OwnerChange{
		ownerChangeOf(giveID, ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_ACCESS_GIVE),
		ownerChangeOf(takeID, ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_ACCESS_TAKE),
		malformed,
		denied,
		lapsed,
	}
	w.co.mu.Unlock()
	w.co.list(request(t, edSigner(2), nil), request(t, edSigner(1), func(r *agentdoc.Request) { r.ID = goodID }))
	var stderr bytes.Buffer
	w.admin.Err = &stderr
	var doc struct {
		Waiting  []json.RawMessage `json:"waiting"`
		NotShown []hiddenDoc       `json:"not_shown"`
	}
	if err := json.Unmarshal([]byte(w.pending(true)), &doc); err != nil {
		t.Fatalf("pending --json is not 1 JSON document: %v", err)
	}
	give := `{"kind":"owner-change","id":"` + giveID + `","action":"access_give","agent":"\"agent-m\"","as":"\"ops\"","on":["\"s1\""],` +
		`"ttl_s":null,"server":null,"asked_at":"2027-01-15T07:58:00Z","expires_at":"2027-01-15T08:13:00Z","session_key":"` + sessionKey + `","held":false}`
	if len(doc.Waiting) != 3 || !strings.Contains(string(doc.Waiting[0]), `"r-`+goodID+`"`) || string(doc.Waiting[1]) != give ||
		!strings.Contains(string(doc.Waiting[2]), `"`+takeID+`"`) || !strings.Contains(string(doc.Waiting[2]), `"held":true`) {
		t.Errorf("waiting = %s, want the request, then\n%s\nthen the take, held", doc.Waiting, give)
	}
	if len(doc.NotShown) != 1 || doc.NotShown[0] != (hiddenDoc{N: 6, Why: "no-agent"}) {
		t.Errorf("not_shown = %v, want document 6 as no-agent", doc.NotShown)
	}
	if lines := strings.Split(strings.TrimSpace(stderr.String()), "\n"); len(lines) != 1 || !strings.Contains(lines[0], "position 3") {
		t.Errorf("stderr = %q, want 1 line for the owner change at position 3", stderr.String())
	}
}

func TestApproveOwnerChangeBuildsOnlyWhatTheVerifiedHeadHoldsTheNamesOf(t *testing.T) {
	give := ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_ACCESS_GIVE
	tests := []struct {
		name    string
		changes []*ownerv1.OwnerChange
		any     bool
		want    error
	}{
		{"a change that the service does not hold", nil, false, ownerchange.StopNotFound},
		{"another change than the one asked for", []*ownerv1.OwnerChange{ownerChangeOf(takeID, give)}, true, ownerchange.StopNotFound},
		{"a role that the head lacks", []*ownerv1.OwnerChange{func() *ownerv1.OwnerChange {
			c := ownerChangeOf(giveID, give)
			c.As = proto.String("root")
			return c
		}()}, false, ownerchange.StopNoRole},
		{"a change whose names the head has", []*ownerv1.OwnerChange{ownerChangeOf(giveID, give)}, false, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			w.co.mu.Lock()
			w.co.changes = tc.changes
			w.co.mu.Unlock()
			w.co.anyChange.Store(tc.any)
			a := Approver{Admin: w.admin, Verifier: w.verifier}
			err := w.admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
				sess, err := a.open(t.Context(), paths, s)
				if err != nil {
					return err
				}
				edit, err := a.ownerChangeBuild(giveID)(t.Context(), sess.service, sess.read, s.Tenant, w.co.head)
				if built := edit.Apply != nil || edit.Revoke != ""; built != (err == nil) {
					t.Errorf("the build gave an edit %v with %v, want an edit exactly when it ends with no error", built, err)
				}
				return err
			})
			if !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
				t.Errorf("the build = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestDenyOwnerChangeEndsByWhatTheServiceAnswers(t *testing.T) {
	tests := []struct {
		name    string
		refusal ownerv1.Refusal
		state   ownerv1.RequestState
		listed  string
		want    error
		other   bool
	}{
		{"a denial that the service holds", 0, ownerv1.RequestState_REQUEST_STATE_PENDING, giveID, nil, false},
		{"a change that the service lists as denied already", ownerv1.Refusal_REFUSAL_STALE, ownerv1.RequestState_REQUEST_STATE_DENIED, giveID, nil, false},
		{"a denied change of another ID", ownerv1.Refusal_REFUSAL_STALE, ownerv1.RequestState_REQUEST_STATE_DENIED, takeID, ownerchange.StopNotFound, false},
		{"a change that the head made approved", ownerv1.Refusal_REFUSAL_STALE, ownerv1.RequestState_REQUEST_STATE_APPROVED, giveID, ownerchange.StopNotFound, false},
		{"a change past its window", ownerv1.Refusal_REFUSAL_WINDOW, ownerv1.RequestState_REQUEST_STATE_EXPIRED, giveID, ownerchange.StopExpired, false},
		{"another refusal", ownerv1.Refusal_REFUSAL_INVALID, ownerv1.RequestState_REQUEST_STATE_PENDING, giveID, nil, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			c := ownerChangeOf(tc.listed, ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_ACCESS_GIVE)
			c.State = tc.state
			w.co.mu.Lock()
			w.co.changes, w.co.denyWith = []*ownerv1.OwnerChange{c}, tc.refusal
			w.co.mu.Unlock()
			w.co.anyChange.Store(true)
			err := Approver{Admin: w.admin, Verifier: w.verifier}.DenyOwnerChange(t.Context(), giveID)
			var stop *ownerchange.Stop
			switch {
			case tc.other && (err == nil || errors.As(err, &stop)):
				t.Errorf("DenyOwnerChange = %v, want an error that is no stop", err)
			case !tc.other && !errors.Is(err, tc.want):
				t.Errorf("DenyOwnerChange = %v, want %v", err, tc.want)
			}
			if got := w.co.denied(); len(got) != 1 || got[0].id != giveID || got[0].note != nil {
				t.Errorf("the service was asked to deny %+v, want %s once with no note", got, giveID)
			}
		})
	}
}
