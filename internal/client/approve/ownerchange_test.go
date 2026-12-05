package approve

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/ownerchange"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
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

func TestPendingAnswersTheOwnerChangesThatLeftTheListing(t *testing.T) {
	w := newWorld(t)
	both := []*ownerv1.OwnerChange{
		ownerChangeOf(giveID, ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_ACCESS_GIVE),
		ownerChangeOf(takeID, ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_ACCESS_TAKE),
	}
	listing := func(changes []*ownerv1.OwnerChange) (waiting int, answered []string) {
		w.co.mu.Lock()
		w.co.changes = changes
		w.co.mu.Unlock()
		var doc struct {
			Waiting  []json.RawMessage `json:"waiting"`
			Answered []json.RawMessage `json:"answered"`
		}
		if err := json.Unmarshal([]byte(w.pending(true)), &doc); err != nil {
			t.Fatalf("pending --json is not 1 JSON document: %v", err)
		}
		answered = []string{}
		for _, a := range doc.Answered {
			answered = append(answered, string(a))
		}
		return len(doc.Waiting), answered
	}
	reads := func() int {
		w.co.mu.Lock()
		defer w.co.mu.Unlock()
		return w.co.reads
	}
	if waiting, got := listing(both); waiting != 2 || len(got) != 0 || reads() != 0 {
		t.Fatalf("with both changes waiting, waiting holds %d and answered %v after %d reads of the activity log, want 2, none and 0", waiting, got, reads())
	}
	var stderr bytes.Buffer
	w.admin.Err = &stderr
	w.co.downLog.Store(true)
	waiting, got := listing(nil)
	if lines := strings.Split(strings.TrimSpace(stderr.String()), "\n"); waiting != 0 || len(got) != 0 || reads() != 1 ||
		len(lines) != 1 || !strings.HasPrefix(lines[0], "tilism: ") {
		t.Fatalf("with the activity log down, waiting holds %d, answered %v and stderr %q after %d reads of it, want none, none, "+
			"1 tilism: line and 1", waiting, got, stderr.String(), reads())
	}
	w.co.downLog.Store(false)
	detail := "by " + sessionKey
	w.co.mu.Lock()
	w.co.activity = []*ownerv1.ActivityEvent{
		{At: epochTS - 30, Kind: ownerv1.ActivityKind_ACTIVITY_KIND_OWNER_CHANGE_DENIED, Actor: "console", Subject: giveID, Detail: &detail},
		{At: epochTS - 3600, Kind: ownerv1.ActivityKind_ACTIVITY_KIND_POLICY_PUBLISHED, Actor: "owner", Subject: "policy v1"},
	}
	w.co.mu.Unlock()
	fields := `"agent":"\"agent-m\"","as":"\"ops\"","on":["\"s1\""],"ttl_s":null,"server":null,`
	want := []string{
		`{"id":"` + giveID + `","action":"access_give",` + fields + `"end":"denied","by":"console","device":null,"ended_at":"2027-01-15T07:59:30Z","session_key":"` + sessionKey + `"}`,
		`{"id":"` + takeID + `","action":"access_take",` + fields + `"end":"approved","by":"device","device":"\"mac\"","ended_at":"2027-01-15T07:58:00Z","session_key":null}`,
	}
	for read, listed := range [][]*ownerv1.OwnerChange{nil, both} {
		if waiting, got := listing(listed); waiting != 0 || !slices.Equal(got, want) || reads() != 2 {
			t.Errorf("read %d: waiting holds %d and answered =\n%s\nafter %d reads of the activity log, want none and\n%s\nafter 2",
				read+3, waiting, strings.Join(got, "\n"), reads(), strings.Join(want, "\n"))
		}
	}
}

func TestPendingKeepsNoOwnerChangeAskedFurtherAheadThanItsLifeAndKeepsTheDaysEnds(t *testing.T) {
	w := newWorld(t)
	lists := func(changes []*ownerv1.OwnerChange) {
		w.co.mu.Lock()
		defer w.co.mu.Unlock()
		w.co.changes = changes
	}
	lists([]*ownerv1.OwnerChange{ownerChangeOf(giveID, ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_ACCESS_GIVE)})
	w.pending(true)
	detail := "by " + sessionKey
	w.co.mu.Lock()
	w.co.activity = []*ownerv1.ActivityEvent{{At: epochTS - 30, Kind: ownerv1.ActivityKind_ACTIVITY_KIND_OWNER_CHANGE_DENIED, Actor: "console", Subject: giveID, Detail: &detail}}
	w.co.mu.Unlock()
	var stderr bytes.Buffer
	w.admin.Err = &stderr
	var doc struct {
		Waiting  []json.RawMessage `json:"waiting"`
		Answered []json.RawMessage `json:"answered"`
	}
	for read := range 50 {
		ahead := make([]*ownerv1.OwnerChange, 100)
		for i := range ahead {
			ahead[i] = ownerChangeOf(fmt.Sprintf("o-%032x", read*100+i), ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_ACCESS_GIVE)
			ahead[i].Ts = epochTS + 901
		}
		lists(ahead)
		if err := json.Unmarshal([]byte(w.pending(true)), &doc); err != nil {
			t.Fatalf("pending --json is not 1 JSON document: %v", err)
		}
	}
	info, err := os.Stat(filepath.Join(w.paths.Owner, localstate.OwnerChangesFile))
	if err != nil {
		t.Fatal(err)
	}
	if lines := strings.Count(stderr.String(), "\n"); len(doc.Waiting) != 0 || len(doc.Answered) != 1 || !strings.Contains(string(doc.Answered[0]), giveID) ||
		lines != 5_000 || info.Size() > 16<<10 {
		t.Errorf("waiting holds %d, answered %s, stderr %d lines and owner-changes.json %d bytes, want none, the give's denial, 5,000 and the end alone",
			len(doc.Waiting), doc.Answered, lines, info.Size())
	}
}

func TestPendingKeepsAnApprovalAfterTheAskAheadOfTheServicesEnds(t *testing.T) {
	const rounds, listed, twelve = 31, 3_000, 12
	tests := []struct {
		name     string
		change   func(read, i int) *ownerv1.OwnerChange
		approves func(d *policydoc.Doc)
	}{
		{"takes of the account chain, each by an agent of its own that the head lacks", func(read, i int) *ownerv1.OwnerChange {
			c := ownerChangeOf(fmt.Sprintf("o-%032x", 1_000+read*100+i), ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_ACCESS_TAKE)
			c.As, c.Agent = proto.String("chain"), proto.String(fmt.Sprintf("agent-x%d", read*100+i))
			return c
		}, nil},
		{"copies under new IDs of a give of metrics on s2 that a later head approves", func(read, i int) *ownerv1.OwnerChange {
			c := ownerChangeOf(fmt.Sprintf("o-%032x", 1_000+read*100+i), ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_ACCESS_GIVE)
			c.As, c.On = proto.String("metrics"), []string{"s2"}
			return c
		}, func(d *policydoc.Doc) {
			withMetrics(d)
			d.Grants = policydoc.NewList(policydoc.Grant{Who: "agent-m", As: "logs", On: "s1"}, policydoc.Grant{Who: "agent-m", As: "metrics", On: "s2"})
		}},
		{"copies of a give of metrics, each on another set of 12 servers, that 1 later head of their 12 grants approves", func(read, i int) *ownerv1.OwnerChange {
			c := ownerChangeOf(fmt.Sprintf("o-%032x", 1_000+read*100+i), ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_ACCESS_GIVE)
			c.As, c.On = proto.String("metrics"), nil
			for bit, set := 0, read*100+i; bit < twelve; bit++ {
				if set&(1<<bit) != 0 {
					c.On = append(c.On, fmt.Sprintf("s%d", bit+1))
				}
			}
			return c
		}, func(d *policydoc.Doc) {
			withMetrics(d)
			hosts := slices.Collect(d.Hosts.All())
			grants := []policydoc.Grant{{Who: "agent-m", As: "logs", On: "s1"}}
			for n := 1; n <= twelve; n++ {
				if n > 2 {
					hosts = append(hosts, policydoc.Entry[policydoc.Host]{Name: fmt.Sprintf("s%d", n), Value: policydoc.Host{Target: fmt.Sprintf("aaraj@s%d.example.test", n)}})
				}
				grants = append(grants, policydoc.Grant{Who: "agent-m", As: "metrics", On: fmt.Sprintf("s%d", n)})
			}
			d.Hosts, d.Grants = entries(hosts...), policydoc.NewList(grants...)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			lists := func(changes []*ownerv1.OwnerChange) {
				w.co.mu.Lock()
				defer w.co.mu.Unlock()
				w.co.changes = changes
			}
			give := ownerChangeOf(giveID, ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_ACCESS_GIVE)
			give.As = proto.String("logs")
			lists([]*ownerv1.OwnerChange{give})
			w.pending(true)
			w.publishes(t, func(d *policydoc.Doc) {
				roles := []policydoc.Entry[policydoc.Role]{{Name: "logs", Value: policydoc.Role{Account: "logs"}}}
				for r := range d.Roles.All() {
					roles = append(roles, r)
				}
				d.Roles = entries(roles...)
				d.Grants = policydoc.NewList(policydoc.Grant{Who: "agent-m", As: "logs", On: "s1"})
			})
			for read := range rounds + 1 {
				w.later(time.Duration(read+1) * time.Second)
				var changes []*ownerv1.OwnerChange
				for i := range 100 {
					if read == 0 || read == rounds {
						break
					}
					changes = append(changes, tc.change(read, i))
				}
				if read == rounds && tc.approves != nil {
					w.publishes(t, tc.approves)
				}
				lists(changes)
				w.pending(true)
			}
			raw, err := os.ReadFile(filepath.Join(w.paths.Owner, localstate.OwnerChangesFile))
			if err != nil {
				t.Fatal(err)
			}
			if ends := strings.Count(string(raw), `"decided":`); !strings.Contains(string(raw), giveID) || ends > listed {
				t.Errorf("owner-changes.json keeps %d ends, with the give %v, want fewer than the %d decided and the give among them",
					ends, strings.Contains(string(raw), giveID), 1+listed)
			}
		})
	}
}

func withMetrics(d *policydoc.Doc) {
	roles := []policydoc.Entry[policydoc.Role]{{Name: "metrics", Value: policydoc.Role{Account: "metrics"}}}
	for r := range d.Roles.All() {
		roles = append(roles, r)
	}
	d.Roles = entries(roles...)
}

func TestPendingWhoseSaveIsDroppedPrintsOnlyTheEndsThatWereSaved(t *testing.T) {
	tests := []struct {
		name    string
		between func(w *world) error
		says    string
	}{
		{"another command that moved the stored state", func(w *world) error {
			h, err := w.admin.HoldStateWithin(context.Background(), 0)
			if err != nil {
				return err
			}
			defer func() { _ = h.Release() }()
			return hosts.Save(w.paths.Owner, hosts.Hosts{})
		}, ""},
		{"another command that holds the owner lock", func(w *world) error {
			lock, err := localstate.LockMode(w.paths)
			if err == nil {
				w.t.Cleanup(func() { _ = lock.Release() })
			}
			return err
		}, "This pending did not keep the head that it followed and the owner changes that it decided, because another tilism command holds the owner lock. The next tilism pending keeps what it read.\n"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			w.co.mu.Lock()
			w.co.changes = []*ownerv1.OwnerChange{ownerChangeOf(giveID, ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_ACCESS_GIVE)}
			w.co.mu.Unlock()
			w.pending(true)
			w.co.mu.Lock()
			w.co.changes = nil
			w.co.activity = []*ownerv1.ActivityEvent{{At: epochTS - 30, Kind: ownerv1.ActivityKind_ACTIVITY_KIND_OWNER_CHANGE_DENIED, Actor: "console", Subject: giveID}}
			w.co.mu.Unlock()
			var once sync.Once
			hook := func() {
				once.Do(func() {
					if err := tc.between(w); err != nil {
						t.Error(err)
					}
				})
			}
			w.co.onCall.Store(&hook)
			var stderr bytes.Buffer
			w.admin.Err, w.admin.LockWait = &stderr, 50*time.Millisecond
			var doc struct {
				Waiting  []json.RawMessage `json:"waiting"`
				Answered []json.RawMessage `json:"answered"`
			}
			if err := json.Unmarshal([]byte(w.pending(true)), &doc); err != nil {
				t.Fatalf("pending --json is not 1 JSON document: %v", err)
			}
			if len(doc.Waiting) != 0 || len(doc.Answered) != 0 {
				t.Errorf("waiting = %s and answered = %s, want both empty", doc.Waiting, doc.Answered)
			}
			if stderr.String() != tc.says {
				t.Errorf("stderr = %q, want %q", stderr.String(), tc.says)
			}
		})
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
		{"a change asked its life and 1 s ahead of this device's clock", []*ownerv1.OwnerChange{func() *ownerv1.OwnerChange {
			c := ownerChangeOf(giveID, give)
			c.Ts = epochTS + 901
			return c
		}()}, false, ownerchange.ErrMalformed},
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
