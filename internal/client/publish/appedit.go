package publish

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/ownerchange"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// AppEdit builds the edit of an owner change from head, the head that the run followed and verified. An error ends the run
// before anything is written or signed.
type AppEdit func(ctx context.Context, service *svc.Service, read coordinator.Signer, tenant string, head policydoc.Doc) (ownerchange.Edit, error)

// errEditNotPublished is what the publish returns to [Publisher.withPolicyEdit] for a result that publishes nothing and
// keeps no pair, so that the wrapper restores policy.yaml.
var errEditNotPublished = errors.New("the edit was not published")

var errNoHeadToEdit = errors.New("no policy is published yet, so there is no head to build the change on and nothing was signed")

var errAdoptedFirst = errors.New("this device recorded a publish whose answer was lost, so nothing was built or signed. Run it again")

// PublishAppEdit publishes the 1 edit of policy.yaml that build makes for the owner change id, or for no change when id is ""
// ([Publisher.PublishBreakGlass]), over the head it followed, with no question asked. While another run's kept pair or a staged
// change waits, it is [WaitOtherChanges] and nothing is written or signed. An agent's removal is signed and posted between the
// approval and the send.
func (p Publisher) PublishAppEdit(ctx context.Context, id string, build AppEdit) (AppResult, error) {
	if err := checkLife(p.Life); err != nil {
		return AppResult{}, err
	}
	app := p
	app.Admin.Out, app.Admin.Terminal, app.report = io.Discard, false, newAppReport()
	var res AppResult
	err := app.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		var err error
		res, err = app.publishAppEdit(ctx, paths, s, id, build)
		return err
	})
	return res, err
}

// publishAppEdit is [Publisher.PublishAppEdit] under the owner lock.
func (p Publisher) publishAppEdit(ctx context.Context, paths localstate.Paths, s *keys.State, id string, build AppEdit) (AppResult, error) {
	service, err := s.Service()
	if err != nil {
		return AppResult{}, err
	}
	switch later, err := laterState(*s); {
	case err != nil:
		return AppResult{}, err
	case !later:
		return AppResult{}, errNoHeadToEdit
	}
	pl, adopted, err := p.readyPlan(ctx, paths, service, s, true)
	switch {
	case err != nil:
		return AppResult{}, err
	case adopted:
		return AppResult{}, errAdoptedFirst
	}
	edit, err := build(ctx, service, pl.read, s.Tenant, pl.head.Doc())
	if err != nil {
		return AppResult{}, err
	}
	pl.ownerChange = id
	file := filepath.Join(paths.Owner, localstate.PendingPublishFile)
	switch kept, err := changes.Read(ctx, file); {
	case err == nil && id != "" && kept.OwnerChange == id:
		return p.publishKept(ctx, paths, service, s, pl, file, kept)
	case err == nil:
		return p.keptBeside(s, pl, kept)
	case !errors.Is(err, fs.ErrNotExist):
		return AppResult{}, err
	}
	cl, err := p.classify(ctx, paths, service, s, pl)
	switch {
	case err != nil:
		return AppResult{}, err
	case len(cl.staged) > 0:
		return p.report.result(AppResult{Changes: cl.staged, Waiting: WaitOtherChanges}, pl.head.Doc()), nil
	}
	apply, words := edit.Apply, editWords{lead: "the change was built from your policy", kept: "keeps the change", change: "The change"}
	signed := func(context.Context) error { return nil }
	var removal *appRemoval
	if edit.Revoke != "" {
		r, err := p.revocationOn(ctx, paths, s, pl.head, pl.expired)
		if err != nil {
			return AppResult{}, err
		}
		removal = &appRemoval{name: edit.Revoke, file: file, r: r, restores: true}
		apply, words = p.agentRemoval(paths, edit.Revoke, words.lead)
		// build ends an agent_remove of an agent that the head lacks at ErrAlready, so the head gives the key that the owner
		// approved the removal of, and r revokes that same head's key. The save of the pair refuses an empty key.
		agent, _ := pl.head.Doc().Agents.Get(edit.Revoke)
		words.next, pl.revoke = "tilism approve "+id, policydoc.Entry[policydoc.Agent]{Name: edit.Revoke, Value: agent}
		signed = removal.revoke
	}
	var res AppResult
	publish := func(ctx context.Context) (err error) {
		res, err = p.publishEdited(ctx, paths, service, s, pl, file, signed)
		return err
	}
	err = p.withPolicyEdit(ctx, paths, apply, publish, words)
	if errors.Is(err, errEditNotPublished) && restoredWhole(err) {
		err = nil
	}
	if removal != nil {
		return res, removal.end(res, err)
	}
	return res, err
}

// appRemoval is the agent_remove of 1 run of `approve o-…`. Its revocation r is opened on the head that the run built the
// edit on, before the pair is built, so that a read key that won't open ends the run before anything is signed. Its record
// is signed and posted only once the helper's 1 approval has signed the pair.
type appRemoval struct {
	name     string
	file     string
	r        revocation
	out      bool
	held     *heldRecord
	restores bool
}

// revoke runs only after the owner's approval, and posts ahead of the policy because the record takes the key from a head that
// still holds the agent. A post with no verdict holds the record and lets the pair go. Any other failure leaves the debt,
// because a pair sent without the record would leave an agent that no revocation can name.
func (m *appRemoval) revoke(ctx context.Context) error {
	err := m.r.revokeAgent(ctx, m.name)
	m.out = err == nil || errors.As(err, &m.held)
	if !m.out {
		return fmt.Errorf("the revocation of the agent %s was not posted: %w", canon.Quote([]byte(m.name)), err)
	}
	if err := markChange(ctx, m.file, (*changes.Change).ClearRevoke); err != nil {
		say(m.r.p.Admin.Err, "tilism: this device could not record beside the policy that you signed that the revocation went out, so a rerun of the approval posts it again: %v\n", err)
	}
	return nil
}

// end ends the run from res and err so that a record that went out is never left unsaid: one held beside a published or
// waiting policy is a [*heldRemoval], and one beside [WaitHeadMoved] is [ErrRevokedPolicyWaits].
func (m *appRemoval) end(res AppResult, err error) error {
	switch {
	case m == nil || !m.out:
		return err
	case err != nil:
		return fmt.Errorf("%s, and the policy without the agent was not sent: %w", m.fate(), err)
	case res.Waiting == WaitHeadMoved && m.restores:
		return &revokedWait{text: m.fate() + ". Your policy changed on another device, so the policy without the agent was not published and policy.yaml is restored. Approve the change again to take the agent out of your policy."}
	case res.Waiting == WaitHeadMoved:
		return &revokedWait{text: m.fate() + ". Your policy changed on another device, so the policy without the agent was not published. policy.yaml is still without the agent, and tilism publish takes it out of your policy."}
	case m.held != nil:
		return &heldRemoval{name: m.name, cause: m.held.cause, waits: res.Waiting == WaitCoSigners}
	}
	return nil
}

func (m *appRemoval) tell(w io.Writer) {
	if m != nil {
		say(w, "tilism: %s.\n", m.fate())
	}
}

func (m *appRemoval) fate() string {
	if m.held == nil {
		return fmt.Sprintf("The revocation of the agent %s is posted to the coordination service", canon.Quote([]byte(m.name)))
	}
	return fmt.Sprintf("The revocation of the agent %s is saved on this device. %s, and the next tilism approve or tilism publish sends it", canon.Quote([]byte(m.name)), heldDelivery(m.held.cause))
}

func heldDelivery(cause error) string {
	return fmt.Sprintf("The coordination service gave its post no verdict (%v), and tilism host push delivers it to your servers now", cause)
}

// ErrRevokedPolicyWaits is the end of an agent_remove of `approve o-…` whose revocation went out while its policy waits for
// [WaitHeadMoved] with policy.yaml restored. It is exit 3, as every wait is.
var ErrRevokedPolicyWaits = errors.New("publish: the agent's revocation went out, and the policy without it waits")

type revokedWait struct{ text string }

func (e *revokedWait) Error() string { return e.text }

func (e *revokedWait) Is(target error) bool { return target == ErrRevokedPolicyWaits }

// heldRemoval is the end of an agent_remove whose pair was published or kept while the agent's revocation is held on this
// device with no verdict. It is exit 3 and matches [ErrRecordHeld].
type heldRemoval struct {
	name  string
	cause error
	waits bool
}

func (h *heldRemoval) Error() string {
	agent := canon.Quote([]byte(h.name))
	text := agent + " is removed from your policy. Its revocation is saved on this device and will be sent the next time you publish."
	if h.waits {
		text = agent + " will be removed from your policy once your other admin keys sign. Its revocation is saved on this device and will be sent then."
	}
	return text + " " + heldDelivery(h.cause) + "."
}

func (h *heldRemoval) Is(target error) bool { return target == ErrRecordHeld }

// keptBeside waits for [WaitOtherChanges] with the changes that [keptChanges] lists around a pair that an earlier run
// kept, because that pair goes first in any publish.
func (p Publisher) keptBeside(s *keys.State, pl plan, kept changes.Change) (AppResult, error) {
	pair, err := kept.Doc()
	if err != nil {
		return AppResult{}, err
	}
	staged, _, err := keptChanges(*s, pl.head.Doc(), pair, removalPair(*s, kept))
	if err != nil {
		return AppResult{}, err
	}
	return p.report.result(AppResult{Changes: staged, Waiting: WaitOtherChanges}, pl.head.Doc()), nil
}

// publishEdited publishes policy.yaml with the edit as the 1 staged change: no edit beyond the keys is [ErrNotStaged], and more
// is [WaitOtherChanges]. signed runs once the helper's approval has signed the pair and before it is sent. A result that
// published nothing and keeps no pair is returned with [errEditNotPublished].
func (p Publisher) publishEdited(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, pl plan, file string, signed func(context.Context) error) (AppResult, error) {
	cl, err := p.classify(ctx, paths, service, s, pl)
	if err != nil {
		return AppResult{}, err
	}
	pick, err := choose(cl.staged, keys.PolicyEditID)
	switch {
	case errors.Is(err, errOtherChanges):
		return p.report.result(AppResult{Changes: cl.staged, Waiting: WaitOtherChanges}, pl.head.Doc()), errEditNotPublished
	case err != nil:
		return AppResult{}, err
	}
	pl.compile = p.compilePick(ctx, paths, service, s, pl, cl, pick)
	pub, err := p.pair(ctx, paths, file, s, pl)
	waits := errors.Is(err, ErrChangeWaits)
	switch {
	case errors.Is(err, errNothing):
		return AppResult{}, errors.New("the change compiles to the head's own policy, so nothing was signed")
	case err != nil && !waits:
		return AppResult{}, err
	}
	if err := signed(ctx); err != nil {
		return AppResult{}, p.signedFailed(ctx, paths, *s, file, pl.ownerChange, pub, err)
	}
	if waits {
		return p.report.result(AppResult{Changes: cl.staged, Waiting: WaitCoSigners}, pl.head.Doc()), nil
	}
	res, err := p.sendApp(ctx, paths, service, s, file, pub, pl, cl.staged, pick, unpicked(cl.staged, pick))
	if err == nil && res.Waiting == WaitHeadMoved {
		return res, errEditNotPublished
	}
	return res, err
}

const rerunOwed = "the signed pair in %s could not be dropped, so it stays kept with the revocation that it owes. Run tilism approve %s again, which posts the revocation before it sends the pair: %w"

// signedFailed ends a run whose signed step failed after the pair was saved in file. A pair that the owner's signer signs again
// is dropped and policy.yaml restored, as a declined prompt ends; any other pair can't be signed again at its version, so it is
// kept with policy.yaml as edited and its debt.
func (p Publisher) signedFailed(ctx context.Context, paths localstate.Paths, s keys.State, file, id string, pub publication, err error) error {
	saved, readErr := p.savedPublication(ctx, s, file, pub)
	switch {
	case readErr != nil:
		return errors.Join(err, fmt.Errorf(rerunOwed, file, id, readErr))
	case !saved.signsAgain():
		return fmt.Errorf("%w. The policy that you signed is kept, because it can't be signed again at its version, and the next tilism approve %s or tilism publish posts the revocation before it sends the policy", err, id)
	}
	return errors.Join(fmt.Errorf("%w, so the policy that you signed is dropped and nothing changed. Approve the change again", err), p.dropSaved(paths, file, id, saved.grants))
}

func (p Publisher) savedPublication(ctx context.Context, s keys.State, file string, pub publication) (publication, error) {
	if pub.pair != nil {
		return pub, nil
	}
	kept, err := changes.Read(ctx, file)
	if err != nil {
		return publication{}, err
	}
	grants, err := keptGrants(kept)
	if err != nil {
		return publication{}, err
	}
	g, err := p.Admin.SigningGate(ctx, s)
	if err != nil {
		return publication{}, err
	}
	return publication{pair: kept.Pair, grants: grants, own: g.PublicKey(), keepsBaseline: g.KeepsBaseline}, nil
}

// dropSaved removes the pair that this run saved in file and must not send, with its grants documents. A pair that can't be
// dropped stays owed, and the error names the rerun that pays its debt.
func (p Publisher) dropSaved(paths localstate.Paths, file, id string, grants []signedGrants) error {
	p.dropGrants(paths, grants)
	if err := os.Remove(file); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf(rerunOwed, file, id, err)
	}
	return nil
}

// settleOwed pays the revocation that kept, the pair in file, owes, and every path that drops, sends or cancels a kept pair
// calls it first, so that policy.yaml never lacks an agent whose revocation is neither posted nor held. A head that lacks the
// approved key clears the debt with nothing posted. On an error the caller drops, sends and cancels nothing.
func (p Publisher) settleOwed(ctx context.Context, paths localstate.Paths, s *keys.State, file string, kept *changes.Change) (*appRemoval, error) {
	if kept.Revoke == "" {
		return nil, nil
	}
	r, err := p.openRevocation(ctx, paths, s, "")
	if err != nil {
		return nil, owedKept(file, *kept, err)
	}
	removal := &appRemoval{name: kept.Revoke, file: file, r: r}
	if agent, ok := r.head.Doc().Agents.Get(kept.Revoke); ok && names.SameKey(agent.Key, kept.RevokeKey) {
		if err := removal.revoke(ctx); err != nil {
			return nil, owedKept(file, *kept, err)
		}
		kept.ClearRevoke()
		return removal, nil
	}
	if err := markChange(ctx, file, (*changes.Change).ClearRevoke); err != nil {
		say(p.Admin.Err, "tilism: the head does not give the agent %s the key that you approved the removal of, so it needs no revocation, and this device could not record beside the policy that you signed that it owes none: %v\n", canon.Quote([]byte(kept.Revoke)), err)
	}
	kept.ClearRevoke()
	return nil, nil
}

// errOwedAtSend is the cause of [owedKept] at the send of a kept pair whose revocation no run paid first, which every caller of
// [Publisher.keptChange] does ([Publisher.settleOwed]).
var errOwedAtSend = errors.New("this run came to send the policy before it posted the revocation")

func owedKept(file string, kept changes.Change, err error) error {
	return fmt.Errorf("the policy in %s takes the agent %s out, and it stays kept, because its revocation could not be posted or held. Run tilism approve %s again, which posts the revocation before it sends the policy: %w",
		file, canon.Quote([]byte(kept.Revoke)), kept.OwnerChange, err)
}

func restoredWhole(err error) bool {
	var joined interface{ Unwrap() []error }
	if !errors.As(err, &joined) {
		return false
	}
	for _, e := range joined.Unwrap() {
		if !errors.Is(e, errEditNotPublished) {
			return false
		}
	}
	return true
}
