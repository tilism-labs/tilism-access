package publish

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/client/coordinator"
	"github.com/tilism-labs/tlmaccess/internal/client/enrol"
	"github.com/tilism-labs/tlmaccess/internal/client/hosts"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/policy"
	"github.com/tilism-labs/tlmaccess/pkg/hostreport"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	"github.com/tilism-labs/tlmaccess/pkg/svc"
)

// byHandRollback is what the owner does on a host that can't answer its rollback, to take it out of tlmaccess's hands: the host
// then serves its own sshd configuration alone.
const byHandRollback = "remove /etc/ssh/sshd_config.d/10-tlmaccess.conf there, check with sshd -t, reload sshd, and stop the apply timer and sync"

// HostRemove is what `tlmaccess host remove` asks. Force publishes without the server's rollback, for a server that can't be
// reached.
type HostRemove struct {
	Name    string
	Force   bool
	Environ []string
}

func (r HostRemove) Command() string {
	words := []string{"tlmaccess", "host", "remove", canon.ShellWord(r.Name)}
	if r.Force {
		words = append(words, "--force")
	}
	return strings.Join(words, " ")
}

type removal struct {
	head   policydoc.Doc
	listed bool
	record hosts.Host
	held   bool
}

// RemoveHost is `tlmaccess host remove NAME`: it has the host roll back over the owner's session, and only once the host answers
// rolled_back does it publish the policy without the host and drop the host's record. A failed rollback publishes nothing and
// changes nothing on this device, and with Force the rollback is skipped. The first refusal is returned, and each but the CA
// host check comes before any ssh.
func (p Publisher) RemoveHost(ctx context.Context, r HostRemove) error {
	if err := checkLife(p.Life); err != nil {
		return err
	}
	if err := checkHostName(r.Name); err != nil {
		return err
	}
	paths, _, err := p.Admin.Owner()
	if err != nil {
		return err
	}
	rm, err := p.readRemoval(ctx, paths, r.Name)
	switch {
	case err != nil:
		return err
	case !rm.listed && rm.held:
		// A host add whose pair waits leaves this same state, a record and a head without the host, and dropping the record
		// then would delete the pin that the pair's host needs, with no rollback.
		if err := checkNoPending(paths, r); err != nil {
			return err
		}
		// A busy lock at the record drop is exit 3, as after a publish, and not 75. The earlier run published, so the removal
		// is half done, and 75 promises that nothing is pending.
		return p.finishRemoval(ctx, r, rm, true)
	case !rm.listed:
		say(p.Admin.Out, "%s is not in the policy, and nothing was changed.\n", r.Name)
		return nil
	}
	rolledBack := rm.held && rm.record.RolledBack
	r.Force = r.Force && !rolledBack
	if err := p.checkRemovable(ctx, paths, r, rm, rolledBack); err != nil {
		return err
	}
	switch {
	case rolledBack:
		say(p.Admin.Out, "%s confirmed its rollback in an earlier run, so no ssh runs now.\n", r.Name)
	case r.Force:
		say(p.Admin.Out, "%s is not rolled back, because of --force: the host keeps applying its last access rules, and the publish shows until when.\n", r.Name)
	default:
		if err := p.rollBack(ctx, r); err != nil {
			return err
		}
	}
	if err := p.publishRemoval(ctx, paths, r); err != nil {
		return err
	}
	return p.finishRemoval(ctx, r, rm, false)
}

func (p Publisher) readRemoval(ctx context.Context, paths localstate.Paths, name string) (removal, error) {
	data, err := policy.ReadFile(filepath.Join(paths.Owner, policy.FileName))
	if err != nil {
		return removal{}, fmt.Errorf("reading %s: %w", policy.FileName, err)
	}
	// The edit is only tried here, so that a refusal comes before any ssh. The wrapper makes it again on the file as it is then.
	if _, err := policy.RemoveHost(data, name); err != nil && !errors.Is(err, policy.ErrNoSuchHost) {
		return removal{}, fmt.Errorf("nothing was changed, because %w", err)
	}
	store, err := hosts.Load(paths.Owner)
	if err != nil {
		return removal{}, err
	}
	head, err := p.StoredHead(ctx, paths)
	if err != nil {
		return removal{}, fmt.Errorf("the policy that this device last stored can't be read, so nothing was changed. Run tlmaccess login: %w", err)
	}
	rm := removal{head: head.Doc()}
	rm.record, rm.held = store[name]
	_, rm.listed = rm.head.Hosts.Get(name)
	return rm, nil
}

// checkRemovable's rolledBack is that the host's record is marked rolled back, and r.Force is already false then.
func (p Publisher) checkRemovable(ctx context.Context, paths localstate.Paths, r HostRemove, rm removal, rolledBack bool) error {
	if err := checkNoPending(paths, r); err != nil {
		return err
	}
	// Refuse every run with no terminal before the rollback: a helper that answers `unknown command` falls back to the
	// terminal's question, and its refusal would otherwise come after the rollback has changed the server.
	if err := p.needTerminal("host remove publishes the policy without the server", r.Command()); err != nil {
		return err
	}
	if !r.Force && !rm.held {
		return fmt.Errorf("this device holds no pin for %s, so it can't reach it safely, and nothing was changed. Run tlmaccess host add %s on this device, or %s", r.Name, r.Name, HostRemove{Name: r.Name, Force: true}.Command())
	}
	if rm.head.CAHost.Name != r.Name || rolledBack {
		return nil
	}
	return p.checkCAGone(ctx, r)
}

// checkCAGone returns nil only when the host that the head names as its CA host answers [enrol.CAInstalled] that no CA is
// there. A CA that runs, and a run that fails or does not answer, are refusals, Force included, so that no removal leaves a CA
// running on a server that tlmaccess no longer manages.
func (p Publisher) checkCAGone(ctx context.Context, r HostRemove) error {
	owner, err := p.ownerConfigOfStoredHead(ctx)
	if err != nil {
		return err
	}
	session, err := owner.Open(r.Environ, r.Name)
	var installed bool
	if err == nil {
		installed, err = enrol.CAInstalled(ctx, session, r.Name)
		err = closeSession(session, err)
	}
	switch {
	case errors.Is(err, enrol.ErrNoOwnerBlock):
		// No block fails every rerun the same way until what the wrapped refusal names changes, so the line leads with
		// the step that works in every case.
		return fmt.Errorf("your policy names %s as your routine CA's server, and whether the CA still runs there could not be read, so nothing was changed: %w. Run tlmaccess ca host on another server first, which moves the CA off %s, and then run %s", r.Name, err, r.Name, r.Command())
	case err != nil:
		return fmt.Errorf("your policy names %s as your routine CA's server, and whether the CA still runs there could not be read, so nothing was changed: %w. Run %s again once %s answers, or tlmaccess ca host on another server first, which moves the CA off %s", r.Name, err, r.Command(), r.Name, r.Name)
	case installed:
		return fmt.Errorf("%s runs your routine CA, and rolling its sshd back leaves the CA running there. Run tlmaccess ca uninstall %s first, and nothing was changed", r.Name, r.Name)
	}
	say(p.Admin.Out, "%s answered that it runs no routine CA, so it can be removed.\n", r.Name)
	return nil
}

// checkNoPending refuses a run while a signed policy waits ([localstate.PendingPublishExists]): that pair may name the host or
// need its record, so no step that changes this device or publishes goes before the owner sent or cancelled it.
func checkNoPending(paths localstate.Paths, r HostRemove) error {
	waits, err := localstate.PendingPublishExists(paths.Owner)
	if err != nil {
		return err
	}
	if waits {
		return fmt.Errorf("a signed policy waits in %s, for the coordination service or for more of your admin keys, so nothing was changed. Run tlmaccess publish to send it, or tlmaccess change cancel to drop it, and then run %s", filepath.Join(paths.Owner, localstate.PendingPublishFile), r.Command())
	}
	return nil
}

// rollBack runs [enrol.Rollback] over the owner's session, trusting the record's key through the ssh config's known_hosts and
// never a key that a fresh probe sees. It returns nil only for a host that confirmed, and then marks the record
// [hosts.Host.RolledBack].
func (p Publisher) rollBack(ctx context.Context, r HostRemove) error {
	owner, err := p.ownerConfigOfStoredHead(ctx)
	if err != nil {
		return err
	}
	session, err := owner.Open(r.Environ, r.Name)
	if err != nil {
		return fmt.Errorf("%w. Nothing was changed, and %s publishes without the rollback", err, HostRemove{Name: r.Name, Force: true}.Command())
	}
	say(p.Admin.Out, "Rolling %s back over ssh, as the owner, trusting the key that this device holds for it.\n", r.Name)
	dangers, err := enrol.Rollback(ctx, session)
	if closeErr := session.Close(); closeErr != nil {
		err = errors.Join(err, closeErr)
	}
	if err == nil {
		say(p.Admin.Out, "%s confirmed its rollback: it serves its own sshd configuration now.\n", r.Name)
		sayRollbackDangers(p.Admin.Out, r.Name, dangers)
		return p.markRolledBack(ctx, r)
	}
	advice := fmt.Sprintf("If %s can't be reached, run %s, which publishes without its rollback and leaves it its last access until that expires, or take it out by hand first: %s. %s", r.Name, HostRemove{Name: r.Name, Force: true}.Command(), byHandRollback, notYetApplied)
	if errors.Is(err, enrol.ErrRollbackPending) {
		advice = fmt.Sprintf("Run tlmaccess local status on %s, and run %s again once the rollback landed", r.Name, r.Command())
	}
	return fmt.Errorf("%s was not rolled back, so nothing was published and nothing was changed on this device: %w. %s", r.Name, err, advice)
}

// sayRollbackDangers writes the danger notes that host printed beside a confirmed rollback, each quoted and clipped at
// [hostreport.MaxRefusedText] because the text is the host's.
func sayRollbackDangers(w io.Writer, host string, dangers []string) {
	if len(dangers) == 0 {
		return
	}
	for _, line := range dangers {
		say(w, "  %s said %s\n", host, canon.QuoteUpTo([]byte(line), hostreport.MaxRefusedText))
	}
}

// markRolledBack sets [hosts.Host.RolledBack] under the owner lock and waits for another command's lock, because a run that gives up
// leaves a host that no run can log in to again. A lock that outlasts the wait and a locked read key are a [LookError], because the
// rollback is done and exit 75 would say that nothing was.
func (p Publisher) markRolledBack(ctx context.Context, r HostRemove) error {
	err := p.Admin.LockedState(func(paths localstate.Paths, _ *keys.State) error {
		store, err := hosts.Load(paths.Owner)
		if err != nil {
			return err
		}
		record, held := store[r.Name]
		if !held {
			return fmt.Errorf("this device holds no record of %s any more", r.Name)
		}
		record.RolledBack = true
		store[r.Name] = record
		return hosts.Save(paths.Owner, store)
	})
	if err == nil {
		return nil
	}
	lead := r.Name + " is rolled back, so it takes no owner certificate now"
	force := HostRemove{Name: r.Name, Force: true}.Command() + ", whose danger line says that it was not rolled back, which is untrue of this host"
	if look := lookAfter(err, lead, "recording that", force); look != nil {
		return look
	}
	return fmt.Errorf("%s, and this device could not record that, so nothing was published. Run %s: %w", lead, force, err)
}

func (p Publisher) publishRemoval(ctx context.Context, paths localstate.Paths, r HostRemove) error {
	remove := func(old []byte) ([]byte, error) {
		next, err := policy.RemoveHost(old, r.Name)
		if errors.Is(err, policy.ErrNoSuchHost) {
			return old, nil
		}
		return next, err
	}
	pub := p
	pub.removing, pub.forceRemove = r.Name, r.Force
	words := editWords{lead: r.Name + " is out of Tilism Access's hands", kept: "is left without it", change: "The removal"}
	if r.Force {
		words.lead = r.Name + " was not rolled back"
	}
	err := pub.withPolicyEdit(ctx, paths, remove, pub.Publish, words)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrChangeWaits), errors.Is(err, ErrPairWaits):
		return fmt.Errorf("%w. The record of %s stays on this device. Once the change is out, run %s again to drop it", err, r.Name, r.Command())
	case !r.Force:
		if look := lookAfter(err, r.Name+" is rolled back already, and its record stays", publishFollows, r.Command()); look != nil {
			return look
		}
		return fmt.Errorf("%w. %s is rolled back already, and its record stays. Run %s again to publish without it", err, r.Name, r.Command())
	}
	return err
}

// lookAfter is the [LookError] that [afterStep] makes of err, or nil when err is not a busy lock or a locked read key. Those
// would exit 75 and 77, which promise that nothing was done, and the steps that call this have already changed the host or the
// policy.
func lookAfter(err error, lead, step, rerun string) *LookError {
	look, _ := afterStep(err, lead, step, rerun).(*LookError) //nolint:errorlint // only the LookError that afterStep made counts, and 1 inside an error that it passed through keeps its own exit
	return look
}

// finishRemoval drops the host's record once the head lacks it. A resumed run saw no rollback and no forced publish, so it
// says how the host stands only by [hosts.Host.RolledBack].
func (p Publisher) finishRemoval(ctx context.Context, r HostRemove, rm removal, resumed bool) error {
	record := rm.record
	dropped, err := p.dropRecordOnceOut(ctx, r.Name)
	switch {
	case err != nil:
		if look := lookAfter(err, r.Name+" is out of the policy, and its record is still on this device", "dropping the record", r.Command()); look != nil {
			return look
		}
		return fmt.Errorf("%s is out of the policy, and its record could not be dropped from this device: %w. Run %s again to drop it", r.Name, err, r.Command())
	case !dropped:
		return fmt.Errorf("the policy that this device follows still lists %s, so its record stays. Run %s again once the change is out", r.Name, r.Command())
	}
	switch {
	case resumed && record.RolledBack:
		say(p.Admin.Out, "%s is out of the policy, and its record is dropped from this device. An earlier run published without it, after %s confirmed its rollback: it serves its own sshd configuration.\n", r.Name, r.Name)
	case resumed:
		say(p.Admin.Out, "%s is out of the policy, and its record is dropped from this device. An earlier run published without it, and this run did not see whether it was rolled back. If it was not, take it out of Tilism Access's hands by hand: %s.\n", r.Name, byHandRollback)
	case r.Force:
		say(p.Admin.Out, "%s is out of the policy, and was not rolled back, so it still serves Tilism Access's sshd configuration. Take it out of Tilism Access's hands by hand: %s.\n", r.Name, byHandRollback)
	default:
		say(p.Admin.Out, "%s is out of the policy, and serves its own sshd configuration. The host service stays installed and applies nothing. sudo sh uninstall.sh from the release removes it.\n", r.Name)
	}
	if end, ok := certEnd(record.HostCert); ok {
		say(p.Admin.Out, "Its last host certificate lapses at %s.\n", end.UTC().Format(time.RFC3339))
	}
	say(p.Admin.Out, "Tilism Access can't add %s again yet. Run tlmaccess login to rewrite your ssh config without %s.\n", r.Name, r.Name)
	switch {
	case rm.head.CAHost.Name == r.Name:
		say(p.Admin.Out, "Your policy no longer names %s as your routine CA's server, so no routine certificate is signed until tlmaccess ca host on another server moves the CA there.\n", r.Name)
	case resumed && rm.head.RoutineCA != "" && rm.head.CAHost == (policydoc.CAHost{}):
		// A resumed run reads the head after the removal, which may already lack the CA host that this host was.
		say(p.Admin.Out, "Your policy names no server for your routine CA, so no routine certificate is signed until tlmaccess ca host on another server moves the CA there.\n")
	}
	return nil
}

// dropRecordOnceOut deletes the record of name under the owner lock once the head that this device follows no longer lists
// it; dropped is false while it does. It is the 1 place that deletes a host's record, so a record never goes before the
// policy that names the host is out.
func (p Publisher) dropRecordOnceOut(ctx context.Context, name string) (dropped bool, err error) {
	err = p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		head, err := p.StateHead(ctx, paths, *s)
		if err != nil {
			return err
		}
		if _, listed := head.Doc().Hosts.Get(name); listed {
			return nil
		}
		store, err := hosts.Load(paths.Owner)
		if err != nil {
			return err
		}
		delete(store, name)
		dropped = true
		if err := hosts.Save(paths.Owner, store); err != nil {
			return err
		}
		// A key document kept for a host that the head dropped is for a key that the host may never present again, so it must
		// not stand as the floor of a host that is added again under the same name. Nor may the coordinator's refusal of its
		// upload as not newer ([keys.State.NotNewer]).
		docDropped := s.DropHostKeyDoc(name)
		markCleared := s.ClearNotNewer(name)
		return p.saveKeyDocDrop(paths, *s, docDropped || markCleared)
	})
	return dropped && err == nil, err
}

// certEnd is when the host certificate in line ends. A line that is empty or no certificate has no end.
func certEnd(line string) (time.Time, bool) {
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	cert, ok := pub.(*ssh.Certificate)
	if err != nil || !ok {
		return time.Time{}, false
	}
	return time.Unix(int64(cert.ValidBefore), 0), true //nolint:gosec // G115: a certificate that this tool issued ends with the policy, which is a safe integer
}

// forcedRemovalDanger is the line that the owner confirms for a forced publish that drops the host that p.removing names: the
// host was not rolled back, so it keeps applying its grants document and no revocation reaches it until that document expires.
// It is empty for any other publish.
func (p Publisher) forcedRemovalDanger(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, read coordinator.Signer, followed policydoc.Parsed, removes bool) (string, error) {
	if !removes || !p.forceRemove {
		return "", nil
	}
	reader, err := p.newServedReader(ctx, paths, service, s, read, followed.Doc())
	if err != nil {
		return "", err
	}
	served, stuck, err := p.servedHeads(ctx, paths, service, s, read, reader, []string{p.removing})
	if err != nil {
		return "", err
	}
	if head, ok := served[p.removing]; ok {
		return fmt.Sprintf("danger: %s was not rolled back, so it keeps applying version %d of its access rules, and no revocation reaches it, until %s.",
			p.removing, head.head.Grants.Version, time.Unix(head.head.Grants.Expires, 0).UTC().Format(time.RFC3339)), nil
	}
	if _, unfollowable := stuck[p.removing]; unfollowable {
		return fmt.Sprintf("danger: %s was not rolled back, and the access rules that the coordination service serves it can't be followed here, so how long it keeps its last access is not known, and no revocation reaches it.", p.removing), nil
	}
	return fmt.Sprintf("danger: %s was not rolled back, and the coordination service holds no access rules for it, so it applies none that this device knows of.", p.removing), nil
}
