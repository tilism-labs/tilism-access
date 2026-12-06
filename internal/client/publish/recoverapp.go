package publish

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/recovery"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// The stops of the app's form of `tilism init --recover`. None repeats a value of the flags or of what a helper answered.
var (
	// errAppRecoverThreshold is a head whose admin_threshold is above 1. A recovery signs with the recovery key alone, which meets
	// no such count, so it is refused before anything is signed.
	errAppRecoverThreshold = errors.New("the account's policy needs more than 1 admin key to sign a change, and a recovery signs with the recovery key alone, so nothing was signed for it. An owner device that you still hold can lower the threshold with tilism key require 1, and then the recovery goes on")
	errAppRecoverNotBuilt  = errors.New("this Tilism Access ends the run after the drops of the lost devices, so the recovery is not finished. Run the same command again, which takes it on to the recovery publish that adds this device's keys")
	// errAppRecoverNotCandidate is a --lost, while the state records no choice, that names no device that could be
	// lost. It is a check against the head, so it is a stop and not a flag that breaks its rule.
	errAppRecoverNotCandidate = errors.New("a --lost names no device that could be lost, which is an admin key of the head, other than the recovery key, that a read key of the head names as its device, so nothing was recorded. Run the command with no --lost to see those devices")
	// errAppRecoverNotRecorded is a --lost that names other devices than an earlier run recorded, which no later run
	// changes, because the drops are built from it.
	errAppRecoverNotRecorded = errors.New("a --lost names other devices than an earlier run of this recovery recorded as lost, and a recorded choice is not changed, so nothing was signed. Run the command again with the --lost of that run")
	// errRecoveryDoneThenRemoved is a recovery that was marked done but whose mode write failed, and whose head a kept device
	// has since changed to lack this device's keys. No answer to a `lost-device` wait could end that wait, so the run stops.
	errRecoveryDoneThenRemoved = errors.New("this device finished its recovery, and a device of the account that you kept has since removed this device's keys from the head, so nothing was signed. This device needs a new key to join the account again")
)

const (
	appRecoverWaitLabel      = "label"
	appRecoverWaitLostDevice = "lost-device"
)

// RecoverApp is the app's form of a recovery, and the caller holds the mode lock. Every end of a run that is not a wait, exit 2
// or exit 75 prints its document with its `stop`, and while an ID of the drops' records is kept the end is the `publish` wait,
// whatever its step.
func (p Publisher) RecoverApp(ctx context.Context, in machine.SetupInput) error {
	files, err := checkAppRecoverFlags(in)
	if err != nil {
		return err
	}
	acct, err := keys.AccountOf(in.Confirmed.Tenant, in.Confirmed.URL, in.Confirmed.Pin)
	if err != nil {
		return fmt.Errorf("the account to recover: %w", err)
	}
	flagsKey := keys.Key{Label: in.Owner.Label, Pub: keyLine(files.pub)}
	var retired string
	if in.RecoverApp.FreshState {
		apart, err := p.freshStateDir(ctx, in, files, acct)
		switch {
		case err != nil:
			return p.endApp(noOwnState, flagsKey, acct, err)
		case apart.dir != "":
			return p.recoverAppFresh(ctx, in, files, acct, flagsKey, apart)
		}
		retired = apart.retired
	}
	lock, err := in.Lock.LockOwner(in.Paths)
	if err != nil {
		return p.endApp(in.Paths, flagsKey, acct, err)
	}
	defer func() { _ = lock.Release() }()
	s, err := keys.Load(in.Paths.Owner)
	if err != nil {
		return p.endApp(in.Paths, flagsKey, acct, err)
	}
	return p.endApp(in.Paths, flagsKey, acct, p.recoverAppLoaded(ctx, in, files, acct, s, retired))
}

// recoverAppLoaded decides a done owner before every other step. The state is held to this form's, or is the terminal's form of this recovery that passes the safety line of its takeover, before the
// owner mode is marked started, so a refusal leaves the mode as it was.
func (p Publisher) recoverAppLoaded(ctx context.Context, in machine.SetupInput, files appRecoverFiles, acct keys.Account, s keys.State, retired string) error {
	switch done, err := p.doneOwner(ctx, in, files, acct, s); {
	case err != nil:
		return err
	case done:
		return nil
	}
	// The terminal's state is judged before the app's, which refuses it ([keys.State.CheckAppRecoverable]).
	terminal := s.IsTerminalRecovery(acct, files.recovery.Pub)
	var resumed bool
	var err error
	if terminal {
		err = p.checkTerminalTakeover(ctx, in.Paths, s)
	} else {
		resumed, err = s.CheckAppRecoverable(acct, files.recovery.Pub)
	}
	if err != nil {
		return err
	}
	if err := forgetStaleRecord(p.Admin.Err, in.Paths, &s); err != nil {
		return err
	}
	if err := machine.SetState(in.Paths.Mode, machine.Owner, machine.Started); err != nil {
		return err
	}
	own, err := p.Admin.PinAppRecoveryKeys(ctx, in.Paths.Owner, in.Owner, files.pub, s, resumed, p.labelWaited(ctx, in.Paths, s))
	if err != nil {
		return err
	}
	run := newAppRecoverRun(in, files, acct, own)
	run.retired = retired
	err = p.openAppRecoveryKey(ctx, in, files, &run)
	if err == nil && terminal {
		err = p.takeOverTerminal(ctx, run, s)
	}
	if err == nil {
		err = p.recoverAppOn(ctx, run, resumed || terminal)
	}
	return declared(own.Admin, err)
}

func newAppRecoverRun(in machine.SetupInput, files appRecoverFiles, acct keys.Account, own keys.AppRecoveryKeys) appRecoverRun {
	return appRecoverRun{paths: in.Paths, acct: acct, own: own, backup: files.recovery.Pub, answer: *in.RecoverApp}
}

func (p Publisher) openAppRecoveryKey(ctx context.Context, in machine.SetupInput, files appRecoverFiles, run *appRecoverRun) error {
	key, err := p.Admin.AppRecoveryKey(ctx, in.RecoverKey, files.recovery)
	if err != nil {
		return err
	}
	tokens, err := p.Admin.AppRecoveryTokens(ctx, key)
	if err != nil {
		return err
	}
	run.key, run.tokens = key, tokens
	return nil
}

// recoverAppOn is steps 4 to 8 of a run. A resumed run goes on at step 6, and any other takes steps 4 and 5 first.
func (p Publisher) recoverAppOn(ctx context.Context, run appRecoverRun, resumed bool) error {
	if !resumed {
		if err := p.recoverAppState(ctx, run); err != nil {
			return err
		}
	}
	choice, err := p.chooseAppLost(ctx, run, run.answer.Lost)
	if err != nil {
		return err
	}
	s, err := keys.Load(run.paths.Owner)
	if err != nil {
		return err
	}
	dev, err := p.appDevice(ctx, s)
	if err != nil {
		return err
	}
	return p.recoverEngine(ctx, run, appFront{dev: dev, out: p.Admin.Out, app: run.own.Admin, acct: run.acct, answer: run.answer}, choice)
}

// recoverEngine is step 8 of a run, for both forms of the recovery, taken in passes that each follow the head and take the step
// of its phase. A step that sent a publish ends its pass with [publishSent], and every other step ends the run. A pass whose
// phase is not later than the last pass's ends the run, so a run takes at most 8 passes.
func (p Publisher) recoverEngine(ctx context.Context, run appRecoverRun, front recoveryFront, c appChoice) error {
	var sent resends
	passes := passBound{last: -1}
	for {
		err := p.enginePass(ctx, run, front, c, &sent, &passes)
		var again *publishSent
		if !errors.As(err, &again) {
			return err
		}
		passes.stop = again.stop
		if c, err = p.chooseAppLost(ctx, run, nil); err != nil {
			return err
		}
	}
}

// errRecoverNoFurther is the stop of a pass that a send in this run left no further on, so that the run never builds and
// signs that publish's place again.
var errRecoverNoFurther = errors.New("a publish that this run sent left the recovery no further on, so nothing more was signed and the recovery is not finished. Running the same command again goes on from the head")

// publishSent is the end of a step that sent a publish, which [Publisher.recoverEngine] follows the head again from, so it never
// ends a run. stop is what a later pass that is no further on ends the run with: the send's own answer when it got no verdict,
// and [errRecoverNoFurther] otherwise.
type publishSent struct{ stop error }

func (e *publishSent) Error() string { return "a publish was sent, and the run follows the head again" }

type passBound struct {
	last recoveryPhase
	stop error
}

func (b *passBound) next(phase recoveryPhase) error {
	if phase <= b.last {
		return b.stop
	}
	b.last = phase
	return nil
}

// enginePass is 1 pass of [Publisher.recoverEngine]. Every step reads and changes the 1 state that the pass loaded, so that
// none reads a copy that the step before it left stale.
func (p Publisher) enginePass(ctx context.Context, run appRecoverRun, front recoveryFront, c appChoice, sent *resends, passes *passBound) error {
	s, err := keys.Load(run.paths.Owner)
	if err != nil {
		return err
	}
	c, view, err := p.afterFollow(ctx, run, c, &s, front.device(), sent)
	if err != nil {
		return err
	}
	backup, err := adminKeyOf(c.head.Doc(), run.backup)
	if err != nil {
		return err
	}
	phase, err := phaseOf(ctx, s, run.own.Admin, backup.Key, view)
	if err != nil {
		return err
	}
	if err := passes.next(phase); err != nil {
		return err
	}
	switch phase {
	case phaseChoose:
		// A Done mark with no choice reaches this phase only at a head that lacks this device's keys ([headHoldsRecovery]), and
		// [appLost] never records a choice over that mark, so the wait would repeat for ever.
		if s.Recovery != nil && s.Recovery.Done {
			return errRecoveryDoneThenRemoved
		}
		return p.waitForLostDevice(run, s, c.head.Doc(), lostCandidates(c.head.Doc(), backup.Key, s.ReadKey))
	case phaseChosen, phaseDropsBuilt, phaseDropsSigned:
		return p.appDrops(ctx, run, c, &s, run.answer, sent)
	case phaseDropsLanded, phaseRecoverySigned:
		// afterFollow resends or stops on a recorded recovery publish that the chain lacks, so phaseRecoverySigned reaches here
		// only if that changes, and recoverPublish then signs nothing more.
		return p.recoverPublish(ctx, run, c, &s, front.device(), sent)
	case phaseRecoveryLanded, phaseDone:
		// A Done mark has no choice of methods to finish, and a recovery marked done by a build before the drops of methods must
		// not be asked again, so only a recovery that is not marked done drops them first.
		if phase == phaseRecoveryLanded {
			if err := p.landedMethodDrops(ctx, run, front, &s); err != nil {
				return err
			}
		}
		report, err := p.closeRecovery(ctx, run, c, &s)
		if err != nil {
			return err
		}
		return front.done(report)
	}
	return fmt.Errorf("the recovery is in phase %d, which this Tilism Access does not take", phase)
}

func (p Publisher) landedMethodDrops(ctx context.Context, run appRecoverRun, front recoveryFront, s *keys.State) error {
	d, err := p.appMethodDrops(run, *s, front)
	if err != nil {
		return err
	}
	return p.dropMethods(ctx, d, s)
}

type appFront struct {
	dev    deviceSigner
	out    io.Writer
	app    keys.Key
	acct   keys.Account
	answer machine.RecoverAppFlags
}

func (appFront) confirmDrops(context.Context, recoverAppDrops) (dropsAnswer, error) {
	return dropsWait, errAppRecoverNotBuilt
}

func (f appFront) device() deviceSigner { return f.dev }

// done prints the document of exit 0. It has no key for EachAlone, because this form never signs the pair each on its
// own.
func (f appFront) done(report recoveryDone) error {
	return writeRecoverAppDoc(f.out, doneDocOf(f.app, f.acct, report))
}

// appChoice is what steps 6 and 7 hand to step 8. It holds no lost key when the head holds none of the chosen ones, which is when
// the drops of an earlier run landed.
type appChoice struct {
	head    policydoc.Parsed
	v       sigdoc.Verifier
	lost    []policydoc.AdminKey
	history recovery.History
}

// appRecoverRun is what the steps of 1 run of the app's recovery share. tokens are the read tokens that the recovery key signs,
// because no policy holds this device's read key until step 8 publishes it.
type appRecoverRun struct {
	paths   localstate.Paths
	acct    keys.Account
	own     keys.AppRecoveryKeys
	key     keys.Key
	backup  ssh.PublicKey
	tokens  *keys.ReadKey
	answer  machine.RecoverAppFlags
	retired string
}

// doneOwner reports false while the owner mode is not done. A done owner that is this recovery, done, prints the document of exit
// 0 again and reports true, and any other is [machine.ErrOwnerDone]. Either way it asks no passphrase, runs no helper, signs
// nothing and calls no service.
func (p Publisher) doneOwner(ctx context.Context, in machine.SetupInput, files appRecoverFiles, acct keys.Account, s keys.State) (bool, error) {
	stored, err := machine.Read(in.Paths.Mode)
	if err != nil || stored[machine.Owner] != machine.Done {
		return false, err
	}
	resumed, err := s.CheckAppRecoverable(acct, files.recovery.Pub)
	if err != nil || !resumed {
		return false, machine.ErrOwnerDone
	}
	app, ok := s.AppKey(in.Owner.Label, files.pub)
	if !ok {
		return false, machine.ErrOwnerDone
	}
	head, err := p.StateHead(ctx, in.Paths, s)
	if err != nil {
		return false, err
	}
	if recovery, err := adminKeyOf(head.Doc(), files.recovery.Pub); err != nil || recovery.Kind != policydoc.KindRecovery || !appRecoveryDone(s, app, head.Doc()) {
		return false, machine.ErrOwnerDone
	}
	return true, writeRecoverAppDoc(p.Admin.Out, doneDocOf(app, acct, doneReportOf(in.Paths.Owner, s)))
}

// appRecoveryDone reports whether the recovery is done at head: head holds app under its label with the read key of s, and no
// key of a lost device, admin key or read key alike, and the recovery record holds no recovery publish.
func appRecoveryDone(s keys.State, app keys.Key, head policydoc.Doc) bool {
	if s.Recovery != nil && s.Recovery.Publish != nil {
		return false
	}
	return headHoldsRecovery(s, app, head)
}

// headHoldsRecovery is [appRecoveryDone]'s test of the head alone, whatever the record holds. It is the test of a recovery
// publish that landed before the record lets go of it.
func headHoldsRecovery(s keys.State, app keys.Key, head policydoc.Doc) bool {
	holdsApp, holdsRead := false, false
	for _, k := range head.AdminKeys.All() {
		holdsApp = holdsApp || (k.Label == app.Label && names.SameKey(k.Key, app.Pub))
	}
	for _, r := range head.ReadKeys.All() {
		holdsRead = holdsRead || (r.Device == app.Label && names.SameKey(r.Key, s.ReadKey))
	}
	return holdsApp && holdsRead && !holdsLostKey(head, s)
}

// appRecoverDocOf reads `posted` from s for every document, because it is true whenever the state keeps an ID of the drops'
// records, at any wait.
func appRecoverDocOf(app keys.Key, acct keys.Account, s keys.State) recoverAppDoc {
	return recoverAppDoc{
		Key:     appKeyDocOf(app),
		Account: keys.AccountDoc(acct),
		Posted:  s.RecoveryPosted(),
	}
}

// recoverAppState is steps 4 and 5 of a run that finds no state. A refusal at step 4 writes nothing more, and a `label` wait
// keeps the follower's record, from which a rerun with another --label goes on.
func (p Publisher) recoverAppState(ctx context.Context, run appRecoverRun) error {
	head, err := p.walkAppHead(ctx, run)
	if err != nil {
		return err
	}
	if err := p.holdAppHead(head.Doc(), run, keys.State{}); err != nil {
		return err
	}
	return p.writeAppState(run, head)
}

// walkAppHead follows the account from the key list that the recovery key signed to the head, refusing a key list of another
// tenant than the account's, and returns that head, verified, before any check of this form's.
func (p Publisher) walkAppHead(ctx context.Context, run appRecoverRun) (policydoc.Parsed, error) {
	service, err := run.acct.Service()
	if err != nil {
		return policydoc.Parsed{}, fmt.Errorf("the account to recover: %w", err)
	}
	return p.walkFromBackup(ctx, run.paths, service, run.acct.Tenant, run.tokens, run.backup)
}

// chooseAppLost follows the head again at step 6, because the head can change between runs while a run waits for the owner's choice. The choice is
// saved with the state after step 7's pins, before step 8, which is the first to revoke anything.
func (p Publisher) chooseAppLost(ctx context.Context, run appRecoverRun, named []string) (appChoice, error) {
	s, err := keys.Load(run.paths.Owner)
	if err != nil {
		return appChoice{}, err
	}
	head, v, err := p.followAppHead(ctx, run, &s)
	if err != nil {
		return appChoice{}, err
	}
	backup, err := adminKeyOf(head.Doc(), run.backup)
	if err != nil {
		return appChoice{}, err
	}
	lost, waiting, err := appLost(head.Doc(), backup.Key, s, named)
	switch {
	case err != nil:
		return appChoice{}, err
	case waiting != nil:
		return appChoice{}, p.waitForLostDevice(run, s, head.Doc(), waiting)
	}
	for _, k := range lost {
		if err := s.RecordLost(k); err != nil {
			return appChoice{}, err
		}
	}
	service, err := s.Service()
	if err != nil {
		return appChoice{}, err
	}
	distrust, history, err := p.distrustedKeys(ctx, run.paths, service, s, run.tokens, head, run.backup, lost)
	if err != nil {
		return appChoice{}, err
	}
	quiet := p
	quiet.Admin.Out = io.Discard
	pins := pinCall{paths: run.paths, service: service, s: &s, read: run.tokens.Read, head: head, verifier: v, distrust: distrust}
	if err := quiet.pinHeadHosts(ctx, pins); err != nil {
		return appChoice{}, err
	}
	if err := keys.Saved(p.Admin.Err, keys.Save(run.paths.Owner, s)); err != nil {
		return appChoice{}, err
	}
	return appChoice{head: head, v: v, lost: lost, history: history}, nil
}

// followAppHead follows the head from s and holds it to the 2 checks of step 4 before the recovery key signs anything for it. A
// head whose service refuses the recovery key's token is [errBackupRefused].
func (p Publisher) followAppHead(ctx context.Context, run appRecoverRun, s *keys.State) (policydoc.Parsed, sigdoc.Verifier, error) {
	service, err := s.Service()
	if err != nil {
		return policydoc.Parsed{}, nil, err
	}
	head, v, _, err := p.followHead(ctx, run.paths, service, s, run.tokens.Read)
	switch {
	case coordinator.Unauthenticated(err):
		return policydoc.Parsed{}, nil, fmt.Errorf("%w: %w", errBackupRefused, err)
	case err != nil:
		return policydoc.Parsed{}, nil, err
	}
	if err := p.holdAppHead(head.Doc(), run, *s); err != nil {
		return policydoc.Parsed{}, nil, err
	}
	return head, v, nil
}

// holdAppHead holds doc to [holdHead]'s 2 checks for the run's admin key. A refusal is returned as it is, and the `label` wait
// prints its document and is [machine.ErrSetupWaiting].
func (p Publisher) holdAppHead(doc policydoc.Doc, run appRecoverRun, s keys.State) error {
	taken, err := holdHead(doc, run.own.Admin)
	if err != nil || taken == nil {
		return err
	}
	wait := appRecoverDocOf(run.own.Admin, run.acct, s)
	wait.LabelsTaken, wait.WaitingFor = taken, []string{appRecoverWaitLabel}
	if err := writeRecoverAppDoc(p.Admin.Out, wait); err != nil {
		return err
	}
	return machine.ErrSetupWaiting
}

// labelWaited reports whether [holdHead] gives the `label` wait for app at the head that s holds, so the wait and its answer
// are 1 rule. The head is read without the network.
func (p Publisher) labelWaited(ctx context.Context, paths localstate.Paths, s keys.State) keys.LabelWaited {
	return func(app keys.Key) (bool, error) {
		head, err := p.StateHead(ctx, paths, s)
		if err != nil {
			return false, err
		}
		taken, err := holdHead(head.Doc(), app)
		return err == nil && taken != nil, nil
	}
}

// appLost returns the lost admin keys of step 6, or the candidates of the `lost-device` wait. While s records a choice, named is
// taken only when it names the recorded devices or is empty, so no run changes the choice; otherwise each label of named must be
// a candidate's, or the run is [errAppRecoverNotCandidate].
func appLost(doc policydoc.Doc, recovery string, s keys.State, named []string) (lost, waiting []policydoc.AdminKey, err error) {
	if s.Recovery != nil && s.Recovery.Done && !s.ChoiceRecorded() {
		return nil, nil, nil
	}
	if len(s.RecoveryLost) > 0 {
		if len(named) > 0 && !namesRecordedLost(doc, s, named) {
			return nil, nil, errAppRecoverNotRecorded
		}
		return recordedLost(doc, s), nil, nil
	}
	candidates := lostCandidates(doc, recovery, s.ReadKey)
	if len(named) == 0 {
		return nil, candidates, nil
	}
	for _, label := range named {
		k, ok := candidateLabelled(candidates, label)
		if !ok {
			return nil, nil, staleChoice{errAppRecoverNotCandidate, doc, candidates, s.ReadKey}
		}
		lost = append(lost, k)
	}
	return lost, nil, nil
}

func candidateLabelled(candidates []policydoc.AdminKey, label string) (policydoc.AdminKey, bool) {
	for _, k := range candidates {
		if k.Label == label {
			return k, true
		}
	}
	return policydoc.AdminKey{}, false
}

// namesRecordedLost reports whether named names the devices that s records as lost, matching each admin key of doc by its key or
// by its label. A label that doc gives no admin key is not held against named, because it is a lost device whose drop landed
// after the choice was recorded.
func namesRecordedLost(doc policydoc.Doc, s keys.State, named []string) bool {
	for _, k := range doc.AdminKeys.All() {
		recorded := s.IsRecoveryLost(k.Key) || slices.Contains(s.RecoveryLostDevices, k.Label)
		if slices.Contains(named, k.Label) != recorded {
			return false
		}
	}
	return true
}

func (p Publisher) waitForLostDevice(run appRecoverRun, s keys.State, head policydoc.Doc, candidates []policydoc.AdminKey) error {
	wait := appRecoverDocOf(run.own.Admin, run.acct, s)
	docs, err := candidateDocsOf(head, candidates, s.ReadKey)
	if err != nil {
		return err
	}
	wait.Candidates, wait.WaitingFor = docs, []string{appRecoverWaitLostDevice}
	if err := writeRecoverAppDoc(p.Admin.Out, wait); err != nil {
		return err
	}
	return machine.ErrSetupWaiting
}

// holdHead is the 2 checks that every head of the app's recovery passes before the recovery key signs anything for it. A head
// whose admin_threshold is above 1 is [errAppRecoverThreshold], and a head that gives app's label to another admin key is the
// `label` wait. A head that gives the label to app's key is no conflict, because that is a publish of this recovery that landed.
func holdHead(doc policydoc.Doc, app keys.Key) (taken []string, err error) {
	if doc.AdminThreshold > 1 {
		return nil, thresholdStop{errAppRecoverThreshold, doc.AdminThreshold}
	}
	var labels []string
	conflict := false
	for _, k := range doc.AdminKeys.All() {
		labels = append(labels, k.Label)
		conflict = conflict || (k.Label == app.Label && !names.SameKey(k.Key, app.Pub))
	}
	if conflict {
		return labels, nil
	}
	return nil, nil
}

// writeAppState writes the device's state at head after the follower's record that step 4 wrote, in the order that a rerun
// repairs ([Publisher.saveRecovered]). No file of the recovery key is copied ([keys.RecoveredAppState]), so every run signs from
// FILE.
func (p Publisher) writeAppState(run appRecoverRun, head policydoc.Parsed) error {
	admin, err := adminKeyOf(head.Doc(), run.backup)
	if err != nil {
		return err
	}
	file, err := renderHeadPolicy(head)
	if err != nil {
		return err
	}
	s, err := keys.RecoveredAppState(run.own, run.key, admin, run.acct)
	if err != nil {
		return err
	}
	s.RetiredDir = run.retired
	return p.saveRecovered(run.paths, head, file, s)
}
