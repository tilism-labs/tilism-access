package publish

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tlmaccess/internal/client/enrol"
	"github.com/tilism-labs/tlmaccess/internal/client/hosts"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/policy"
	"github.com/tilism-labs/tlmaccess/internal/enroltest"
	"github.com/tilism-labs/tlmaccess/internal/hostanswer"
	"github.com/tilism-labs/tlmaccess/pkg/bundle"
	"github.com/tilism-labs/tlmaccess/pkg/hostreport"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
)

const (
	// rollbackMarker is in the command that rolls the host back and in no other command that the host is asked to run.
	rollbackMarker   = "tlmaccess-apply rollback"
	rolledBackAnswer = `{"rolled_back":true,"v":1}` + "\n"
	pendingAnswer    = `{"pending":true,"rolled_back":false,"v":1}` + "\n"
	caCheckMarker    = "tlmaccess-ca --installed"
	removeDB1        = "deploy@db1.test"
)

func newRemoveWorld(t *testing.T, delegate bool) *addWorld {
	t.Helper()
	a := newAddWorld(t)
	if delegate {
		a.answerWithDelegateKey(t, listedIssuer)
	}
	a.vouch(t)
	if err := a.addNamed(t); err != nil {
		t.Fatalf("host add: %v\n%s", err, a.out)
	}
	store := a.hostStore(t)
	store["db1"] = hosts.Host{Key: keyLineOf(t), ReportKey: p384LineOf(t), Pin: hosts.PinKnownHosts, EnrolledAt: 1}
	a.saveStore(t, store)
	a.co.keyHost(t, "db1")
	file, err := policy.AddHost(a.policyBytes(t), "db1", removeDB1)
	if err != nil {
		t.Fatal(err)
	}
	for _, server := range []string{"web1", "db1"} {
		if file, err = policy.AddOwnerGrant(file, "deploy", server); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := a.publishFile(t, string(file)); err != nil {
		t.Fatalf("the publish that adds db1: %v\n%s", err, a.out)
	}
	a.admin.In = strings.NewReader("y\n")
	a.out.Reset()
	return a
}

func (a *addWorld) remove(t *testing.T, force bool) error {
	t.Helper()
	return a.publisher().RemoveHost(t.Context(), HostRemove{Name: "web1", Force: force, Environ: os.Environ()})
}

func (a *addWorld) markRolledBack(t *testing.T) {
	t.Helper()
	store := a.hostStore(t)
	record := store["web1"]
	record.RolledBack = true
	store["web1"] = record
	a.saveStore(t, store)
}

func (a *addWorld) rollbacks() int {
	n := 0
	for _, c := range a.host.Seen() {
		if strings.Contains(c.Command, rollbackMarker) {
			n++
		}
	}
	return n
}

func (a *addWorld) servedDanger(t *testing.T) string {
	t.Helper()
	a.co.mu.Lock()
	chain := a.co.chains["web1"]
	a.co.mu.Unlock()
	if len(chain) == 0 {
		t.Fatal("the coordination service holds no grants document for web1")
	}
	draft, err := bundle.ParseDraft(bundle.KindGrants, chain[len(chain)-1].GetObject())
	if err != nil {
		t.Fatal(err)
	}
	g, _ := draft.DraftGrants()
	return fmt.Sprintf("danger: web1 was not rolled back, so it keeps applying version %d of its access rules, and no revocation reaches it, until %s.", g.Version, time.Unix(g.Expires, 0).UTC().Format(time.RFC3339))
}

const (
	outcomeUntouched = iota
	outcomeRemoved
	outcomeRecordGone
	outcomeKept
)

func TestHostRemove(t *testing.T) {
	t.Parallel()
	waits := func(t *testing.T, a *addWorld, _ *bool) {
		a.phonePublishes(t, func(d *policydoc.Doc) { d.AdminThreshold = 2 })
		a.admin.In = strings.NewReader("y\n")
	}
	removeOnce := func(t *testing.T, a *addWorld) hosts.Hosts {
		store := a.hostStore(t)
		if err := a.remove(t, false); err != nil {
			t.Fatalf("the first removal: %v\n%s", err, a.out)
		}
		a.admin.In = strings.NewReader("y\n")
		a.out.Reset()
		return store
	}
	tests := []struct {
		name      string
		delegate  bool
		in        string
		reply     enroltest.Reply
		prepare   func(t *testing.T, a *addWorld, force *bool)
		run       func(t *testing.T, a *addWorld) error
		wantErr   error
		look      bool
		failText  string
		notFail   []string
		wantOut   []string
		notOut    []string
		danger    bool
		rollbacks int
		outcome   int
		marked    bool
		caChecks  int
		caDropped bool
	}{
		{name: "a reachable host is rolled back, published without, and its record dropped", delegate: true, rollbacks: 1, outcome: outcomeRemoved,
			reply:   enroltest.Reply{Text: rolledBackAnswer, Stderr: hostanswer.DangerNote + hostanswer.RolledBackDanger + "\n"},
			wantOut: []string{"web1 confirmed its rollback", "web1 is out of the policy, and serves its own sshd configuration", "sudo sh uninstall.sh", "Its last host certificate lapses at", "Tilism Access can't add web1 again yet", "Run tlmaccess login to rewrite your ssh config without web1"},
			notOut:  []string{"web1 said"}},
		{name: "a confirmed rollback beside a danger note shows the note and publishes", rollbacks: 1, outcome: outcomeRemoved,
			reply:   enroltest.Reply{Text: rolledBackAnswer, Stderr: "Welcome to web1\n" + hostanswer.DangerNote + "the drop-ins may still be there\n"},
			wantOut: []string{"web1 confirmed its rollback", `  web1 said "tlmaccess-apply: danger: the drop-ins may still be there"`, "web1 is out of the policy"},
			notOut:  []string{"Welcome to web1"}},
		{name: "a file that already lacks web1 while the head lists it publishes", rollbacks: 1, outcome: outcomeRemoved,
			prepare: func(t *testing.T, a *addWorld, _ *bool) {
				a.writePolicy(t, "hosts:\n  db1: {target: "+removeDB1+"}\nroutine_sync_hours: 24\ngrants:\n  - {who: owner, as: deploy, on: db1}\n")
			}},
		{name: "a head without web1 and a leftover record drops the record and publishes nothing", outcome: outcomeRecordGone,
			wantOut: []string{"web1 is out of the policy, and its record is dropped from this device", "did not see whether it was rolled back", "Tilism Access can't add web1 again yet"},
			notOut:  []string{"serves its own sshd configuration", "uninstall.sh"},
			prepare: func(t *testing.T, a *addWorld, _ *bool) { a.saveStore(t, removeOnce(t, a)) }},
		{name: "a head without web1 and a leftover record that is marked rolled back says that the host confirmed", outcome: outcomeRecordGone,
			wantOut: []string{"An earlier run published without it, after web1 confirmed its rollback: it serves its own sshd configuration"},
			notOut:  []string{"did not see whether it was rolled back"},
			prepare: func(t *testing.T, a *addWorld, _ *bool) {
				store := removeOnce(t, a)
				record := store["web1"]
				record.RolledBack = true
				store["web1"] = record
				a.saveStore(t, store)
			}},
		{name: "a head without web1 and a record of web1, left by a host add whose pair waits, is refused with hosts.json as it was", outcome: outcomeUntouched, failText: "a signed policy waits",
			prepare: func(t *testing.T, a *addWorld, _ *bool) {
				removeOnce(t, a)
				a.co.downPublish.Store(true)
				if err := a.add(t, a.args(t)); !errors.Is(err, ErrPairWaits) {
					t.Fatalf("the host add that re-adds web1 = %v, want %v", err, ErrPairWaits)
				}
				a.co.downPublish.Store(false)
				a.admin.In = strings.NewReader("y\n")
				if !a.hasRecord(t, "web1") || a.headHas("web1") {
					t.Fatal("the world lacks a record of web1 beside a head without it")
				}
			}},
		{name: "a head without web1 and no record says so and changes nothing", outcome: outcomeUntouched, wantOut: []string{"web1 is not in the policy, and nothing was changed"},
			prepare: func(t *testing.T, a *addWorld, _ *bool) { removeOnce(t, a) }},
		{name: "a forced removal that the person confirms shows the danger line and publishes without a rollback", outcome: outcomeRemoved, danger: true,
			prepare: func(_ *testing.T, _ *addWorld, force *bool) { *force = true },
			wantOut: []string{"web1 is not rolled back, because of --force", "and was not rolled back, so it still serves Tilism Access's sshd configuration"}},
		// A helper that batches asks in its own window, so the person is asked at the terminal only when it has no batch.
		{name: "a forced removal that the person declines shows the danger line and changes nothing", in: "n\n", outcome: outcomeUntouched, danger: true, failText: "not confirmed",
			prepare: func(t *testing.T, a *addWorld, force *bool) {
				a.helper.withoutBatches(t)
				*force = true
			}},
		{name: "a rollback that is pending publishes nothing", reply: enroltest.Reply{Text: pendingAnswer, Status: 1}, wantErr: enrol.ErrRollbackPending, rollbacks: 1, outcome: outcomeUntouched,
			failText: "tlmaccess local status on web1"},
		{name: "a host whose sudo needs a password publishes nothing", reply: enroltest.Reply{Stderr: "sudo: a password is required\n", Status: 1}, wantErr: enrol.ErrNotRolledBack, rollbacks: 1,
			outcome: outcomeUntouched, failText: `"sudo: a password is required"`},
		{name: "a record with another key than the host presents, which ssh refuses before any command", wantErr: enrol.ErrNotRolledBack, outcome: outcomeUntouched, failText: "host remove web1 --force",
			prepare: func(t *testing.T, a *addWorld, _ *bool) {
				store := a.hostStore(t)
				record := store["web1"]
				record.Key = keyLineOf(t)
				store["web1"] = record
				a.saveStore(t, store)
			}},
		{name: "a policy.yaml that lacks web1, published by tlmaccess publish, which drops a host that did not confirm", wantErr: ErrDropsHost, outcome: outcomeUntouched, failText: "tlmaccess host remove web1",
			prepare: func(t *testing.T, a *addWorld, _ *bool) { a.writePolicy(t, "hosts: {}\n") },
			run:     func(t *testing.T, a *addWorld) error { return a.publisher().Publish(t.Context()) }},
		{name: "the same file through the publish of agent revoke", wantErr: ErrDropsHost, outcome: outcomeUntouched, failText: "tlmaccess host remove web1",
			prepare: func(t *testing.T, a *addWorld, _ *bool) {
				a.writePolicy(t, "hosts: {}\nroles:\n  deploy: {account: deploy}\nagents:\n  bot: {key: "+keyLineOf(t)+"}\n")
			},
			run: func(t *testing.T, a *addWorld) error {
				return a.publisher().dropAgentAndPublish(t.Context(), a.paths, "bot")
			}},
		{name: "host remove web1 with a file that also lacks db1, which names db1", wantErr: ErrDropsHost, rollbacks: 1, outcome: outcomeUntouched, marked: true, failText: "db1",
			prepare: func(t *testing.T, a *addWorld, _ *bool) {
				a.writePolicy(t, "hosts:\n  web1: {target: "+addTarget+"}\n")
			}},
		{name: "a delegation of another that lists web1 in its scope, which is refused before ssh", outcome: outcomeUntouched, failText: `the delegation "ci" lists it in scope.hosts`,
			prepare: func(t *testing.T, a *addWorld, _ *bool) {
				a.writePolicy(t, "hosts:\n  web1: {target: "+addTarget+"}\n  db1: {target: "+removeDB1+"}\nroutine_sync_hours: 24\ndelegations:\n"+ownersDelegation("ci", lineOf(p256Signer(t).PublicKey()), "", ""))
			}},
		{name: "a signed policy that waits in pending-publish.json, which is refused before ssh", outcome: outcomeUntouched, failText: "a signed policy waits",
			prepare: func(t *testing.T, a *addWorld, _ *bool) {
				a.co.downPublish.Store(true)
				a.writePolicy(t, string(a.policyBytes(t))+"break_glass: ["+emergencyKey(t)+"]\n")
				if err := a.publisher().Publish(t.Context()); err == nil {
					t.Fatal("the publish went out against a coordinator that refuses to take a policy")
				}
				a.co.downPublish.Store(false)
				a.admin.In = strings.NewReader("y\n")
			}},
		{name: "the CA's server whose CA still runs, which is refused before its rollback and names the command that takes the CA off", caChecks: 1,
			outcome: outcomeUntouched, failText: "web1 runs your routine CA", prepare: caServer(enroltest.Reply{})},
		{name: "the same server with --force, which is refused alike", caChecks: 1, outcome: outcomeUntouched, failText: "Run tlmaccess ca uninstall web1 first",
			prepare: caServer(enroltest.Reply{}, withForce)},
		{name: "the CA's server that answers no CA, which is rolled back and removed with the CA host while the routine CA stays", caChecks: 1, rollbacks: 1,
			outcome: outcomeRemoved, caDropped: true, prepare: caServer(enroltest.Reply{Status: 3}),
			wantOut: []string{"web1 answered that it runs no routine CA", "until tlmaccess ca host on another server moves the CA"}},
		{name: "the CA's server whose check fails on the server, which is refused", caChecks: 1, outcome: outcomeUntouched, failText: "whether the CA still runs there could not be read",
			prepare: caServer(enroltest.Reply{Status: 1, Stderr: "the server says so\n"})},
		{name: "a forced removal of the CA's server with no record of it, whose check can't reach it, which is refused", outcome: outcomeUntouched,
			failText: "Run tlmaccess ca host on another server first", notFail: []string{"again once"},
			prepare: caServer(enroltest.Reply{Status: 3}, withForce, func(t *testing.T, a *addWorld, _ *bool) {
				store := a.hostStore(t)
				delete(store, "web1")
				a.saveStore(t, store)
			})},
		{name: "the CA's server whose record is marked rolled back, which runs no check and is removed", outcome: outcomeRemoved, caDropped: true,
			prepare: caServer(enroltest.Reply{}, func(t *testing.T, a *addWorld, _ *bool) { a.markRolledBack(t) })},
		{name: "the CA's server whose removal pair could not be sent, which tlmaccess publish sends without the CA host", caChecks: 1, rollbacks: 1,
			outcome: outcomeRemoved, caDropped: true, wantOut: []string{"Your policy names no server for your routine CA"},
			prepare: caServer(enroltest.Reply{Status: 3}, func(_ *testing.T, a *addWorld, _ *bool) { a.co.downPublish.Store(true) }),
			run: func(t *testing.T, a *addWorld) error {
				if err := a.remove(t, false); !errors.Is(err, ErrPairWaits) {
					t.Fatalf("the removal whose pair could not be sent = %v, want %v\n%s", err, ErrPairWaits, a.out)
				}
				a.co.downPublish.Store(false)
				if err := a.publisher().Publish(t.Context()); err != nil {
					return err
				}
				return a.remove(t, false)
			}},
		{name: "a device with no record of web1 and no --force, which has no pin to reach it with", outcome: outcomeUntouched, failText: "holds no pin for web1",
			prepare: func(t *testing.T, a *addWorld, _ *bool) {
				store := a.hostStore(t)
				delete(store, "web1")
				a.saveStore(t, store)
			}},
		// The document that a `tlmaccess status` kept for a host with no record would otherwise stand as the floor of a host added
		// again under the same name.
		{name: "a forced removal on a device with no record of web1 that keeps its key document drops the document too", outcome: outcomeRemoved,
			prepare: func(t *testing.T, a *addWorld, force *bool) {
				store := a.hostStore(t)
				delete(store, "web1")
				a.saveStore(t, store)
				a.co.mu.Lock()
				served := a.co.hostKeys["web1"]
				a.co.mu.Unlock()
				if err := a.keepsKeyDocBeside(served); err != nil {
					t.Fatal(err)
				}
				*force = true
			}},
		{name: "a run with no terminal, which is refused before ssh", wantErr: ErrNeedsTerminal, outcome: outcomeUntouched,
			prepare: func(_ *testing.T, a *addWorld, _ *bool) { a.admin.Terminal = false }},
		{name: "a publish that keeps a change that waits for another admin key, which keeps the record", wantErr: ErrChangeWaits, rollbacks: 1, outcome: outcomeKept, marked: true, prepare: waits,
			failText: "The record of web1 stays on this device"},
		{name: "another command's lock met when the rollback is recorded is a look and never a busy lock, since 75 says that nothing was done", look: true, rollbacks: 1,
			outcome: outcomeUntouched, failText: "recording that met another tlmaccess command's lock. Run it again when that command ends: tlmaccess host remove web1 --force",
			prepare: func(t *testing.T, a *addWorld, _ *bool) {
				a.host.OnCommand(func(command string) {
					if !strings.Contains(command, rollbackMarker) {
						return
					}
					holdModeLock(t, a)
				})
			}},
		{name: "another command's lock that ends while the rollback is recorded is waited for, so the record is marked and the removal goes on", rollbacks: 1, outcome: outcomeRemoved,
			wantOut: []string{"web1 confirmed its rollback: it serves its own sshd configuration now", "web1 is out of the policy"},
			prepare: func(t *testing.T, a *addWorld, _ *bool) {
				a.host.OnCommand(func(command string) {
					if strings.Contains(command, rollbackMarker) {
						holdModeLockFor(t, a, 300*time.Millisecond)
					}
				})
			}},
		{name: "another command's lock met by the publish of a rerun that finds the record marked is a look", look: true, outcome: outcomeUntouched,
			failText: "the publish that follows met another tlmaccess command's lock. Run it again when that command ends: tlmaccess host remove web1.",
			prepare: func(t *testing.T, a *addWorld, _ *bool) {
				a.markRolledBack(t)
				holdModeLock(t, a)
			}},
		{name: "a record that is marked rolled back runs no ssh and publishes", outcome: outcomeRemoved, wantOut: []string{"web1 confirmed its rollback in an earlier run, so no ssh runs now", "serves its own sshd configuration"},
			notOut:  []string{"Rolling web1 back"},
			prepare: func(t *testing.T, a *addWorld, _ *bool) { a.markRolledBack(t) }},
		{name: "--force on a record that is marked rolled back publishes as a rolled-back host and shows no danger line", outcome: outcomeRemoved, wantOut: []string{"serves its own sshd configuration"},
			notOut: []string{"because of --force", "was not rolled back"},
			prepare: func(t *testing.T, a *addWorld, force *bool) {
				a.markRolledBack(t)
				*force = true
			}},
		{name: "another command's lock met when the record is dropped is a look, which keeps the record", look: true,
			outcome: outcomeUntouched, failText: "dropping the record met another tlmaccess command's lock. Run it again when that command ends: tlmaccess host remove web1.",
			prepare: func(t *testing.T, a *addWorld, _ *bool) {
				a.saveStore(t, removeOnce(t, a))
				holdModeLock(t, a)
			}},
		{name: "a publish that signs a pair that could not be sent, which keeps the record", wantErr: ErrPairWaits, rollbacks: 1, outcome: outcomeKept, marked: true, failText: "host remove web1 again",
			prepare: func(_ *testing.T, a *addWorld, _ *bool) { a.co.downPublish.Store(true) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := newRemoveWorld(t, tc.delegate)
			a.host.ScriptContaining(rollbackMarker, cmpReply(tc.reply))
			a.setState(t, func(s *keys.State) { s.MarkNotNewer("web1") })
			force := false
			if tc.prepare != nil {
				tc.prepare(t, a, &force)
			}
			if tc.in != "" {
				a.admin.In = strings.NewReader(tc.in)
			}
			run := tc.run
			if run == nil {
				run = func(t *testing.T, a *addWorld) error { return a.remove(t, force) }
			}
			before := worldBefore{policy: a.policyBytes(t), store: a.hostStore(t), asked: len(a.asked(t)), requests: len(a.co.requests)}
			rollbacksBefore := a.rollbacks()
			danger := ""
			if tc.danger {
				danger = a.servedDanger(t)
			}
			err := run(t, a)
			failed := tc.wantErr != nil || tc.failText != ""
			switch {
			case failed && err == nil:
				t.Fatalf("the run succeeded, want an error %v saying %q\n%s", tc.wantErr, tc.failText, a.out)
			case !failed && err != nil:
				t.Fatalf("the run failed: %v\n%s", err, a.out)
			case tc.wantErr != nil && !errors.Is(err, tc.wantErr):
				t.Fatalf("the run = %v, want %v\n%s", err, tc.wantErr, a.out)
			case tc.look && !isLookWithNoLock(err):
				t.Fatalf("the run = %v, want a LookError that wraps no busy lock, which exits 75 for nothing done\n%s", err, a.out)
			case err != nil && !strings.Contains(err.Error(), tc.failText):
				t.Fatalf("the run = %v, want it to say %q", err, tc.failText)
			}
			for _, not := range tc.notFail {
				if err != nil && strings.Contains(err.Error(), not) {
					t.Errorf("the run = %v, which says %q", err, not)
				}
			}
			if got := a.rollbacks() - rollbacksBefore; got != tc.rollbacks {
				t.Errorf("the host saw %d rollback commands, want %d", got, tc.rollbacks)
			}
			if got := len(a.commandsWith(caCheckMarker)); got != tc.caChecks {
				t.Errorf("the host saw %d tlmaccess-ca --installed commands, want %d", got, tc.caChecks)
			}
			if doc, err := a.tryHeadDoc(); tc.caDropped && (err != nil || doc.CAHost != (policydoc.CAHost{}) || doc.RoutineCA == "") {
				t.Errorf("the head names %+v as its CA's server with routine CA %q (%v), want no CA host and the routine CA kept", doc.CAHost, doc.RoutineCA, err)
			}
			for _, want := range tc.wantOut {
				if !strings.Contains(a.out.String(), want) {
					t.Errorf("the output lacks %q:\n%s", want, a.out)
				}
			}
			for _, not := range tc.notOut {
				if strings.Contains(a.out.String(), not) {
					t.Errorf("the output says %q, which this run has no ground for:\n%s", not, a.out)
				}
			}
			if !strings.Contains(a.out.String(), danger) {
				t.Errorf("the output lacks the line %q:\n%s", danger, a.out)
			}
			a.checkOutcome(t, tc.outcome, tc.marked, before)
		})
	}
}

func TestHostRemoveRerunRollsBackOnlyAHostThatDidNotConfirm(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		replies   []enroltest.Reply
		prepare   func(t *testing.T, a *addWorld)
		rollbacks int
		wantErr   error
	}{
		{name: "a rollback that was pending is made again", replies: []enroltest.Reply{{Text: pendingAnswer, Status: 1}, {Text: rolledBackAnswer}}, rollbacks: 2},
		{name: "a rollback that was confirmed, and a publish that dropped another host, is not made again", replies: []enroltest.Reply{{Text: rolledBackAnswer}}, rollbacks: 1, wantErr: ErrDropsHost,
			prepare: func(t *testing.T, a *addWorld) { a.writePolicy(t, "hosts:\n  web1: {target: "+addTarget+"}\n") }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := newRemoveWorld(t, false)
			a.host.ScriptContaining(rollbackMarker, tc.replies...)
			if tc.prepare != nil {
				tc.prepare(t, a)
			}
			a.admin.In = strings.NewReader("y\ny\n")
			first := a.remove(t, false)
			if first == nil {
				t.Fatalf("the first run succeeded, want a failure that leaves web1 in the policy\n%s", a.out)
			}
			if second := a.remove(t, false); !errors.Is(second, tc.wantErr) {
				t.Fatalf("the second run = %v, want %v\n%s", second, tc.wantErr, a.out)
			}
			if got := a.rollbacks(); got != tc.rollbacks {
				t.Errorf("the host saw %d rollback commands over both runs, want %d", got, tc.rollbacks)
			}
		})
	}
}

func holdModeLock(t *testing.T, a *addWorld) {
	t.Helper()
	ml, err := localstate.LockMode(a.paths)
	if err != nil {
		t.Error(err)
		return
	}
	t.Cleanup(func() { _ = ml.Release() })
}

func holdModeLockFor(t *testing.T, a *addWorld, d time.Duration) {
	t.Helper()
	ml, err := localstate.LockMode(a.paths)
	if err != nil {
		t.Error(err)
		return
	}
	time.AfterFunc(d, func() { _ = ml.Release() })
}

// isLookWithNoLock is whether err is a [LookError] that does not wrap the busy lock, which [cmdtab] would read as exit 75.
func isLookWithNoLock(err error) bool {
	var look *LookError
	return errors.As(err, &look) && !errors.Is(err, localstate.ErrBusy)
}

func caServer(check enroltest.Reply, then ...func(t *testing.T, a *addWorld, force *bool)) func(t *testing.T, a *addWorld, force *bool) {
	return func(t *testing.T, a *addWorld, force *bool) {
		a.reportCA(caKeysOf(t, hostreport.CustodyTPM))
		if err := a.hostCA(t, HostCAArgs{Server: "web1"}); err != nil {
			t.Fatalf("ca host: %v\n%s", err, a.out)
		}
		a.host.ScriptContaining(caCheckMarker, check)
		a.admin.In = strings.NewReader("y\n")
		a.out.Reset()
		for _, f := range then {
			f(t, a, force)
		}
	}
}

func withForce(_ *testing.T, _ *addWorld, force *bool) { *force = true }

func cmpReply(r enroltest.Reply) enroltest.Reply {
	if r == (enroltest.Reply{}) {
		r.Text = rolledBackAnswer
	}
	return r
}

type worldBefore struct {
	policy          []byte
	store           hosts.Hosts
	asked, requests int
}

func (b worldBefore) withRolledBack(marked bool) hosts.Hosts {
	want := maps.Clone(b.store)
	if marked {
		record := want["web1"]
		record.RolledBack = true
		want["web1"] = record
	}
	return want
}

func (a *addWorld) checkOutcome(t *testing.T, outcome int, marked bool, before worldBefore) {
	t.Helper()
	policyNow, storeNow := a.policyBytes(t), a.hostStore(t)
	headHasWeb1 := a.headHas("web1")
	recordHeld := a.hasRecord(t, "web1")
	asked := a.asked(t)
	if len(asked) < before.asked {
		t.Fatalf("the helper log holds %d calls, fewer than the %d before the run", len(asked), before.asked)
	}
	signed, taken := a.signedSince(t, before.asked), len(a.co.requests)-before.requests
	policyAsBefore := bytes.Equal(policyNow, before.policy)
	storeAsWanted := reflect.DeepEqual(storeNow, before.withRolledBack(marked))
	s := a.state(t)
	if _, kept := s.HostKeyDocs["web1"]; (kept || slices.Contains(s.NotNewer, "web1")) && (outcome == outcomeRemoved || outcome == outcomeRecordGone) {
		t.Errorf("the state keeps a key document of web1 beside hosts.json or marks it not newer (%q), want neither once web1 is dropped", s.NotNewer)
	}
	switch outcome {
	case outcomeUntouched:
		if len(signed) != 0 || taken != 0 || !policyAsBefore || !storeAsWanted {
			t.Errorf("the helper signed %v, the coordinator took %d policies, policy.yaml is as it was: %v, and hosts.json is as it was, with the mark of a confirmed rollback if the run made one: %v, want nothing signed or sent and both as wanted",
				signed, taken, policyAsBefore, storeAsWanted)
		}
	case outcomeRecordGone:
		if len(signed) != 0 || taken != 0 || recordHeld || !policyAsBefore {
			t.Errorf("the helper signed %v, the coordinator took %d policies, the record of web1 is held: %v, and policy.yaml is as it was: %v, want nothing signed or sent, the record gone and the file as it was",
				signed, taken, recordHeld, policyAsBefore)
		}
	case outcomeKept:
		recordAsWanted := reflect.DeepEqual(storeNow["web1"], before.withRolledBack(marked)["web1"])
		if !recordAsWanted || !headHasWeb1 || strings.Contains(string(policyNow), "web1") {
			t.Errorf("the record of web1 is as it was, with the mark of a confirmed rollback if the run made one: %v, the head names web1: %v, and policy.yaml names web1: %v, want the record as wanted, the head naming web1 and the file without it",
				recordAsWanted, headHasWeb1, strings.Contains(string(policyNow), "web1"))
		}
	case outcomeRemoved:
		if headHasWeb1 || recordHeld || !a.headHas("db1") || !a.hasRecord(t, "db1") || taken != 1 {
			t.Errorf("the head names web1: %v, the record of web1 is held: %v, the head names db1: %v, its record is held: %v, and the coordinator took %d policies, want false, false, true, true and 1",
				headHasWeb1, recordHeld, a.headHas("db1"), a.hasRecord(t, "db1"), taken)
		}
		if strings.Contains(string(policyNow), "web1") || !strings.Contains(string(policyNow), "db1") {
			t.Errorf("policy.yaml still names web1 in a host, grant or delegation, or lost db1:\n%s", policyNow)
		}
	}
}

func (a *addWorld) headHas(name string) bool {
	doc, err := a.tryHeadDoc()
	if err != nil {
		return false
	}
	_, named := doc.Hosts.Get(name)
	return named
}

func (a *addWorld) hasRecord(t *testing.T, name string) bool {
	t.Helper()
	_, held := a.hostStore(t)[name]
	return held
}
