package publish

import (
	"bytes"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func (w *walkWorld) holdBaseline(t *testing.T, doc policydoc.Doc) {
	t.Helper()
	if err := signertest.HoldBaseline(w.stateDir, signedPolicy(t, doc).Doc); err != nil {
		t.Fatal(err)
	}
}

func TestTheJoinSignsTheHeadsKeyListOnItsOwnWhetherTheSignerFollowsOrNot(t *testing.T) {
	tests := []struct {
		name    string
		fault   string
		follows bool
	}{
		{name: "a signer that follows the chain", follows: true},
		{name: "a signer that keeps no baseline", fault: signertest.FaultSignOnly},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			jw := newJoinWorld(t, false)
			jw.admin.set(t, signertest.FaultEnv, tc.fault)
			w := walkWorldOf(t, jw, exampleTenant)
			head := w.withDevice(w.device())
			w.put(t, head)
			if err := w.run(t, nil); err != nil {
				t.Fatalf("the rerun at a head that holds the keys = %v, want exit 0", err)
			}
			if doc := w.doc(t); doc.End == nil || *doc.End != endJoined || doc.SignerFollows != tc.follows {
				t.Errorf("the rerun printed %s, want joined with signer_follows %t", w.out.String(), tc.follows)
			}
			lists := w.agent.chain.sentLists()
			if len(lists) != 1 || len(lists[0].GetSigs()) != 1 {
				t.Fatalf("the coordinator got %d key lists, want 1 with 1 signature", len(lists))
			}
			kl, err := policydoc.DecodeKeyList(lists[0].GetObject())
			if err != nil {
				t.Fatal(err)
			}
			if want := policydoc.Hash(signedPolicy(t, head).Doc); kl.Version != head.Version || kl.Policy != want {
				t.Errorf("the key list names version %d %s, want the head's, version %d %s", kl.Version, kl.Policy, head.Version, want)
			}
			if _, err := sshsig.Verify([]ssh.PublicKey{signertest.PublicKey()}, policydoc.KeyListNamespace, lists[0].GetObject(), lists[0].GetSigs()[0]); err != nil {
				t.Errorf("the key list's signature is not the device's admin key's: %v", err)
			}
		})
	}
}

func TestASignerRefusalThatWaitsForTheOwnerIsPrintedAtOnce(t *testing.T) {
	tests := []struct {
		name    string
		prepare func(t *testing.T, w *walkWorld)
		retry   string
	}{
		{name: "a helper ahead of the head", prepare: func(t *testing.T, w *walkWorld) {
			ahead := w.withDevice(w.device())
			ahead.Version, ahead.Previous = 9, "sha256:"+strings.Repeat("cd", 32)
			w.holdBaseline(t, ahead)
		}, retry: retryHelperAhead},
		{name: "a refusal that names no fork", prepare: func(t *testing.T, w *walkWorld) {
			w.admin.set(t, signertest.FaultEnv, signertest.FaultFollowBare)
		}, retry: retryHelperRefused},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWalkWorld(t, exampleTenant)
			w.put(t, w.withDevice(w.device()))
			tc.prepare(t, w)
			w.in.DeviceJoin.WaitS = 2
			var stderr bytes.Buffer
			w.publisher.Admin.Err = &stderr
			if err := w.run(t, nil); !errors.Is(err, machine.ErrSetupWaiting) {
				t.Fatalf("the rerun = %v, want follow at exit 3", err)
			}
			if doc := w.doc(t); doc.Retry == nil || *doc.Retry != tc.retry || w.paused != 0 {
				t.Errorf("the rerun waited %v and printed %s, want no wait and follow with retry %s", w.paused, w.out.String(), tc.retry)
			}
			if n := strings.Count(stderr.String(), "tilism: "); n != 1 {
				t.Errorf("stderr holds %d tilism: lines, want 1", n)
			}
		})
	}
}

func TestAStopAtTheEndOfStep7RerunsToJoinedWithTheKeyListSignedOnce(t *testing.T) {
	namesAPairFile := regexp.MustCompile(`kept in [,.:]|kept in $|beside the pair|tilism publish|change cancel`)
	tests := []struct {
		name    string
		stop    string
		lose    bool
		refuse  ownerv1.Refusal
		moved   bool
		says    string
		ends    string
		fault   string
		id      string
		refused bool
		breaks  bool
		noHead  string
	}{
		{name: "after policy.yaml is written", stop: "policy_yaml"},
		{name: "after the signature is recorded", stop: "keylist_sig"},
		{name: "after the signature is recorded and a later publish moved the head", stop: "keylist_sig", moved: true},
		{name: "after the coordinator held the list and its answer was lost", lose: true, says: keyListNotSent + ": ", id: stopService},
		{name: "after the coordinator held the list and the state could not be saved", breaks: true, id: stopState},
		{name: "after the coordinator refused the list in a way that another may not", refuse: ownerv1.Refusal_REFUSAL_UNKNOWN_FIELD,
			says: keyListHeld + ", and " + keyListAgain + ", which a coordination service that takes it will accept"},
		{name: "after the coordinator refused the list for good", refuse: ownerv1.Refusal_REFUSAL_CHAIN, says: ". " + keyListFinal + ". ",
			ends: revokeAdvice("desktop"), refused: true},
		{name: "after the coordinator refused the list for good, with a signer that keeps no baseline", refuse: ownerv1.Refusal_REFUSAL_CHAIN,
			fault: signertest.FaultSignOnly, says: ". " + keyListFinal + ". ", ends: rejoinAdvice("desktop"), refused: true},
		{name: "after the state recorded the first head", stop: "keylist"},
		{name: "after the state recorded the first head, with the head lapsed by the rerun", stop: "keylist", noHead: "lapsed"},
		{name: "after the state recorded the first head, with no head stored", stop: "keylist", noHead: "unstored"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWalkWorld(t, exampleTenant)
			head := w.withHosts(t, w.withDevice(w.device()), "web1")
			w.put(t, head)
			w.serveHost(t, head, "web1")
			signed := w.adminSigns(t)
			var stop func(step string) error
			if tc.stop != "" {
				stop = stopAt(tc.stop)
			}
			if tc.lose {
				w.agent.chain.loseNextAnswer()
			}
			if tc.fault != "" {
				w.admin.set(t, signertest.FaultEnv, tc.fault)
			}
			w.agent.chain.refuseNextWith(tc.refuse)
			statePath := filepath.Join(w.paths.Owner, localstate.StateFile)
			kept := make(chan []byte, 1)
			if tc.breaks {
				w.agent.chain.afterNextUpload(func() {
					raw, err := os.ReadFile(statePath) //nolint:gosec // G304: a file of the test's own state directory
					kept <- raw
					if err := errors.Join(err, os.Remove(statePath), os.Mkdir(statePath, 0o700), os.WriteFile(filepath.Join(statePath, "x"), nil, 0o600)); err != nil {
						t.Error(err)
					}
				})
			}
			var stderr bytes.Buffer
			w.publisher.Admin.Err = &stderr
			err := w.run(t, stop)
			if tc.breaks {
				if err := errors.Join(os.RemoveAll(statePath), os.WriteFile(statePath, <-kept, 0o600)); err != nil {
					t.Fatal(err)
				}
			}
			if tc.id != "" && w.stopID(t) != tc.id {
				t.Errorf("the run that stops printed %q, want the stop %s", w.out.String(), tc.id)
			}
			if err == nil {
				t.Fatal("the run that stops = nil, want its stop")
			}
			words := err.Error()
			if tc.refused {
				if doc := w.doc(t); !errors.Is(err, machine.ErrSetupWaiting) || doc.End == nil || *doc.End != endRefused {
					t.Fatalf("the run = %v and printed %s, want the end %s at exit 3", err, w.out.String(), endRefused)
				}
				words = strings.TrimSpace(stderr.String())
			}
			switch {
			case tc.says != "" && (!strings.Contains(words, tc.says) || (errors.Is(err, machine.ErrSetupWaiting) && !tc.refused)):
				t.Errorf("the run that stops = %q, want exit 1 saying %q", words, tc.says)
			case !strings.HasSuffix(words, tc.ends):
				t.Errorf("the run that stops = %q, want it to end %q", words, tc.ends)
			case namesAPairFile.MatchString(words):
				t.Errorf("the run that stops = %q, want no word of a pair file", words)
			}
			wantVersion, wantSigns := head.Version, 1
			if tc.moved {
				head.Version, head.Previous = 9, policydoc.Hash(signedPolicy(t, head).Doc)
				w.put(t, head)
				w.serveHost(t, head, "web1")
				wantVersion, wantSigns = head.Version, 2
			}
			wantPins := map[string]hosts.Pin{"web1": hosts.PinHostCert}
			switch tc.noHead {
			case "lapsed":
				w.now = time.Unix(head.Expires+1, 0)
			case "unstored":
				if err := os.Remove(filepath.Join(w.paths.Owner, localstate.FollowerFile)); err != nil {
					t.Fatal(err)
				}
			}
			if tc.noHead != "" {
				wantPins = map[string]hosts.Pin{}
			}
			if err := w.run(t, nil); err != nil {
				t.Fatalf("the rerun = %v, want exit 0", err)
			}
			if doc := w.doc(t); doc.End == nil || *doc.End != endJoined {
				t.Errorf("the rerun printed %s, want joined", w.out.String())
			}
			if n := w.adminSigns(t) - signed; n != wantSigns {
				t.Errorf("the admin key signed %d times after the join, want %d", n, wantSigns)
			}
			lists := w.agent.chain.sentLists()
			sent, err := policydoc.DecodeKeyList(lists[len(lists)-1].GetObject())
			if err != nil || sent.Version != wantVersion {
				t.Errorf("the last key list sent is of version %d (%v), want version %d", sent.Version, err, wantVersion)
			}
			if !tc.refused {
				held := w.agent.chain.heldLists()
				if len(held) == 0 {
					t.Fatal("the coordinator holds no key list after the rerun")
				}
				if kl, err := policydoc.DecodeKeyList(held[len(held)-1].GetObject()); err != nil || kl.Version != wantVersion {
					t.Errorf("the last key list held is of version %d (%v), want version %d", kl.Version, err, wantVersion)
				}
			}
			w.wantHeadPolicy(t, head)
			if got := w.pinned(t); !maps.Equal(got, wantPins) {
				t.Errorf("the rerun pinned %v, want %v", got, wantPins)
			}
		})
	}
}

func TestARerunAfterExpiredFinishesOnceAHeadHoldsTheKeys(t *testing.T) {
	w := newWalkWorld(t, exampleTenant)
	w.agent.script(func(a *deviceAgent) { a.state = ownerv1.InviteState_INVITE_STATE_EXPIRED })
	if err := w.run(t, nil); !errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("the run after the wait ended = %v, want its end at exit 3", err)
	}
	if doc := w.doc(t); doc.End == nil || *doc.End != endExpired || !doc.JoinSent {
		t.Fatalf("the run after the wait ended printed %s, want expired with join_sent true", w.out.String())
	}
	w.put(t, w.withDevice(w.device()))
	if err := w.run(t, nil); err != nil {
		t.Fatalf("the rerun after a publish added the keys = %v, want exit 0", err)
	}
	if doc := w.doc(t); doc.End == nil || *doc.End != endJoined {
		t.Errorf("the rerun printed %s, want joined", w.out.String())
	}
}
