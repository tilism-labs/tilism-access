package signer

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func chainOf(t *testing.T, chain []Entry, bases ...[]Entry) Chain {
	t.Helper()
	done, v, err := signertest.Verifier(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(done)
	return Chain{
		Head: uint64(len(chain)), HeadHash: policydoc.Hash(chain[len(chain)-1].Doc), Bases: bases,
		At:    func(version uint64) (Entry, error) { return chain[version-1], nil },
		Admit: Admitting(t.Context(), v),
	}
}

func servedWith(chain []Entry, version int, e Entry) []Entry {
	served := slices.Clone(chain)
	served[version-1] = e
	return served
}

func withSig(t *testing.T, e Entry, namespace string) Entry {
	t.Helper()
	sig, err := sshsig.Sign(chainSigner(t, 1), namespace, e.Doc)
	if err != nil {
		t.Fatal(err)
	}
	return Entry{Doc: e.Doc, Sigs: append(slices.Clone(e.Sigs), sig)}
}

func shortOfCheck5(t *testing.T, chain []Entry) []Entry {
	t.Helper()
	d := policyDoc(t, tenantA, uint64(len(chain)+1))
	d.Previous = policydoc.Hash(chain[len(chain)-1].Doc)
	d.AdminKeys = policydoc.NewList(
		policydoc.AdminKey{Key: keyLine(t, 1), Label: "laptop", Kind: "software"}, policydoc.AdminKey{Key: keyLine(t, 2), Label: "phone", Kind: "software"})
	d.AdminThreshold = 2
	raw, err := policydoc.Encode(&d)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(chainSigner(t, 1), policydoc.Namespace, raw)
	if err != nil {
		t.Fatal(err)
	}
	return append(slices.Clone(chain), Entry{Doc: raw, Sigs: [][]byte{sig}})
}

func followedOnto(t *testing.T, s ssh.Signer, chain []Entry, n int) {
	t.Helper()
	signedUpTo(t, s, chain, n-1)
	if err := FollowChain(s, chainOf(t, chain[:n])); err != nil {
		t.Fatal(err)
	}
}

func TestFollowChainBringsTheHelperToTheHeadOrStops(t *testing.T) {
	signertest.NeedVerifier(t)
	chain := testChain(t, 4)
	lost := extend(t, chain[:2], 1, 1_900_000_000, 1)
	other := extend(t, chain[:1], 3, 1_700_000_000, 1)
	unpublished := servedWith(chain, 3, lost[2])
	junk := servedWith(chain, 3, Entry{Doc: chain[2].Doc, Sigs: lost[2].Sigs})
	unsigned := extend(t, chain[:1], 3, 1_700_000_000, 2)
	long := extend(t, chain[:1], 69, 2_000_000_000, 1)
	short := shortOfCheck5(t, chain[:2])
	noVerdict := func([]ssh.PublicKey, policydoc.Signed) (policydoc.Parsed, error) {
		return policydoc.Parsed{}, sshsig.ErrCannotVerify
	}
	for _, row := range []struct {
		name     string
		fault    string
		setup    func(t *testing.T, s ssh.Signer)
		chain    []Entry
		admit    func([]ssh.PublicKey, policydoc.Signed) (policydoc.Parsed, error)
		bytes    int
		want     error
		not      error
		says     string
		heldHash string
		follows  int
		baseline uint64
	}{
		{name: "a helper 2 versions behind is sent both and reaches the head", setup: func(t *testing.T, s ssh.Signer) { signedUpTo(t, s, chain, 2) }, chain: chain, follows: 2, baseline: 4},
		{name: "a helper at the head is asked what it holds and sent nothing", setup: func(t *testing.T, s ssh.Signer) { signedUpTo(t, s, chain, 4) }, chain: chain, follows: 1, baseline: 4},
		{name: "a helper that lost the race at version 3 is resent the chain from version 3 and takes it", setup: func(t *testing.T, s ssh.Signer) { signedUpTo(t, s, lost, 3) }, chain: chain, follows: 2, baseline: 4},
		{name: "a helper that refuses the chain's version 3 as a fork is off the chain, and the forget may clear it", setup: func(t *testing.T, s ssh.Signer) { followedOnto(t, s, lost, 3) }, chain: chain, want: ErrOffChain, heldHash: policydoc.Hash(lost[2].Doc), follows: 2, baseline: 3},
		{name: "a helper that refuses the chain's document at its anchor's version as a fork is off the chain, and no forget is named", fault: signertest.FaultFollowForkAtFirst, setup: func(t *testing.T, s ssh.Signer) { heldAnchor(t, s) }, chain: chain, want: ErrOffChain, follows: 2},
		{name: "a helper that refuses the chain's document at its recovery baseline's version as a fork is off the chain, and no forget is named", fault: signertest.FaultFollowForkAtFirst, setup: func(t *testing.T, _ ssh.Signer) { heldRecovery(t, chain[2]) }, chain: chain, want: ErrOffChain, follows: 2, baseline: 3},
		{name: "a helper that holds neither a baseline nor an anchor is sent nothing", setup: func(*testing.T, ssh.Signer) {}, chain: chain, follows: 1},
		{name: "a recovery baseline at the head on the chain is sent that document, which matches it", setup: func(t *testing.T, _ ssh.Signer) { heldRecovery(t, chain[3]) }, chain: chain, follows: 2, baseline: 4},
		{name: "a recovery baseline whose hash is not the chain's is sent nothing", setup: func(t *testing.T, _ ssh.Signer) { heldRecovery(t, lost[2]) }, chain: chain, want: ErrRecoveryNotOnChain, not: ErrFollowRefused, heldHash: policydoc.Hash(lost[2].Doc), follows: 1, baseline: 3},
		{name: "a recovery baseline above the head is sent nothing", setup: func(t *testing.T, _ ssh.Signer) { heldRecovery(t, chain[3]) }, chain: chain[:3], want: ErrRecoveryNotOnChain, not: ErrFollowRefused, heldHash: policydoc.Hash(chain[3].Doc), follows: 1, baseline: 4},
		{name: "a recovery baseline that the helper then refuses as unconfirmed is not a plain refusal", fault: signertest.FaultFollowUnconfirmed, setup: func(t *testing.T, _ ssh.Signer) { heldRecovery(t, chain[2]) }, chain: chain, want: ErrRecoveryNotOnChain, not: ErrFollowRefused, heldHash: policydoc.Hash(chain[2].Doc), follows: 2, baseline: 3},
		{name: "a recovery answer after the document that matches it is the helper's fault", fault: signertest.FaultFollowStill, setup: func(t *testing.T, _ ssh.Signer) { heldRecovery(t, chain[3]) }, chain: chain, want: ErrHelperOutput, follows: 2, baseline: 4},
		{name: "a helper that lost the race and refuses the chain's version 3 with CannotVerify can rerun", fault: signertest.FaultFollowNoVerdict, setup: func(t *testing.T, s ssh.Signer) { signedUpTo(t, s, lost, 3) }, chain: chain, want: ErrFollowRefused, not: ErrOffChain, follows: 2, baseline: 3},
		{name: "a helper that lost the race and refuses the chain's version 3 with no reason can rerun", fault: signertest.FaultFollowBare, setup: func(t *testing.T, s ssh.Signer) { signedUpTo(t, s, lost, 3) }, chain: chain, want: ErrFollowRefused, not: ErrOffChain, follows: 2, baseline: 3},
		{name: "a fork at a version that the helper was not sent can be rerun", fault: signertest.FaultFollowForkAt1, setup: func(t *testing.T, s ssh.Signer) { signedUpTo(t, s, chain, 2) }, chain: chain, want: ErrFollowRefused, not: ErrOffChain, follows: 2, baseline: 2},
		{name: "a crossed version 3 that the owner's keys signed and nobody published is never sent, and a rerun can help", setup: func(t *testing.T, s ssh.Signer) { signedUpTo(t, s, chain, 2) }, chain: unpublished, want: ErrServedOffChain, not: ErrOffChain, follows: 1, baseline: 2},
		{name: "the chain's version 3 served with signatures that do not verify is never sent, and a rerun can help", setup: func(t *testing.T, s ssh.Signer) { signedUpTo(t, s, lost, 3) }, chain: junk, want: ErrServedOffChain, not: ErrOffChain, follows: 1, baseline: 3},
		{name: "a crossed version whose signers fall short of check 5 is never sent", setup: func(t *testing.T, s ssh.Signer) { signedUpTo(t, s, chain, 2) }, chain: short, want: ErrServedOffChain, not: ErrOffChain, follows: 1, baseline: 2},
		{name: "a version whose signatures this device can't check is never sent, and a rerun can help", setup: func(t *testing.T, s ssh.Signer) { signedUpTo(t, s, chain, 2) }, chain: chain, admit: noVerdict, want: ErrCannotVerifyChain, not: ErrServedOffChain, follows: 1, baseline: 2},
		{name: "a version with an extra signature in another namespace is sent without it", setup: func(t *testing.T, s ssh.Signer) { signedUpTo(t, s, chain, 2) }, chain: servedWith(chain, 3, withSig(t, chain[2], bundle.NamespaceGrants)), follows: 2, baseline: 4},
		{name: "69 versions go in 2 calls within the cap of 64", setup: func(t *testing.T, s ssh.Signer) { signedUpTo(t, s, long, 1) }, chain: long, follows: 3, baseline: 70},
		{name: "3 versions of which 2 fill the bytes of a call go in 2 calls", setup: func(t *testing.T, s ssh.Signer) { signedUpTo(t, s, chain, 1) }, chain: chain, bytes: chain[1].framedSize() + chain[2].framedSize(), follows: 3, baseline: 4},
		{name: "a helper that holds an anchor is sent the chain from the anchor's version", setup: func(t *testing.T, s ssh.Signer) { heldAnchor(t, s) }, chain: chain, follows: 2, baseline: 4},
		{name: "an anchor whose version holds another document that links to the head is a fork, and nothing is sent", setup: func(t *testing.T, s ssh.Signer) { heldAnchor(t, s) }, chain: other, want: ErrOffChain, follows: 1},
		{name: "an anchor whose version holds another document that links to the head and fails its own first checks is a fork", setup: func(t *testing.T, s ssh.Signer) { heldAnchor(t, s) }, chain: unsigned, want: ErrOffChain, says: "so no rerun brings it onto this chain", follows: 1},
		{name: "an anchor above the head stops the caller, which names the token", setup: func(t *testing.T, s ssh.Signer) { heldAnchor(t, s) }, chain: chain[:1], want: ErrHelperAhead, says: "the device token that it read names version 2", follows: 1},
		{name: "an anchor whose version holds a self-signed document that does not link to the head is the coordinator's fault", setup: func(t *testing.T, s ssh.Signer) { heldAnchor(t, s) }, chain: servedWith(chain, 2, other[1]), want: ErrServedOffChain, not: ErrOffChain, follows: 1},
		{name: "a helper with no state directory answers follow with unknown command, which the caller learns as keeping no bases", setup: func(t *testing.T, _ ssh.Signer) { t.Setenv(signertest.StateEnv, "") }, chain: chain, want: ErrFollowUnsupported, follows: 1},
		{name: "a helper above the head stops the caller", setup: func(t *testing.T, s ssh.Signer) { signedUpTo(t, s, chain, 4) }, chain: chain[:3], want: ErrHelperAhead, heldHash: policydoc.Hash(chain[3].Doc), follows: 1, baseline: 4},
		{name: "a helper whose answer does not name the last version sent is at fault", fault: signertest.FaultFollowStill, setup: func(t *testing.T, s ssh.Signer) { signedUpTo(t, s, chain, 2) }, chain: chain, want: ErrHelperOutput, follows: 2, baseline: 4},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, state, logPath := followHelper(t, row.fault, 2, policydoc.Hash(chain[1].Doc))
			row.setup(t, s)
			before := followCalls(t, logPath)
			c := chainOf(t, row.chain)
			if row.admit != nil {
				c.Admit = row.admit
			}
			if row.bytes > 0 {
				followBytes = row.bytes
				t.Cleanup(func() { followBytes = MaxFollowBytes })
			}
			err := FollowChain(s, c)
			if !errors.Is(err, row.want) || (row.not != nil && errors.Is(err, row.not)) || (err != nil && !strings.Contains(err.Error(), row.says)) {
				t.Fatalf("got %v, want %v that says %q and not %v", err, row.want, row.says, row.not)
			}
			var held *HeldError
			if has := errors.As(err, &held); has != (row.heldHash != "") || (has && held.Held.Hash != row.heldHash) {
				t.Errorf("got %+v, want a HeldError with the hash %q only when the row sets one", held, row.heldHash)
			}
			if n := followCalls(t, logPath) - before; n != row.follows {
				t.Errorf("the helper took %d follow calls, want %d", n, row.follows)
			}
			if v, _, err := signertest.Baseline(state); err != nil || v != row.baseline {
				t.Errorf("the helper holds the baseline version %d (%v), want %d", v, err, row.baseline)
			}
		})
	}
}

// A version that the chain does not hold, or a context that is done, stops ChainLinks before it reads: a version above the
// head would otherwise count its way down from a wrapped distance.
func TestChainLinksReadOnlyAVersionOfTheChainUnderALiveContext(t *testing.T) {
	chain := testChain(t, 3)
	done, cancel := context.WithCancel(t.Context())
	cancel()
	tests := []struct {
		name    string
		ctx     context.Context
		version uint64
		want    string
		reads   int
	}{
		{"a version below the head", t.Context(), 1, policydoc.Hash(chain[0].Doc), 3},
		{"version 0", t.Context(), 0, "", 0},
		{"a version above the head", t.Context(), 4, "", 0},
		{"a context that is done", done, 1, "", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			reads := 0
			links := LinksOf(Chain{Head: 3, HeadHash: policydoc.Hash(chain[2].Doc), At: func(version uint64) (Entry, error) {
				reads++
				return chain[version-1], nil
			}})
			got, err := links.Hash(tc.ctx, tc.version)
			if (err != nil) != (tc.want == "") || got != tc.want || reads != tc.reads {
				t.Errorf("Hash(%d) = %q, %v after %d reads, want %q after %d", tc.version, got, err, reads, tc.want, tc.reads)
			}
		})
	}
}

func TestTheApprovalAfterAFollowNamesEachCrossedVersionAndALostRace(t *testing.T) {
	signertest.NeedVerifier(t)
	chain := testChain(t, 4)
	next := extend(t, chain, 2, 2_000_000_000, 1)
	lost := extend(t, chain[:2], 1, 1_900_000_000, 1)
	crossed := func(v int) string {
		return "version " + strconv.Itoa(v) + " (" + policydoc.Hash(chain[v-1].Doc) + "), published by another device: the admin keys are unchanged"
	}
	for _, row := range []struct {
		name  string
		own   []Entry
		shown []string
	}{
		{"a helper 2 versions behind", chain[:2], []string{crossed(3), crossed(4)}},
		{"a helper that lost the race at version 3", lost, []string{
			"your version 3 (" + policydoc.Hash(lost[2].Doc) + ") was not published, and another device's version 3 took its place", crossed(3), crossed(4),
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, state, _ := followHelper(t, "", 2, policydoc.Hash(chain[1].Doc))
			signedUpTo(t, s, row.own, len(row.own))
			if err := FollowChain(s, chainOf(t, chain)); err != nil {
				t.Fatal(err)
			}
			for _, e := range next[4:] {
				if _, err := SignPublish(s, pairOf(t, e)); err != nil {
					t.Fatal(err)
				}
			}
			if got, err := signertest.Shown(state); err != nil || !slices.Equal(got, row.shown) {
				t.Errorf("the approvals named %q (%v), want %q", got, err, row.shown)
			}
		})
	}
}

func TestFollowChainSendsTheBasesThatFitOnceTheHelperIsAtTheHead(t *testing.T) {
	signertest.NeedVerifier(t)
	chain := testChain(t, 2)
	owner := func(server string) Entry {
		g := grantsFor(t, tenantA, server)
		_, raw, err := bundle.NewGrantsDraft(g)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := sshsig.Sign(chainSigner(t, 1), bundle.NamespaceGrants, raw)
		if err != nil {
			t.Fatal(err)
		}
		return Entry{Doc: raw, Sigs: [][]byte{sig}}
	}
	s1, s2 := owner("s1"), owner("s2")
	for _, row := range []struct {
		name  string
		fault string
		run   Entry
		want  error
	}{
		{name: "the run that fits is held, and the one over the cap is not sent", run: s1},
		{name: "a run whose entry carries an extra signature in another namespace is sent without it", run: withSig(t, s1, policydoc.Namespace)},
		{name: "an answer to the bases that does not name the head is the helper's fault", fault: signertest.FaultFollowBasesNone, run: s1, want: ErrHelperOutput},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, state, logPath := followHelper(t, row.fault, 1, policydoc.Hash(chain[0].Doc))
			signedUpTo(t, s, chain, 1)
			if err := FollowChain(s, chainOf(t, chain, []Entry{row.run}, slices.Repeat([]Entry{s2}, MaxFollowGrants+1))); !errors.Is(err, row.want) {
				t.Fatalf("got %v, want %v", err, row.want)
			}
			bases, err := signertest.Bases(state)
			if err != nil || len(bases) != 1 || bases["s1"] != bundle.RecordID(s1.Doc) {
				t.Errorf("the helper holds the bases %v (%v), want s1's alone", bases, err)
			}
			if n := followCalls(t, logPath); n != 3 {
				t.Errorf("the helper took %d follow calls, want 3", n)
			}
		})
	}
}
