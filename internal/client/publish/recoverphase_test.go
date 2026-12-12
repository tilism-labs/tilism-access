package publish

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

type phaseWorld struct {
	t                                               *testing.T
	recovery                                        ssh.Signer
	verifier                                        *sshsig.OpenSSHVerifier
	recoveryLine, mac, app, macRead, appRead, thief string
}

func newPhaseWorld(t *testing.T) *phaseWorld {
	t.Helper()
	line := func(seed byte) (ssh.Signer, string) {
		s, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize)))
		if err != nil {
			t.Fatal(err)
		}
		return s, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
	}
	w := &phaseWorld{t: t, verifier: signertest.JudgeVerifier(t)}
	w.recovery, w.recoveryLine = line(1)
	_, w.mac = line(2)
	_, w.app = line(3)
	_, w.macRead = p384Signer(t)
	_, w.appRead = p384Signer(t)
	_, w.thief = line(6)
	return w
}

func (w *phaseWorld) head(devices ...string) policydoc.Parsed {
	w.t.Helper()
	admins := []policydoc.AdminKey{{Key: w.recoveryLine, Label: "recovery", Kind: policydoc.KindRecovery}}
	var reads []policydoc.ReadKey
	for _, d := range devices {
		switch d {
		case "app":
			admins = append(admins, policydoc.AdminKey{Key: w.app, Label: d, Kind: "software"})
			reads = append(reads, policydoc.ReadKey{Key: w.appRead, Device: d})
		case "mac":
			admins = append(admins, policydoc.AdminKey{Key: w.mac, Label: d, Kind: "software"})
			reads = append(reads, policydoc.ReadKey{Key: w.macRead, Device: d})
		case "mac-thief":
			admins = append(admins, policydoc.AdminKey{Key: w.thief, Label: "mac", Kind: "software"})
			reads = append(reads, policydoc.ReadKey{Key: w.macRead, Device: "mac"})
		}
	}
	doc := policydoc.Doc{
		Tenant: tenant, Version: 5, Previous: "sha256:" + strings.Repeat("ab", 32), Expires: 2_000_000_000,
		AdminKeys: policydoc.NewList(admins...), AdminThreshold: 1, ReadKeys: policydoc.NewList(reads...),
	}
	raw, err := policydoc.Encode(&doc)
	if err != nil {
		w.t.Fatal(err)
	}
	sig, err := sshsig.Sign(w.recovery, policydoc.Namespace, raw)
	if err != nil {
		w.t.Fatal(err)
	}
	verified, err := w.verifier.VerifyAll(w.t.Context(), []ssh.PublicKey{w.recovery.PublicKey()}, policydoc.Namespace, raw, [][]byte{sig}, 1)
	if err != nil {
		w.t.Fatal(err)
	}
	p, err := policydoc.Parse(verified)
	if err != nil {
		w.t.Fatal(err)
	}
	return p
}

func TestPhaseOfReadsTheFirstPhaseThatHoldsFromDoneDown(t *testing.T) {
	w := newPhaseWorld(t)
	boom := errors.New("the coordination service is down")
	unreadable := signer.LinksOf(signer.Chain{Head: 5, HeadHash: "sha256:" + strings.Repeat("cd", 32), At: func(uint64) (signer.Entry, error) { return signer.Entry{}, boom }})
	other := "sha256:" + strings.Repeat("ee", 32)
	tests := []struct {
		name    string
		devices []string
		state   func(s *keys.State)
		held    func(head policydoc.Parsed) signer.Held
		links   *signer.ChainLinks
		want    recoveryPhase
		wantErr error
	}{
		{name: "a head that names a candidate and a state with no choice", devices: []string{"mac"}, want: phaseChoose},
		{name: "a head that names no candidate and a state with no choice holds the choice of none", want: phaseDropsLanded},
		{name: "a lost device is recorded and no drops", devices: []string{"mac"}, state: func(s *keys.State) { s.RecoveryLost = []string{w.mac} }, want: phaseChosen},
		{name: "a choice of none past a candidate", devices: []string{"mac"}, state: func(s *keys.State) { s.RecoveryChosen = true }, want: phaseDropsLanded},
		{name: "unsigned drops", devices: []string{"mac"}, state: func(s *keys.State) {
			s.RecoveryLost, s.Recovery = []string{w.mac}, &keys.Recovery{Drops: &keys.RecordedDrops{}}
		}, want: phaseDropsBuilt},
		{name: "signed drops that the head has not taken", devices: []string{"mac"}, state: func(s *keys.State) {
			s.RecoveryLost, s.Recovery = []string{w.mac}, &keys.Recovery{Drops: &keys.RecordedDrops{Signed: true}}
		}, want: phaseDropsSigned},
		{name: "a lost device that the head no longer holds", state: func(s *keys.State) { s.RecoveryLost = []string{w.mac} }, want: phaseDropsLanded},
		{name: "a recovery publish above the head", state: func(s *keys.State) {
			s.RecoveryChosen, s.Recovery = true, &keys.Recovery{Publish: &keys.RecordedPublish{Version: 6, Hash: other}}
		}, want: phaseRecoverySigned},
		{name: "a recovery publish at the head's version with another hash", state: func(s *keys.State) {
			s.RecoveryChosen, s.Recovery = true, &keys.Recovery{Publish: &keys.RecordedPublish{Version: 5, Hash: other}}
		}, want: phaseRecoverySigned},
		{name: "a recovery publish below the head, when the chain can't be read", state: func(s *keys.State) {
			s.RecoveryChosen, s.Recovery = true, &keys.Recovery{Publish: &keys.RecordedPublish{Version: 4, Hash: other}}
		}, links: unreadable, wantErr: boom},
		{name: "this device's keys at the head and a signer that keeps no baseline", devices: []string{"app"}, want: phaseRecoveryLanded},
		{name: "this device's keys at the head and a helper that answers policy none", devices: []string{"app"},
			held: func(policydoc.Parsed) signer.Held { return signer.Held{} }, want: phaseDropsLanded},
		{name: "this device's keys at the head and a baseline that is the head", devices: []string{"app"},
			held: func(head policydoc.Parsed) signer.Held { return signer.Held{Version: 5, Hash: head.Hash()} }, want: phaseRecoveryLanded},
		{name: "this device's keys at the head and a baseline at another version with the head's hash", devices: []string{"app"},
			held: func(head policydoc.Parsed) signer.Held { return signer.Held{Version: 4, Hash: head.Hash()} }, want: phaseDropsLanded},
		{name: "this device's keys at the head and a baseline at the head's version with another hash", devices: []string{"app"},
			held: func(policydoc.Parsed) signer.Held { return signer.Held{Version: 5, Hash: other} }, want: phaseDropsLanded},
		{name: "this device's keys at the head and a recovery baseline that no follow matched", devices: []string{"app"},
			held: func(head policydoc.Parsed) signer.Held {
				return signer.Held{Recovery: true, Version: 5, Hash: head.Hash()}
			}, want: phaseDropsLanded},
		{name: "this device's keys at the head and an anchor that no baseline has taken", devices: []string{"app"},
			held: func(head policydoc.Parsed) signer.Held {
				return signer.Held{Anchor: true, Version: 5, Hash: head.Hash()}
			}, want: phaseDropsLanded},
		{name: "this device's keys at the head and the Done mark", devices: []string{"app"}, state: func(s *keys.State) { s.Recovery = &keys.Recovery{Done: true} }, want: phaseDone},
		{name: "the Done mark and a head that lacks this device's keys", state: func(s *keys.State) { s.Recovery = &keys.Recovery{Done: true} }, want: phaseDropsLanded},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			head := w.head(tc.devices...)
			s := keys.State{ReadKey: w.appRead}
			if tc.state != nil {
				tc.state(&s)
			}
			view := recoveryView{head: head, chain: cmp.Or(tc.links, signer.LinksOf(signer.Chain{}))}
			if tc.held != nil {
				view.held, view.heldKnown = tc.held(head), true
			}
			got, err := phaseOf(t.Context(), s, keys.Key{Label: "app", Pub: w.app}, w.recoveryLine, view)
			if !errors.Is(err, tc.wantErr) || (tc.wantErr == nil && got != tc.want) {
				t.Errorf("phaseOf = %d, %v, want %d, %v", got, err, tc.want, tc.wantErr)
			}
		})
	}
}
