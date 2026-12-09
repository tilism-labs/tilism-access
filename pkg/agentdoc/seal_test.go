package agentdoc

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func sealScalar(t testing.TB, n byte) *ecdh.PrivateKey {
	t.Helper()
	k, err := ecdh.P256().NewPrivateKey(bytes.Repeat([]byte{n}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func sealKeyOf(k *ecdh.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
}

func sealHead(t testing.TB, devices ...string) policydoc.Doc {
	t.Helper()
	var reads []policydoc.ReadKey
	for i, d := range devices {
		reads = append(reads, policydoc.ReadKey{Key: keyLine(seededSigner(t, byte(10+i)), ""), Device: d, SealKey: sealKeyOf(sealScalar(t, byte(2+i)))})
	}
	return policydoc.Doc{Version: 7, ReadKeys: policydoc.NewList(reads...)}
}

type sealFixture struct {
	sealer policydoc.Doc
	raw    []byte
	inv    Invite
	head   policydoc.Doc
	device string
	key    ecdh.KeyExchanger
}

func goodSeal(t *testing.T) sealFixture {
	t.Helper()
	head := sealHead(t, "laptop", "phone")
	return sealFixture{sealer: head, head: head, device: "laptop", key: sealScalar(t, 2)}
}

func commitsEdit(edit func([]CommitEntry) []CommitEntry) func(*testing.T, *sealFixture) {
	return func(_ *testing.T, f *sealFixture) {
		var entries []CommitEntry
		for _, e := range f.inv.Commits.All() {
			entries = append(entries, e)
		}
		f.inv.Commits = canon.NewList(edit(entries)...)
	}
}

func entryOf(edit func(e *SealEntry)) func(*testing.T, *sealFixture) {
	return reseal(func(_ *Seal, e []SealEntry) []SealEntry { edit(&e[0]); return e })
}

func reseal(edit func(s *Seal, entries []SealEntry) []SealEntry) func(*testing.T, *sealFixture) {
	return func(t *testing.T, f *sealFixture) {
		s, err := DecodeSeal(f.raw)
		if err != nil {
			t.Fatal(err)
		}
		var entries []SealEntry
		for _, e := range s.Recipients.All() {
			entries = append(entries, e)
		}
		s.Recipients = canon.NewList(edit(&s, entries)...)
		f.raw = encode(t, &s)
	}
}

const openVector = `{"invite_id":"1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f","recipients":[{"device":"laptop","key":"BFUPRxAD89+Xw99QaseX9nIfsaH7e49vg9IkSYplyI4kE2CT1wEuUJpzcVy9CwCjzA/0tcAbP/oZarH7MnA2uOY=","sealed":"BJ00aqvhRm21AGdJrlJR91kSojNrUCJUDynx29yY6jI2LBKWtwJ7tZIU1ZcXe3zJDsxyrr6icpsWGAu6ich8h1e5+cEiVxU7PT2twUXM0pKlO3FOeCepRG4am7cPFCAzkNkJpDQ8VQyAvJBnF4urJZ4="},{"device":"phone","key":"BFkat3HrvP1tnLkJTRBlKK3Rpp1EwsH2J/CJ7Fi5xhrfn05qvw0EXAxpOjxorXyXynK+ZN70om/s0mPdmKkngPA=","sealed":"BCCcMXtjeTXdPaHFT2NJXfsx+X0pPfCFcQMgWVyarLg/3eTGn8F6DHTCDMaSZi8EmJK6N6S6R9LHDNipmYY5H5t95/qwmyCqkDH+60lKUVs1IY8C1sb/gw8X+JMRfdR4vcmNgt+4oNidV9Xc6G4/RKo="}],"tenant":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77","version":7}`

func TestTheOpenVectorOpensOnEachRecipient(t *testing.T) {
	for i, row := range []struct {
		device string
		want   []byte
	}{{"laptop", nonceOf(0x11)}, {"phone", nonceOf(0x22)}} {
		nonce, err := OpenInvite(VerifiedInvite{doc: exampleInvite(t)}, sealHead(t, "laptop", "phone"), row.device, sealScalar(t, byte(2+i)), []byte(openVector))
		if err != nil || !bytes.Equal(nonce, row.want) {
			t.Errorf("%s: got %x and %v, want the nonce %x", row.device, nonce, err, row.want)
		}
		own, err := OpenOwnEntry([]byte(openVector), sealScalar(t, byte(2+i)), VerifiedInvite{doc: exampleInvite(t)}.core().InviteKey)
		if err != nil || !bytes.Equal(own, row.want) {
			t.Errorf("%s: OpenOwnEntry got %x and %v, want the nonce %x", row.device, own, err, row.want)
		}
	}
}

func TestSealInviteCommitsToEachNonceItSealsInTheOrderOfTheSeal(t *testing.T) {
	head := sealHead(t, "laptop", "phone")
	inv, raw, err := SealInvite(baseInvite(t), head)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := DecodeInvite(encode(t, inv))
	if err != nil {
		t.Fatalf("the invite that SealInvite made is refused: %v", err)
	}
	s, err := DecodeSeal(raw)
	if err != nil {
		t.Fatal(err)
	}
	if signed.Commits.Len() != 2 || s.Recipients.Len() != 2 {
		t.Fatalf("the invite has %d commits and the seal %d recipients, want 2 and 2", signed.Commits.Len(), s.Recipients.Len())
	}
	var nonces [2][]byte
	for i, device := range []string{"laptop", "phone"} {
		if signed.Commits.At(i).Device != device || s.Recipients.At(i).Device != device {
			t.Errorf("entry %d is for %s in the commits and %s in the seal, want %s in both", i, signed.Commits.At(i).Device, s.Recipients.At(i).Device, device)
		}
		nonce, err := OpenInvite(VerifiedInvite{doc: signed}, head, device, sealScalar(t, byte(2+i)), raw)
		if err != nil {
			t.Fatalf("%s: %v", device, err)
		}
		nonces[i] = nonce
	}
	if bytes.Equal(nonces[0], nonces[1]) {
		t.Errorf("both devices were sealed the nonce %x", nonces[0])
	}
}

func TestTheLargestSealFitsItsCap(t *testing.T) {
	var entries []SealEntry
	for i := range MaxSealRecipients {
		entries = append(entries, SealEntry{
			Device: fmt.Sprintf("d%031d", i), Key: sealKeyOf(sealScalar(t, byte(i+1))),
			Sealed: base64.StdEncoding.EncodeToString(make([]byte, sealedBytes)),
		})
	}
	raw := encode(t, &Seal{InviteID: baseAsk().ID, Recipients: canon.NewList(entries...), Tenant: baseAsk().Tenant, Version: canon.MaxSafeInt})
	var s Seal
	charged, err := canon.Decode(raw, sealLimits, &s)
	if err != nil {
		t.Fatalf("decode of the largest legal seal: %v", err)
	}
	if err := s.validate(); err != nil {
		t.Fatalf("the largest seal breaks a rule: %v", err)
	}
	t.Logf("the largest seal is %d bytes, its cap is %d, and it is charged %d of %d", len(raw), MaxSeal, charged, sealLimits.MaxHeld)
	if len(raw) > MaxSeal || MaxSeal >= 2*len(raw) || charged > sealLimits.MaxHeld*3/4 {
		t.Errorf("the largest seal is %d bytes and the cap is %d, which must be at least that and under twice that, and it is charged %d", len(raw), MaxSeal, charged)
	}
}

func TestSealAndOpenRefuse(t *testing.T) {
	other := "1b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77"
	for _, row := range []struct {
		name   string
		before func(*testing.T, *sealFixture)
		after  func(*testing.T, *sealFixture)
		want   error
		sealer bool
	}{
		{name: "nothing changed, which opens"},

		{name: "a head with no seal key", before: func(_ *testing.T, f *sealFixture) { f.sealer = policydoc.Doc{Version: 7} }, want: bundle.ErrInvalid, sealer: true},

		{name: "a seal 1 byte over the cap", after: func(_ *testing.T, f *sealFixture) { f.raw = pad(MaxSeal + 1)(f.raw) }, want: bundle.ErrLimit},
		{name: "a seal that is not canonical", after: func(_ *testing.T, f *sealFixture) { f.raw = append([]byte(" "), f.raw...) }, want: canon.ErrNotCanonical},
		{name: "a seal of version 0", after: reseal(func(s *Seal, e []SealEntry) []SealEntry { s.Version = 0; return e }), want: bundle.ErrInvalid},
		{name: "a seal with no recipients", after: reseal(func(*Seal, []SealEntry) []SealEntry { return nil }), want: bundle.ErrInvalid},
		{name: "a seal with 17 recipients", after: reseal(func(_ *Seal, e []SealEntry) []SealEntry {
			for len(e) <= MaxSealRecipients {
				e = append(e, e[0])
			}
			return e
		}), want: bundle.ErrLimit},
		{name: "a seal that names 1 device twice", after: reseal(func(_ *Seal, e []SealEntry) []SealEntry { e[1].Device = e[0].Device; return e }), want: bundle.ErrInvalid},
		{name: "a device that is no account name", after: entryOf(func(e *SealEntry) { e.Device = "A" }), want: bundle.ErrName},
		{name: "a recipient key that is the all-zero point", after: entryOf(func(e *SealEntry) {
			e.Key = base64.StdEncoding.EncodeToString(append([]byte{4}, make([]byte, 64)...))
		}), want: bundle.ErrKey},
		{name: "a sealed of 112 bytes", after: entryOf(func(e *SealEntry) { e.Sealed = base64.StdEncoding.EncodeToString(make([]byte, sealedBytes-1)) }), want: bundle.ErrInvalid},

		{name: "a seal of another tenant", after: reseal(func(s *Seal, e []SealEntry) []SealEntry { s.Tenant = other; return e }), want: bundle.ErrScope},
		{name: "a seal of another invite", after: reseal(func(s *Seal, e []SealEntry) []SealEntry { s.InviteID = strings.Repeat("2f", 16); return e }), want: bundle.ErrScope},
		{name: "a head with a recipient that the seal lacks", after: func(t *testing.T, f *sealFixture) { f.head = sealHead(t, "laptop", "phone", "tablet") }, want: bundle.ErrChain},
		{name: "a seal with a recipient that the head lacks", after: func(t *testing.T, f *sealFixture) { f.head = sealHead(t, "laptop") }, want: bundle.ErrChain},
		{name: "an opener key that is not P-256", after: func(t *testing.T, f *sealFixture) {
			k, err := ecdh.P384().NewPrivateKey(bytes.Repeat([]byte{2}, 48))
			if err != nil {
				t.Fatal(err)
			}
			f.key = k
		}, want: bundle.ErrKey},
		{name: "an opener whose key is not its device's", after: func(t *testing.T, f *sealFixture) { f.key = sealScalar(t, 9) }, want: bundle.ErrScope},
		{name: "an invite with no commit for the opener's device, beside an entry that does not open, which is judged first", after: func(t *testing.T, f *sealFixture) {
			commitsEdit(func(e []CommitEntry) []CommitEntry { return e[1:] })(t, f)
			entryOf(func(e *SealEntry) { e.Sealed = base64.StdEncoding.EncodeToString(make([]byte, sealedBytes)) })(t, f)
		}, want: bundle.ErrScope},

		{name: "an entry whose encapsulated key is no point", after: entryOf(func(e *SealEntry) { e.Sealed = base64.StdEncoding.EncodeToString(make([]byte, sealedBytes)) }), want: ErrSeal},
		{name: "an entry whose version was changed", after: reseal(func(s *Seal, e []SealEntry) []SealEntry { s.Version++; return e }), want: ErrSeal},
		{name: "a seal whose entry of a device that the head removed was dropped", before: func(t *testing.T, f *sealFixture) {
			f.sealer = sealHead(t, "laptop", "phone", "tablet")
		}, after: reseal(func(_ *Seal, e []SealEntry) []SealEntry { return e[:2] }), want: ErrSeal},
		{name: "a nonce that misses the commit of its device", after: commitsEdit(func(e []CommitEntry) []CommitEntry { e[0].Commit = e[1].Commit; return e }), want: ErrSeal},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := goodSeal(t)
			if row.before != nil {
				row.before(t, &f)
			}
			var err error
			f.inv, f.raw, err = SealInvite(baseInvite(t), f.sealer)
			if row.sealer || err != nil {
				if !row.sealer || !errors.Is(err, row.want) {
					t.Fatalf("SealInvite: got %v, want %v", err, row.want)
				}
				return
			}
			if row.after != nil {
				row.after(t, &f)
			}
			nonce, err := OpenInvite(VerifiedInvite{doc: f.inv}, f.head, f.device, f.key, f.raw)
			if !errors.Is(err, row.want) {
				t.Fatalf("OpenInvite: got %v, want %v", err, row.want)
			}
			if err == nil && len(nonce) != NonceSize {
				t.Errorf("the seal opened to %d bytes, want a nonce of %d", len(nonce), NonceSize)
			}
		})
	}
}

func TestOpenInviteWithHoldsACallersOpenToEveryOtherStep(t *testing.T) {
	errHelper := errors.New("the helper did not answer")
	key := sealScalar(t, 2)
	for _, row := range []struct {
		name    string
		open    func(sealed, data []byte) ([]byte, error)
		nilKey  bool
		nilOpen bool
		after   func(*testing.T, *sealFixture)
		want    error
		called  bool
	}{
		{name: "a callback that opens under the device's key, which gives OpenInvite's nonce", open: func(sealed, data []byte) ([]byte, error) { return openFrom(sealed, key, data) }, called: true},
		{name: "a callback that returns another nonce, which step 6 refuses", open: func([]byte, []byte) ([]byte, error) { return nonceOf(0x33), nil }, want: ErrSeal, called: true},
		{name: "a callback that fails, whose error is returned", open: func([]byte, []byte) ([]byte, error) { return nil, errHelper }, want: errHelper, called: true},
		{name: "a nil seal key, which no callback is asked about", nilKey: true, want: bundle.ErrKey},
		{name: "a nil callback, which is refused before any step", nilOpen: true, want: bundle.ErrInvalid},
		{name: "openFrom given an entry 1 byte short, which its length guard refuses", open: func(sealed, data []byte) ([]byte, error) {
			return openFrom(sealed[:sealedBytes-1], key, data)
		}, want: ErrSeal, called: true},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := goodSeal(t)
			var err error
			f.inv, f.raw, err = SealInvite(baseInvite(t), f.sealer)
			if err != nil {
				t.Fatal(err)
			}
			if row.after != nil {
				row.after(t, &f)
			}
			pub := key.PublicKey()
			if row.nilKey {
				pub = nil
			}
			called := false
			open := func(sealed, data []byte) ([]byte, error) {
				called = true
				if row.open == nil {
					return nil, errHelper
				}
				return row.open(sealed, data)
			}
			if row.nilOpen {
				open = nil
			}
			nonce, err := OpenInviteWith(VerifiedInvite{doc: f.inv}, f.head, f.device, pub, open, f.raw)
			if !errors.Is(err, row.want) || called != row.called {
				t.Fatalf("got %v with the callback called %t, want %v with it called %t", err, called, row.want, row.called)
			}
			if err != nil {
				return
			}
			want, err := OpenInvite(VerifiedInvite{doc: f.inv}, f.head, f.device, key, f.raw)
			if err != nil || !bytes.Equal(nonce, want) {
				t.Errorf("got the nonce %x, and OpenInvite gives %x and %v", nonce, want, err)
			}
		})
	}
}
