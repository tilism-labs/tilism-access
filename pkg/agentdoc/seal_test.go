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

func inviteSeed() []byte { return bytes.Repeat([]byte{seedInvite}, 32) }

type sealFixture struct {
	sealer policydoc.Doc
	seed   []byte
	raw    []byte
	inv    Invite
	head   policydoc.Doc
	device string
	key    ecdh.KeyExchanger
}

func goodSeal(t *testing.T) sealFixture {
	t.Helper()
	head := sealHead(t, "laptop", "phone")
	return sealFixture{sealer: head, seed: inviteSeed(), inv: baseInvite(t), head: head, device: "laptop", key: sealScalar(t, 2)}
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

const openVector = `{"invite_id":"1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f","recipients":[{"device":"laptop","key":"BFUPRxAD89+Xw99QaseX9nIfsaH7e49vg9IkSYplyI4kE2CT1wEuUJpzcVy9CwCjzA/0tcAbP/oZarH7MnA2uOY=","sealed":"BIs5ZQkcwejoD/lFUh/s6qxJ+vj8NbVumRJD1nwJe/aiZNX4rYYEyTl6HT8HaRrY+u1pZm1P2Mqo5AvPyzzLpKMz1C87np+xcJOxYExfF9IY5ps5g//gpMb1CAbqYaCCnZu7lo9rHmhx1hoE7f1dWhU="},{"device":"phone","key":"BFkat3HrvP1tnLkJTRBlKK3Rpp1EwsH2J/CJ7Fi5xhrfn05qvw0EXAxpOjxorXyXynK+ZN70om/s0mPdmKkngPA=","sealed":"BB95i6cYif/TYlTdgokh4GVGAm9lessAj12q+zu9mDCxNpsNksU+kPrJxFHKRsocUpet1kroTcawILHj6E990JG7kRRoZIIW66QPqQe1OUKYQHy6s/kL6x/y4yT53flzZcAB5NADI6uVsLkrkMXNfCc="}],"tenant":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77","version":7}`

func TestTheOpenVectorOpensOnEachRecipient(t *testing.T) {
	for i, device := range []string{"laptop", "phone"} {
		seed, err := OpenInvite(VerifiedInvite{baseInvite(t)}, sealHead(t, "laptop", "phone"), device, sealScalar(t, byte(2+i)), []byte(openVector))
		if err != nil || !bytes.Equal(seed, inviteSeed()) {
			t.Errorf("%s: got %x and %v, want the seed %x", device, seed, err, inviteSeed())
		}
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

		{name: "a seed that is not the invite key's, which the sealer refuses", before: func(_ *testing.T, f *sealFixture) { f.seed = bytes.Repeat([]byte{seedOther}, 32) }, want: ErrSeal, sealer: true},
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

		{name: "an entry whose encapsulated key is no point", after: entryOf(func(e *SealEntry) { e.Sealed = base64.StdEncoding.EncodeToString(make([]byte, sealedBytes)) }), want: ErrSeal},
		{name: "an entry whose version was changed", after: reseal(func(s *Seal, e []SealEntry) []SealEntry { s.Version++; return e }), want: ErrSeal},
		{name: "a seal whose entry of a device that the head removed was dropped", before: func(t *testing.T, f *sealFixture) {
			f.sealer = sealHead(t, "laptop", "phone", "tablet")
		}, after: reseal(func(_ *Seal, e []SealEntry) []SealEntry { return e[:2] }), want: ErrSeal},
		{name: "a seed that is not the invite key's", after: func(t *testing.T, f *sealFixture) {
			raw, err := sealSeed(f.inv, f.sealer, bytes.Repeat([]byte{seedOther}, 32))
			if err != nil {
				t.Fatal(err)
			}
			f.raw = raw
		}, want: ErrSeal},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := goodSeal(t)
			if row.before != nil {
				row.before(t, &f)
			}
			var err error
			f.raw, err = SealInvite(f.inv, f.sealer, f.seed)
			if row.sealer || err != nil {
				if !row.sealer || !errors.Is(err, row.want) {
					t.Fatalf("SealInvite: got %v, want %v", err, row.want)
				}
				return
			}
			if row.after != nil {
				row.after(t, &f)
			}
			seed, err := OpenInvite(VerifiedInvite{f.inv}, f.head, f.device, f.key, f.raw)
			if !errors.Is(err, row.want) {
				t.Fatalf("OpenInvite: got %v, want %v", err, row.want)
			}
			if err == nil && !bytes.Equal(seed, inviteSeed()) {
				t.Errorf("the seal opened to another seed")
			}
		})
	}
}
