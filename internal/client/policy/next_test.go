package policy

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func readsOf(list policydoc.List[policydoc.ReadKey]) []policydoc.ReadKey {
	var out []policydoc.ReadKey
	for _, r := range list.All() {
		out = append(out, r)
	}
	return out
}

func TestNextSourcesCarriesTheStagedReadKeyOfARecoveredDevice(t *testing.T) {
	_, head := compileFile(t, "hosts: {}\n", nil)
	newRead := keyN(t, 20)
	recovered := func(staged bool) keys.State {
		return keys.State{
			Keys: []keys.Key{
				{Label: "backup-1", Pub: keyN(t, 21), Kind: "recovery", Signer: signer.Config{Kind: signer.KindFile, Path: "keys/backup-1"}},
				{Label: "phone", Pub: keyN(t, 2), Kind: "device"},
			},
			ReadKey: newRead, ReadKeyStaged: staged,
		}
	}
	headHolding := head
	headHolding.ReadKeys = policydoc.NewList(append(readsOf(head.ReadKeys), policydoc.ReadKey{Key: newRead, Device: "laptop"})...)
	phones := policydoc.ReadKey{Key: keyN(t, 3), Device: "phone"}
	tests := []struct {
		name string
		s    keys.State
		head policydoc.Doc
		want []policydoc.ReadKey
	}{
		{"a staged key that the head lacks joins, as the signing key's", recovered(true), head,
			[]policydoc.ReadKey{phones, {Key: newRead, Device: "backup-1"}}},
		{"a staged key that the head holds is not added twice", recovered(true), headHolding,
			[]policydoc.ReadKey{phones, {Key: newRead, Device: "laptop"}}},
		{"a key that is not staged is the head's list as it is", recovered(false), head, []policydoc.ReadKey{phones}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			next := NextSources(tc.s, tc.head, "sha256:head", time.Unix(1_700_000_000, 0), time.Hour)
			if got := readsOf(next.ReadKeys); !slices.Equal(got, tc.want) {
				t.Errorf("the next policy's read keys are %v, want %v", got, tc.want)
			}
		})
	}
}

func TestTheSealOnlyPolicyIsTheHeadWithTheSealKeyWhateverTheStateStages(t *testing.T) {
	file, head := compileFile(t, "hosts: {web1: {}}\n", nil)
	point, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seal := base64.StdEncoding.EncodeToString(point.PublicKey().Bytes())
	s := keys.State{
		Tenant: tenantA, ReadKey: keyN(t, 3), SealKey: seal, Require: 3,
		Keys: []keys.Key{{Label: "tablet", Pub: keyN(t, 50), Kind: "software", Staged: true}},
	}
	now, previous := time.Unix(1_700_000_000, 0), "sha256:"+strings.Repeat("cd", 32)
	sealed := head
	sealed.ReadKeys = WithOwnSealKey(head.ReadKeys, s)
	got, err := CompileHead(head, SealOnlySources(s, head, previous, now, time.Hour), nil)
	if err != nil {
		t.Fatalf("CompileHead: %v", err)
	}
	reads := readsOf(got.Doc.ReadKeys)
	if only, err := Unchanged(sealed, got.Doc); err != nil || !only || got.Doc.Version != head.Version+1 || got.Doc.Previous != previous || len(got.Grants) != 1 || len(reads) == 0 || reads[0].SealKey != seal {
		t.Errorf("the seal-only policy is the head with the seal key = %v (%v), version %d, previous %q, %d grants documents, want only the seal key added", only, err, got.Doc.Version, got.Doc.Previous, len(got.Grants))
	}
	_, next, err := Compile(file, NextSources(s, head, previous, now, time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if nextDoc := mustDraft(t, next); nextDoc.AdminKeys.Len() == head.AdminKeys.Len() {
		t.Errorf("the next policy of the same state has %d admin keys, want the staged key beyond the head's %d", nextDoc.AdminKeys.Len(), head.AdminKeys.Len())
	}
}

func mustDraft(t *testing.T, raw []byte) policydoc.Doc {
	t.Helper()
	draft, err := policydoc.ParseDraft(raw)
	if err != nil {
		t.Fatal(err)
	}
	return draft.DraftDoc()
}

func TestEditsBeyondKeysIgnoresTheFieldsThatTheHeadAndTheStateFill(t *testing.T) {
	_, head := compileFile(t, "hosts: {}\n", nil)
	tests := []struct {
		name string
		edit func(*policydoc.Doc)
		want bool
	}{
		{"the 6 filled fields differ", func(d *policydoc.Doc) {
			d.Version, d.Previous, d.Expires = head.Version+1, "sha256:"+strings.Repeat("ee", 32), head.Expires+3600
			d.AdminKeys = policydoc.NewList(policydoc.AdminKey{Key: keyN(t, 60), Label: "tablet", Kind: "software"})
			d.AdminThreshold = 1
			d.ReadKeys = policydoc.NewList(policydoc.ReadKey{Key: keyN(t, 61), Device: "tablet"})
		}, false},
		{"the routine CA moved", func(d *policydoc.Doc) { d.RoutineCA = keyN(t, 62) }, true},
		{"the narrowing key has another value", func(d *policydoc.Doc) { d.NarrowingKey = keyN(t, 63) }, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			next := head
			tc.edit(&next)
			got, err := EditsBeyondKeys(head, next)
			if err != nil || got != tc.want {
				t.Errorf("EditsBeyondKeys = %v, %v, want %v", got, err, tc.want)
			}
		})
	}
}

func TestThePolicyAfterAHeadCarriesWhatThisVersionNeverWrites(t *testing.T) {
	revoked := []string{keyN(t, 41) + " old-web1", keyN(t, 40)}
	const console = "https://console.example.test"
	carrying := func(s *Sources) {
		s.Carried = Carried{RevokedHostKeys: policydoc.NewList(revoked...), ConsoleURL: console}
	}
	file, found := Decode([]byte("hosts: {}\n"))
	if len(found) > 0 {
		t.Fatalf("decode: %v", strs(found))
	}
	tests := []struct {
		name        string
		head        func(*Sources)
		skip        bool
		wantRevoked []string
		wantConsole string
	}{
		{name: "a head with both fields", head: carrying, wantRevoked: revoked, wantConsole: console},
		{name: "a head with neither field"},
		{name: "a head with both fields, under sources that skip the carry", head: carrying, skip: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, head := compileFile(t, "hosts: {}\n", tc.head)
			s := keys.State{Tenant: tenantA}
			src := NextSources(s, head, "sha256:"+strings.Repeat("cd", 32), time.Unix(1_700_000_000, 0), time.Hour)
			if tc.skip {
				src.Carried = Carried{}
			}
			doc, raw, err := Compile(file, src)
			if err != nil {
				t.Fatalf("Compile: %v", err)
			}
			current := CheckCurrent(doc, raw, NextSources(s, head, src.Previous, time.Unix(1_700_000_000, 0), time.Hour))
			if tc.skip {
				if !errors.Is(current, ErrNotCurrent) {
					t.Errorf("CheckCurrent of a policy that dropped the head's fields = %v, want %v", current, ErrNotCurrent)
				}
				return
			}
			if current != nil {
				t.Errorf("CheckCurrent: %v", current)
			}
			if got := itemsOf(doc.RevokedHostKeys); !slices.Equal(got, tc.wantRevoked) {
				t.Errorf("the next policy revokes %q, want %q", got, tc.wantRevoked)
			}
			if got := doc.Services.ConsoleURL; got != tc.wantConsole {
				t.Errorf("the next policy's console URL is %q, want %q", got, tc.wantConsole)
			}
			if tc.head == nil && (bytes.Contains(raw, []byte("revoked_host_keys")) || bytes.Contains(raw, []byte("console_url"))) {
				t.Errorf("the next policy of a head with neither field writes one: %s", raw)
			}
		})
	}
}
