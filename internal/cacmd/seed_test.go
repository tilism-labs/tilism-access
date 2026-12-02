package cacmd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/daemon"
	"github.com/tilism-labs/tilism-access/internal/followerstore"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

var seedEpoch = time.Unix(1_800_000_000, 0)

type seeded struct {
	admin, ca, relay ssh.Signer
	seed             Seed
}

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newSeeded(t *testing.T) seeded {
	t.Helper()
	s := seeded{admin: newSigner(t), ca: newSigner(t), relay: newSigner(t)}
	s.seed = Seed{Keys: []string{keyLine(s.admin.PublicKey())}, Threshold: 1, Expires: seedEpoch.Unix() + 3600, Server: "ca1"}
	return s
}

func (s seeded) doc() policydoc.Doc {
	return policydoc.Doc{
		Tenant: tenant, Version: 3, Previous: "sha256:" + strings.Repeat("1", 64), Expires: s.seed.Expires,
		AdminKeys:      policydoc.NewList(policydoc.AdminKey{Key: s.seed.Keys[0], Label: "laptop", Kind: "software"}),
		AdminThreshold: 1,
		RoutineCA:      keyLine(s.ca.PublicKey()), RoutineCAOperator: names.OperatorCustomer,
		CAHost: policydoc.CAHost{Name: s.seed.Server, RelayKey: keyLine(s.relay.PublicKey())},
	}
}

func head(t *testing.T, d policydoc.Doc, signer ssh.Signer) policydoc.Signed {
	t.Helper()
	raw, err := policydoc.Encode(&d)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(signer, policydoc.Namespace, raw)
	if err != nil {
		t.Fatal(err)
	}
	return policydoc.Signed{Doc: raw, Sigs: [][]byte{sig}}
}

func serves(h *policydoc.Signed) FetchHead {
	return func(context.Context) (policydoc.Signed, bool, error) {
		if h == nil {
			return policydoc.Signed{}, false, nil
		}
		return *h, true, nil
	}
}

func newSeedVerifier(t *testing.T) *sshsig.OpenSSHVerifier {
	t.Helper()
	v, err := daemon.OpenVerifier(t.Context(), filepath.Join(sshsigtest.ScratchDir(t), scratchName))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestSeedCheckRefusesASeedThatNoHeadCouldPass(t *testing.T) {
	for _, row := range []struct {
		name string
		edit func(*Seed)
		ok   bool
	}{
		{"a good seed", func(*Seed) {}, true},
		{"a threshold above its keys", func(s *Seed) { s.Threshold = 2 }, false},
		{"no expires", func(s *Seed) { s.Expires = 0 }, false},
		{"a server that is no host name", func(s *Seed) { s.Server = "ca 1" }, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			s := newSeeded(t).seed
			row.edit(&s)
			if err := s.Check(); (err == nil) != row.ok {
				t.Errorf("Check = %v, want ok %v", err, row.ok)
			}
		})
	}
}

func TestAnchorFromSeedTakesTheHeadsVersionOnlyWhenTheHeadPassesEachStep(t *testing.T) {
	s := newSeeded(t)
	v := newSeedVerifier(t)
	for _, row := range []struct {
		name   string
		edit   func(*policydoc.Doc)
		seed   func(*Seed)
		signer ssh.Signer
		none   bool
		want   error
	}{
		{name: "a head that passes", edit: func(*policydoc.Doc) {}},
		{name: "no head yet", none: true, want: policydoc.ErrChain},
		{name: "a head that no seed key signed", edit: func(*policydoc.Doc) {}, signer: newSigner(t), want: policydoc.ErrQuorum},
		{name: "a head that has expired", edit: func(d *policydoc.Doc) { d.Expires = seedEpoch.Unix() }, seed: func(s *Seed) { s.Expires = seedEpoch.Unix() }, want: policydoc.ErrExpired},
		{name: "fewer seed keys than its threshold, on a head with other admin keys", edit: func(*policydoc.Doc) {}, seed: func(s *Seed) {
			s.Keys, s.Threshold = append(s.Keys, keyLine(newSigner(t).PublicKey())), 2
		}, want: policydoc.ErrQuorum},
		{name: "another admin key", edit: func(d *policydoc.Doc) {
			d.AdminKeys = policydoc.NewList(d.AdminKeys.At(0), policydoc.AdminKey{Key: keyLine(newSigner(t).PublicKey()), Label: "phone", Kind: "software"})
		}, want: policydoc.ErrInvalid},
		{name: "another routine_ca", edit: func(d *policydoc.Doc) { d.RoutineCA = keyLine(newSigner(t).PublicKey()) }, want: policydoc.ErrInvalid},
		{name: "the vendor's routine CA", edit: func(d *policydoc.Doc) { d.RoutineCAOperator = "" }, want: policydoc.ErrInvalid},
		{name: "another ca_host name", edit: func(d *policydoc.Doc) { d.CAHost.Name = "ca2" }, want: policydoc.ErrInvalid},
		{name: "another relay key", edit: func(d *policydoc.Doc) { d.CAHost.RelayKey = keyLine(newSigner(t).PublicKey()) }, want: policydoc.ErrInvalid},
		{name: "another expires", edit: func(d *policydoc.Doc) { d.Expires++ }, want: policydoc.ErrChain},
	} {
		t.Run(row.name, func(t *testing.T) {
			var h *policydoc.Signed
			if !row.none {
				d := s.doc()
				row.edit(&d)
				signer := row.signer
				if signer == nil {
					signer = s.admin
				}
				signed := head(t, d, signer)
				h = &signed
			}
			seed := s.seed
			seed.Keys = slices.Clone(seed.Keys)
			if row.seed != nil {
				row.seed(&seed)
			}
			a, err := anchorFromSeed(t.Context(), v, serves(h), seed, s.ca.PublicKey(), s.relay.PublicKey(), seedEpoch)
			switch {
			case row.want != nil:
				if !errors.Is(err, row.want) || a.Version != 0 {
					t.Errorf("anchorFromSeed = %+v, %v; want %v", a, err, row.want)
				}
			case err != nil || a.Version != 3 || a.Hash != policydoc.Hash(h.Doc):
				t.Errorf("anchorFromSeed = %+v, %v; want version 3 at the head's hash", a, err)
			}
		})
	}
}

var errLocal = errors.New("a fault of this machine")

func TestASeedBecomesTheAnchorOnlyInAStoreThatHoldsNoRecord(t *testing.T) {
	s := newSeeded(t)
	v := newSeedVerifier(t)
	good := head(t, s.doc(), s.admin)
	bad := s.doc()
	bad.Expires++
	refused := head(t, bad, s.admin)
	for _, row := range []struct {
		name     string
		record   bool
		damaged  bool
		head     policydoc.Signed
		version  uint64
		want     error
		seedKept bool
	}{
		{name: "no record and a head that passes", head: good, version: 3},
		{name: "no record and a head that fails", head: refused, want: ErrNoFirstHead, seedKept: true},
		{name: "no record and a damaged seed", damaged: true, head: good, want: errLocal, seedKept: true},
		{name: "a record", record: true, head: good, version: 5},
	} {
		t.Run(row.name, func(t *testing.T) {
			dir := t.TempDir()
			store := followerstore.New(filepath.Join(dir, headName))
			if row.record {
				held := s.seed.anchor(5, "sha256:"+strings.Repeat("2", 64))
				if err := store.WriteAnchor(t.Context(), held); err != nil {
					t.Fatal(err)
				}
			}
			if err := seedState(t.Context(), dir, s.seed); err != nil {
				t.Fatal(err)
			}
			if row.damaged {
				if err := os.WriteFile(filepath.Join(dir, seedName), []byte("not json"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			h := row.head
			err := anchorIfSeeded(t.Context(), store, dir, v, serves(&h), s.ca.PublicKey(), s.relay.PublicKey(), seedEpoch)
			if (err != nil) != (row.want != nil) || errors.Is(err, ErrNoFirstHead) != errors.Is(row.want, ErrNoFirstHead) {
				t.Errorf("anchorIfSeeded = %v, want %v", err, row.want)
			}
			saved, held, err := store.Load(t.Context())
			if err != nil || held != (row.version != 0) || saved.Anchor.Version != row.version {
				t.Errorf("the record is %+v, held %v (%v); want version %d", saved.Anchor, held, err, row.version)
			}
			if _, err := os.Lstat(filepath.Join(dir, seedName)); errors.Is(err, fs.ErrNotExist) == row.seedKept {
				t.Errorf("the seed is there: %v, want %v", err == nil, row.seedKept)
			}
		})
	}
}
