package keys

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"path/filepath"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/secretstore"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// SealedSealKeyFile holds the private half of the device's seal key, sealed by the same store as [SealedReadKeyFile]. Whoever
// holds it opens every later invite's secret sealed to this device, so it is never kept in a plain file.
const SealedSealKeyFile = "seal-key.sealed"

const plainSealKeyAdvice = "This version refuses a seal key in a plain file, because no key may sit in a plain file, and it never deletes yours. Move it away, and a device whose policy has no seal key for it yet makes its own on the next tilism publish."

// sealKeyDraws is how many seal keys [Admin.drawSealKey] draws before it gives up. A key from a working random source is
// none that a policy holds, so a repeat says the source is broken.
const sealKeyDraws = 3

// errSealKeyTaken is a seal key whose point is a key that the policy already holds, after every draw. A seal key must not be
// the point of another P-256 key of the policy, so that no key both signs and opens seals.
var errSealKeyTaken = errors.New("keys: every seal key that was drawn is the point of a key that the policy holds already, which a working random source never gives, so no seal key was made")

func sealKeyKind(draw func() ([]byte, ssh.PublicKey, error)) sealedKind {
	return sealedKind{"seal key", plainSealKeyAdvice, parseSealKey, draw}
}

// parseSealKey refuses a key that is not ECDSA P-256. The signer only carries the public half to the open-back's comparison
// and never signs.
func parseSealKey(raw []byte) (ssh.Signer, error) {
	s, err := ssh.ParsePrivateKey(raw)
	if err != nil {
		return nil, err
	}
	if t := s.PublicKey().Type(); t != ssh.KeyAlgoECDSA256 {
		return nil, fmt.Errorf("it is a %s key, not %s", t, ssh.KeyAlgoECDSA256)
	}
	return s, nil
}

type sealKeyMaker int

const (
	sealByCLI sealKeyMaker = iota
	// sealBySigner is a device whose own admin key's signer holds its seal key and answers `seal-pub` and `open-seal`: an
	// exec key's helper or the tilism app's callback. The state can't tell the helpers apart.
	sealBySigner
	sealByNobody
)

// sealKeyMaker is decided from every admin key that the state records as this device's own, never from the recovery key. Only
// a device whose own keys are all security keys or key files is this CLI's, so that a state that is unclear never gets a seal
// key that this CLI holds.
func (s State) sealKeyMaker() sealKeyMaker {
	if s.ReadKeyStore == appReadKeyStore {
		return sealBySigner
	}
	cli, unknown := false, false
	for _, k := range s.Keys {
		if !k.hasSigner() {
			continue
		}
		switch k.Signer.Kind {
		case signer.KindExec, signer.KindExecLegacy:
			return sealBySigner
		case signer.KindSK, signer.KindFile:
			cli = true
		default:
			unknown = true
		}
	}
	if !cli || unknown {
		return sealByNobody
	}
	return sealByCLI
}

func (s State) makesSealKey() bool { return s.sealKeyMaker() == sealByCLI }

// SealKeyBySigner is whether the device's seal key is its signer's: its exec key's helper, or the app's callback. tilism then
// never makes or opens the key itself, and every site that records, opens or checks a seal key asks this, so they never
// disagree.
func (s State) SealKeyBySigner() bool { return s.sealKeyMaker() == sealBySigner }

func (a Admin) drawSealKey(taken func(sealKey string) bool) (*ecdh.PrivateKey, error) {
	draw := a.SealKeys
	if draw == nil {
		draw = func() (*ecdh.PrivateKey, error) { return ecdh.P256().GenerateKey(rand.Reader) }
	}
	for range sealKeyDraws {
		k, err := draw()
		if err != nil {
			return nil, fmt.Errorf("keys: the seal key: %w", err)
		}
		if !taken(sealKeyOf(k.PublicKey())) {
			return k, nil
		}
	}
	return nil, errSealKeyTaken
}

// sealKeyPEM is k as an unencrypted OpenSSH private key in PEM form, which the caller clears, and its public half.
func sealKeyPEM(k *ecdh.PrivateKey) ([]byte, ssh.PublicKey, error) {
	scalar := k.Bytes()
	defer clear(scalar)
	ec, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), scalar)
	if err != nil {
		return nil, nil, fmt.Errorf("keys: the seal key: %w", err)
	}
	pub, err := ssh.NewPublicKey(&ec.PublicKey)
	if err != nil {
		return nil, nil, fmt.Errorf("keys: the seal key: %w", err)
	}
	block, err := ssh.MarshalPrivateKey(ec, "")
	if err != nil {
		return nil, nil, fmt.Errorf("keys: the seal key: %w", err)
	}
	raw := pem.EncodeToMemory(block)
	clear(block.Bytes)
	return raw, pub, nil
}

// sealKeyOf is k as a read key's seal_key: the standard padded base64 of its uncompressed point.
func sealKeyOf(k *ecdh.PublicKey) string { return base64.StdEncoding.EncodeToString(k.Bytes()) }

// pointOf is the point of k, in the spelling of a seal key, when k is an ECDSA P-256 key, FIDO or not. It copies
// pkg/policydoc's unexported p256Point, and only a setup, which has no head, rests on this copy alone.
func pointOf(k ssh.PublicKey) (string, bool) {
	c, ok := k.(ssh.CryptoPublicKey)
	if !ok || (k.Type() != ssh.KeyAlgoECDSA256 && k.Type() != ssh.KeyAlgoSKECDSA256) {
		return "", false
	}
	ec, ok := c.CryptoPublicKey().(*ecdsa.PublicKey)
	if !ok {
		return "", false
	}
	p, err := ec.ECDH()
	if err != nil {
		return "", false
	}
	return sealKeyOf(p), true
}

// sealKeyTaken reports a seal key as taken when it is the point of a P-256 key of s, or when head would refuse it as the seal
// key of this device's read key ([policydoc.Encode]). head is nil when there is none yet, as in a setup.
func sealKeyTaken(s State, head *policydoc.Doc) func(sealKey string) bool {
	points := map[string]bool{}
	for _, line := range append([]string{s.ReadKey}, linesOf(s.Keys)...) {
		if k, err := names.KeyLine(line); err == nil {
			if p, ok := pointOf(k); ok {
				points[p] = true
			}
		}
	}
	refuses := func(string) bool { return false }
	if head != nil {
		with := func(sealKey string) error {
			d := *head
			d.ReadKeys = withOwnSealKey(d.ReadKeys, s, sealKey)
			_, err := policydoc.Encode(&d)
			return err
		}
		if with("") == nil {
			refuses = func(sealKey string) bool { return with(sealKey) != nil }
		}
	}
	return func(sealKey string) bool { return points[sealKey] || refuses(sealKey) }
}

func linesOf(keys []Key) []string {
	out := make([]string, len(keys))
	for i, k := range keys {
		out[i] = k.Pub
	}
	return out
}

func withOwnSealKey(reads policydoc.List[policydoc.ReadKey], s State, sealKey string) policydoc.List[policydoc.ReadKey] {
	out := make([]policydoc.ReadKey, 0, reads.Len()+1)
	held := false
	for _, r := range reads.All() {
		if names.SameKey(r.Key, s.ReadKey) {
			r.SealKey, held = sealKey, true
		}
		out = append(out, r)
	}
	if !held {
		out = append(out, policydoc.ReadKey{Key: s.ReadKey, Device: s.SignerLabel(), SealKey: sealKey})
	}
	return policydoc.NewList(out...)
}

// ensureSealKey returns the seal key of the sealed seal key file in dir, making the file with a key that taken does not hold
// when there is none. A file that is there is kept and never replaced, so that a run that a crash cut short before state.json
// recorded the key runs again.
func (a Admin) ensureSealKey(ctx context.Context, dir string, euid int, store secretstore.Store, taken func(string) bool) (string, error) {
	kind := sealKeyKind(func() ([]byte, ssh.PublicKey, error) {
		k, err := a.drawSealKey(taken)
		if err != nil {
			return nil, nil, err
		}
		return sealKeyPEM(k)
	})
	raw, s, err := sealedKey(ctx, filepath.Join(dir, SealedSealKeyFile), kind, euid, store, true)
	clear(raw)
	if err != nil {
		return "", err
	}
	sealKey, ok := pointOf(s.PublicKey())
	switch {
	case !ok:
		return "", fmt.Errorf("keys: the seal key %s is not a P-256 key", filepath.Join(dir, SealedSealKeyFile))
	case taken(sealKey):
		return "", fmt.Errorf("keys: the seal key %s is the point of a key that the policy holds, so it can't be this device's seal key, and nothing records it yet. Move it away and run the command again, which makes another", filepath.Join(dir, SealedSealKeyFile))
	}
	return sealKey, nil
}
