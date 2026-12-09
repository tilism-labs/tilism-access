// Package delegatekey is the host's delegate keys, the ECDSA P-256 keys that `tlmaccess-apply` makes in the host's TPM and
// signs agent certificates with. Only the TPM's wrapped blob of a key is kept, and a blob loads on the TPM that made it
// and on no other.
package delegatekey

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/tpmkey"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

const (
	// MaxKeys is the most keys a host holds: the one that the applied document names, the one that the confirmed
	// document names, and a pending one.
	MaxKeys = 3
	MaxFile = 16 << 10
	maxBlob = 4 << 10
)

// MaxKeys is the max of Set.Keys's tag, since a tag takes no constant. MaxValues holds the set, its list, a pending key
// and [MaxKeys] entries of 4 values each.
var limits = canon.Limits{MaxBytes: MaxFile, MaxDepth: 3, MaxKey: 16, MaxString: maxBlob, MaxEntries: 8, MaxValues: 3 + 4*MaxKeys, MaxHeld: 32 << 10}

var (
	// ErrSet is a file that is not a delegate key set. Its text holds none of the file.
	ErrSet = errors.New("delegatekey: not a delegate key set")
	// ErrDamaged is a blob that loads as another key than its entry says. It is never repaired by making a new key.
	ErrDamaged = errors.New("delegatekey: a blob does not load as the key that the file says it does")
)

type Kept struct {
	Blob string `bundle:"blob"`
	Made int64  `bundle:"made"`
	Pub  string `bundle:"pub"`
}

// Set is state/delegate-keys.json, whole: the keys that the host holds, at most [MaxKeys], and Pending, the public key
// last printed, or "" for none. Pending names a key of Keys.
type Set struct {
	Keys    []Kept `bundle:"keys,omitempty,max=3"`
	Pending string `bundle:"pending,omitempty"`
}

// Decode reads the file's bytes and refuses, with [ErrSet], what is not canonical or not written the way [Encode]
// writes it, a field that the format lacks, a bad blob or key line, the same key twice, or a pending key that no entry
// holds.
func Decode(raw []byte) (Set, error) {
	s, err := canon.DecodeChecked(raw, limits, Set.validate)
	if err != nil {
		return Set{}, fmt.Errorf("%w: %w", ErrSet, err)
	}
	return s, nil
}

// Encode refuses what Decode would refuse, so that the file is never one that the next run takes for damage.
func Encode(s Set) ([]byte, error) {
	b, err := canon.Encode(&s)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSet, err)
	}
	if _, err := Decode(b); err != nil {
		return nil, err
	}
	return b, nil
}

// Parsed is the TPM's blob that k holds. The base64 must be the padded standard form, since the decoder would ignore
// a line break and allow a second spelling.
func (k Kept) Parsed() (tpmkey.Blob, error) {
	raw, err := base64.StdEncoding.DecodeString(k.Blob)
	if err != nil || base64.StdEncoding.EncodeToString(raw) != k.Blob {
		return tpmkey.Blob{}, errors.New("a blob is not standard base64")
	}
	return tpmkey.ParseBlob(raw)
}

func (s Set) validate() error {
	seen := map[string]bool{}
	for _, k := range s.Keys {
		if _, err := k.Parsed(); err != nil {
			return err
		}
		pub, err := names.KeyLine(k.Pub)
		switch {
		case err != nil:
			return fmt.Errorf("pub: %w", err)
		case !names.DelegateKey.Allows(pub):
			return fmt.Errorf("a pub of type %s, which is not %s", canon.Quote([]byte(pub.Type())), names.DelegateKey.Wanted())
		case seen[k.Pub]:
			return errors.New("2 entries hold the same key")
		case k.Made < 0:
			return errors.New("a key made before 1970")
		}
		seen[k.Pub] = true
	}
	if s.Pending != "" && !seen[s.Pending] {
		return errors.New("pending names a key that no entry holds")
	}
	return nil
}

// Named reports whether the key line names a key of a delegation, in any of grants, that signs certificates, matching by
// key and not by text. A line that does not parse as 1 key is an error and never false, because a caller that drops what
// no document names would otherwise destroy a key that it could not read.
func Named(line string, grants ...bundle.Grants) (bool, error) {
	held, err := names.KeyLine(line)
	if err != nil {
		return false, fmt.Errorf("a key line that does not parse: %w", err)
	}
	for _, g := range grants {
		keys, _ := bundle.NamespaceKeys(g, bundle.NamespaceRevokeDelegated)
		if slices.ContainsFunc(keys, func(k ssh.PublicKey) bool { return bytes.Equal(k.Marshal(), held.Marshal()) }) {
			return true, nil
		}
	}
	return false, nil
}

// NamedOf stops at the first error and returns none of the lines, so that a caller never keeps or drops by a part of
// the answer.
func NamedOf(lines []string, grants ...bundle.Grants) ([]string, error) {
	var named []string
	for _, l := range lines {
		ok, err := Named(l, grants...)
		if err != nil {
			return nil, err
		}
		if ok {
			named = append(named, l)
		}
	}
	return named, nil
}

func (s Set) Pubs() []string {
	pubs := make([]string, len(s.Keys))
	for i, k := range s.Keys {
		pubs[i] = k.Pub
	}
	return pubs
}

// Keep is s without the keys that no delegation names and that do not wait: a key stays when its line is in named or
// when it is the pending key. A pending key is kept whether or not a document names it yet, because a key that is
// destroyed cannot be named later.
func Keep(s Set, named []string) Set {
	s.Keys = slices.DeleteFunc(slices.Clone(s.Keys), func(k Kept) bool { return k.Pub != s.Pending && !slices.Contains(named, k.Pub) })
	return s
}

// Fingerprint is the SHA256 fingerprint of the key that line holds, for a log that must name a key and never hold it.
func Fingerprint(line string) string {
	pub, err := names.KeyLine(line)
	if err != nil {
		return "an unreadable key"
	}
	return ssh.FingerprintSHA256(pub)
}

// Rotate is the set that holds a new pending key and the keys that named lists, and that key's public key. The key that was pending is
// dropped unless named lists it, so that a key which the owner never saw is replaced by the next rotation.
func Rotate(ctx context.Context, chip tpmkey.Chip, s Set, named []string, now time.Time) (Set, ssh.PublicKey, error) {
	s.Pending = ""
	return appendKey(ctx, chip, Keep(s, named), now)
}

// Ensure is the key that the host prints in its enrol answer, and the set that holds it. A pending key that the chip
// refuses with [tpmkey.ErrLoad] is replaced and reported, since the key that the last `enroll` printed is gone, and a key
// that is not pending is never removed. It returns [ErrDamaged] for a pending blob that loads as another key than its
// entry names.
func Ensure(ctx context.Context, chip tpmkey.Chip, s Set, now time.Time) (_ Set, _ ssh.PublicKey, replaced bool, _ error) {
	if s.Pending != "" {
		pub, err := loadPending(ctx, chip, s)
		switch {
		case err == nil:
			return s, pub, false, nil
		case !errors.Is(err, tpmkey.ErrLoad):
			return Set{}, nil, false, err
		}
		s.Keys = slices.DeleteFunc(slices.Clone(s.Keys), func(k Kept) bool { return k.Pub == s.Pending })
		s.Pending = ""
		replaced = true
	}
	s, pub, err := appendKey(ctx, chip, s, now)
	if err != nil {
		return Set{}, nil, false, err
	}
	return s, pub, replaced, nil
}

func appendKey(ctx context.Context, chip tpmkey.Chip, s Set, now time.Time) (Set, ssh.PublicKey, error) {
	if len(s.Keys) >= MaxKeys {
		return Set{}, nil, fmt.Errorf("the host holds %d delegate keys already, and the most is %d", len(s.Keys), MaxKeys)
	}
	k, blob, err := tpmkey.Create(ctx, chip)
	if err != nil {
		return Set{}, nil, err
	}
	defer func() { _ = k.Close() }()
	raw, err := blob.Marshal()
	if err != nil {
		return Set{}, nil, err
	}
	pub := line(k.PublicKey())
	s.Keys = append(slices.Clip(s.Keys), Kept{Blob: base64.StdEncoding.EncodeToString(raw), Made: now.Unix(), Pub: pub})
	s.Pending = pub
	return s, k.PublicKey(), nil
}

func loadPending(ctx context.Context, chip tpmkey.Chip, s Set) (ssh.PublicKey, error) {
	i := slices.IndexFunc(s.Keys, func(k Kept) bool { return k.Pub == s.Pending })
	if i < 0 {
		return nil, fmt.Errorf("%w: pending names no entry", ErrSet)
	}
	blob, err := s.Keys[i].Parsed()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSet, err)
	}
	k, err := tpmkey.Load(ctx, chip, blob)
	if err != nil {
		return nil, err
	}
	defer func() { _ = k.Close() }()
	if line(k.PublicKey()) != s.Pending {
		return nil, ErrDamaged
	}
	return k.PublicKey(), nil
}

func line(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }
