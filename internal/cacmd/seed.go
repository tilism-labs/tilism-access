package cacmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/followerstore"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// seedName is the seed of a CA that a server started by its applied grants document. Only [Init] writes it, and only while
// the store holds no record.
const seedName = "seed.json"

// maxSeed bounds the [Seed] that [ReadSeed] reads: at most 16 admin keys of 1 KiB each, with the room that JSON adds.
const maxSeed = 64 << 10

// Seed is what a start hands the CA to write its own anchor from: the admin keys, the threshold and the expires of the
// grants document that the server applied, and the server's name, which the head's ca_host must give. The CA takes the
// version and the hash from the head itself.
type Seed struct {
	Keys      []string `json:"keys"`
	Threshold int      `json:"threshold"`
	Expires   int64    `json:"expires"`
	Server    string   `json:"server"`
}

// Check refuses a seed that no head could pass: keys and a threshold that [policydoc.CheckAnchor] refuses, an expires that
// no document has, and a server that is no host name.
func (s Seed) Check() error {
	if err := policydoc.CheckAnchor(s.anchor(0, "")); err != nil {
		return err
	}
	if s.Expires <= 0 || !names.ValidHost(s.Server) {
		return fmt.Errorf("%w: the seed has no expires, or a server that is no host name", ErrConfig)
	}
	return nil
}

func (s Seed) anchor(version uint64, hash string) policydoc.Anchor {
	return policydoc.Anchor{Keys: s.Keys, Threshold: s.Threshold, Version: version, Hash: hash}
}

// ReadSeed reads the [Seed] that --init takes on its standard input, the 1 JSON object and nothing after it.
func ReadSeed(r io.Reader) (Seed, error) {
	var s Seed
	return s, readJSON(r, "seed", maxSeed, &s)
}

// seedState gives the CA's state the seed when its store holds no record, and keeps a record that is there, so that a CA
// that was stopped is never moved below the head that it holds. A seed that is there already is replaced.
func seedState(ctx context.Context, stateDir string, seed Seed) error {
	if err := seed.Check(); err != nil {
		return err
	}
	switch _, held, err := followerstore.New(filepath.Join(stateDir, headName)).Load(ctx); {
	case err != nil:
		return err
	case held:
		return nil
	}
	raw, err := json.Marshal(seed)
	if err != nil {
		return fmt.Errorf("seed: %w", err)
	}
	return localstate.WriteFile(filepath.Join(stateDir, seedName), raw)
}

func loadSeed(stateDir string) (Seed, bool, error) {
	raw, err := os.ReadFile(filepath.Join(stateDir, seedName)) //nolint:gosec // G304: a file of the CA's own directory, which checkDir judged
	switch {
	case errors.Is(err, os.ErrNotExist):
		return Seed{}, false, nil
	case err != nil:
		return Seed{}, false, fmt.Errorf("seed: %w", err)
	}
	s, err := ReadSeed(bytes.NewReader(raw))
	if err == nil {
		err = s.Check()
	}
	return s, err == nil, err
}

// ErrNoFirstHead is a CA whose seed passes no first head yet: the coordinator serves none, or one that fails a step of
// [anchorFromSeed]. Only a new head or a new seed puts it right, so the binary exits with a code that the unit does not
// restart on.
var ErrNoFirstHead = errors.New("cacmd: the coordinator serves no first head that this CA's seed passes")

// anchorIfSeeded writes the anchor of the seed into store when store holds no record, from the first head that fetch
// serves, and then removes the seed. A head that fails a step writes nothing and is [ErrNoFirstHead], so that the CA signs
// nothing until a head passes, and a record or a seed that can't be read or written is not [ErrNoFirstHead].
func anchorIfSeeded(ctx context.Context, store *followerstore.Store, stateDir string, v sigdoc.Verifier, fetch FetchHead, caPub, relayPub ssh.PublicKey, now time.Time) error {
	if _, held, err := store.Load(ctx); err != nil || held {
		return err
	}
	seed, ok, err := loadSeed(stateDir)
	if err != nil || !ok {
		return err
	}
	a, err := anchorFromSeed(ctx, v, fetch, seed, caPub, relayPub, now)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNoFirstHead, err)
	}
	if err := store.WriteAnchor(ctx, a); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(stateDir, seedName)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("seed: %w", err)
	}
	return nil
}

// FetchHead returns the coordinator's head, and ok false when it holds none.
type FetchHead func(ctx context.Context) (s policydoc.Signed, ok bool, err error)

// anchorFromSeed is the anchor that a CA writes from its seed and the first head that the coordinator serves, checking in
// order the head's first-document rules, its admin keys and threshold, its routine CA, its ca_host and its expires. Steps
// 2 to 4 are [policydoc.ErrInvalid] and step 5 [policydoc.ErrChain]. The signatures are verified before a byte is parsed.
func anchorFromSeed(ctx context.Context, v sigdoc.Verifier, fetch FetchHead, seed Seed, caPub, relayPub ssh.PublicKey, now time.Time) (policydoc.Anchor, error) {
	signed, ok, err := fetch(ctx)
	switch {
	case err != nil:
		return policydoc.Anchor{}, fmt.Errorf("the first head: %w", err)
	case !ok:
		return policydoc.Anchor{}, fmt.Errorf("the coordinator holds no policy head yet: %w", policydoc.ErrChain)
	}
	keys, err := keyLines(seed.Keys)
	if err != nil {
		return policydoc.Anchor{}, err
	}
	head, err := policydoc.Admit(ctx, v, keys, 1, signed)
	if errors.Is(err, sshsig.ErrUntrustedKey) {
		err = fmt.Errorf("%w: %w", policydoc.ErrQuorum, err)
	}
	if err != nil {
		return policydoc.Anchor{}, fmt.Errorf("the first head: %w", err)
	}
	if err := firstHeadRules(head, seed, keys, now); err != nil {
		return policydoc.Anchor{}, fmt.Errorf("the first head: %w", err)
	}
	a := seed.anchor(head.Doc().Version, head.Hash())
	if err := policydoc.CheckFirst(head, a, now); err != nil {
		return policydoc.Anchor{}, fmt.Errorf("the first head: %w", err)
	}
	d := head.Doc()
	switch {
	case d.RoutineCAOperator != names.OperatorCustomer || !names.LineIsKey(d.RoutineCA, caPub):
		return policydoc.Anchor{}, fmt.Errorf("%w: the first head's routine_ca is not this CA's key under the customer", policydoc.ErrInvalid)
	case d.CAHost.Name != seed.Server || !names.LineIsKey(d.CAHost.RelayKey, relayPub):
		return policydoc.Anchor{}, fmt.Errorf("%w: the first head's ca_host does not name %s with this CA's relay key", policydoc.ErrInvalid, seed.Server)
	case d.Expires != seed.Expires:
		return policydoc.Anchor{}, fmt.Errorf("%w: the first head's expires is not the applied grants document's, so it is not the head that compiled it", policydoc.ErrChain)
	}
	return a, nil
}

// firstHeadRules checks rules 2 to 4 of a first document against the seed's keys and threshold. It reads the head's expiry
// because no device recorded this head, and counts only the signers among the seed's keys, so that a key that only the head
// lists never meets the seed's threshold.
func firstHeadRules(head policydoc.Parsed, seed Seed, keys []ssh.PublicKey, now time.Time) error {
	if exp := time.Unix(head.Doc().Expires, 0); !now.Before(exp) {
		return fmt.Errorf("%w: it expired at %s", policydoc.ErrExpired, exp.UTC().Format(time.RFC3339))
	}
	if got := signedBy(head.Keys(), keys); got < seed.Threshold {
		return fmt.Errorf("%w: %d keys of the applied document signed it, and its threshold is %d", policydoc.ErrQuorum, got, seed.Threshold)
	}
	return nil
}

// signedBy is how many of keys are among signers, compared by wire encoding.
func signedBy(signers, keys []ssh.PublicKey) int {
	n := 0
	for _, k := range keys {
		if slices.ContainsFunc(signers, func(s ssh.PublicKey) bool { return bytes.Equal(s.Marshal(), k.Marshal()) }) {
			n++
		}
	}
	return n
}

func keyLines(lines []string) ([]ssh.PublicKey, error) {
	keys := make([]ssh.PublicKey, 0, len(lines))
	for i, line := range lines {
		k, err := names.KeyLine(line)
		if err != nil {
			return nil, fmt.Errorf("seed key %d: %w", i, err)
		}
		keys = append(keys, k)
	}
	return keys, nil
}
