package cahosted

import (
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// Want is what a policy document must give a pending key for the hosted CA to take it as its anchor at a version.
type Want struct {
	Anchor     policydoc.Anchor
	Key, Relay ssh.PublicKey
}

// Find walks down from the tenant's stored head, at version head, for the document that makes w's key current, and returns
// its anchor, or ok false when none does. A version that fails to verify or a step is skipped, and the walk stops at the
// first that verifies without naming the key. An error is no verdict, and the caller tries again at the next Poll.
func Find(ctx context.Context, v sigdoc.Verifier, fetch policydoc.Fetch, w Want, head uint64, now time.Time) (anchor policydoc.Anchor, ok bool, err error) {
	keys, err := anchorKeys(w.Anchor)
	if err != nil {
		return policydoc.Anchor{}, false, err
	}
	for below := uint64(0); below <= policydoc.MaxWalk && below < head; below++ {
		version := head - below
		signed, held, err := fetch(ctx, version)
		switch {
		case err != nil:
			return policydoc.Anchor{}, false, fmt.Errorf("cahosted: fetch version %d: %w", version, err)
		case !held:
			return policydoc.Anchor{}, false, nil
		}
		p, err := policydoc.Admit(ctx, v, keys, 1, signed)
		switch {
		case errors.Is(err, sshsig.ErrCannotVerify) || ctx.Err() != nil:
			return policydoc.Anchor{}, false, fmt.Errorf("cahosted: verify version %d: %w", version, err)
		case err != nil:
			continue
		case !names.LineIsKey(p.Doc().RoutineCA, w.Key):
			return policydoc.Anchor{}, false, nil
		}
		at := policydoc.Anchor{Keys: w.Anchor.Keys, Threshold: w.Anchor.Threshold, Version: version, Hash: p.Hash()}
		if policydoc.CheckFirst(p, at, now) == nil && namesHostedCA(p.Doc(), w) {
			return at, true, nil
		}
	}
	return policydoc.Anchor{}, false, nil
}

// namesHostedCA reports whether the document's routine CA is the pending key and the vendor holds it, which is an absent
// routine_ca_operator, and its ca_host is the reserved name with the vendor relay key.
func namesHostedCA(d policydoc.Doc, w Want) bool {
	return d.RoutineCAOperator == "" && names.LineIsKey(d.RoutineCA, w.Key) &&
		d.CAHost.Name == names.HostedCAHost && names.LineIsKey(d.CAHost.RelayKey, w.Relay)
}

func anchorKeys(a policydoc.Anchor) ([]ssh.PublicKey, error) {
	keys := make([]ssh.PublicKey, 0, len(a.Keys))
	for i, line := range a.Keys {
		k, err := names.KeyLine(line)
		if err != nil {
			return nil, fmt.Errorf("cahosted: anchor key %d: %w", i, err)
		}
		keys = append(keys, k)
	}
	return keys, nil
}
