package agentdir

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/daemon"
	"github.com/tilism-labs/tilism-access/internal/followerstore"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const (
	// HeadFile is the record of the policy chain that the agent follows, in the agent directory. It is the file of
	// [followerstore].
	HeadFile = "head.json"

	// scratchDir is where the verifier of the policy's signatures works, inside the private agent directory, because the
	// verifier refuses a scratch directory that another user can enter.
	scratchDir = "scratch"

	// maxAdvances is how many calls of [policydoc.Follower.Advance] one run makes, so a run catches up over 1,024 versions
	// at most. An agent that is further behind is told to run again and goes on from the last version that was saved.
	maxAdvances = 16
)

// ErrNotInHead is a verified policy that holds no agent with this agent's key. It means that the agent is not approved, not
// that anything is broken.
var ErrNotInHead = errors.New("agentdir: the owner's policy holds no agent with this agent's key. The owner has not approved this agent yet, or has revoked it")

var errNoService = errors.New("agentdir: agent.json names no tenant and coordination service yet, so there is no policy to follow. Run tilism init agent")

// Follow brings the agent's follower to the newest head of its owner's policy and returns it verified. The caller holds the
// agent lock, or the ensure lock for `ensure`, and a race lost to [followerstore.Store.Save]'s compare is retried once from the
// winner's head. An anchor in agent.json that is behind the one that head.json holds is [policydoc.ErrChain], so a new token
// cannot move the agent back.
func Follow(ctx context.Context, dir string, read coordinator.Signer, now time.Time) (policydoc.Parsed, error) {
	head, err := follow(ctx, dir, read, now, maxAdvances)
	if errors.Is(err, policydoc.ErrChain) {
		head, err = follow(ctx, dir, read, now, maxAdvances)
	}
	return head, err
}

func follow(ctx context.Context, dir string, read coordinator.Signer, now time.Time, maxCalls int) (policydoc.Parsed, error) {
	rec, service, err := recordService(dir)
	if err != nil {
		return policydoc.Parsed{}, err
	}
	fetch := fetcher(service, rec.Tenant, read)
	store := followerstore.New(filepath.Join(dir, HeadFile))
	if err := enrol(ctx, store, fetch, rec.Tenant, *rec.Anchor); err != nil {
		return policydoc.Parsed{}, err
	}
	v, err := daemon.OpenVerifier(ctx, filepath.Join(dir, scratchDir))
	if err != nil {
		return policydoc.Parsed{}, err
	}
	f, err := policydoc.NewFollower(ctx, v, fetch, store)
	if err != nil {
		return policydoc.Parsed{}, fmt.Errorf("agentdir: the policy can't be followed: %w", err)
	}
	for more, calls := true, 0; more; calls++ {
		if calls == maxCalls {
			return policydoc.Parsed{}, fmt.Errorf("agentdir: the owner's policy is more than %d versions ahead of this agent's copy. Run the command again, which goes on from the last version that was saved", maxCalls*policydoc.MaxWalk)
		}
		if more, err = f.Advance(ctx, now); err != nil {
			return policydoc.Parsed{}, fmt.Errorf("agentdir: the policy can't be followed: %w", err)
		}
	}
	head, ok, err := f.Head(now)
	switch {
	case err != nil:
		return policydoc.Parsed{}, fmt.Errorf("agentdir: the policy can't be read: %w", err)
	case !ok:
		return policydoc.Parsed{}, errors.New("agentdir: the follower holds no policy after it advanced")
	}
	if err := checkTenant(head.Doc().Tenant, rec.Tenant); err != nil {
		return policydoc.Parsed{}, err
	}
	return head, nil
}

// FollowAs is [Follow] under the read token of key, the agent's own key, and then [Self] on the head that it verified. A policy
// that does not hold key is [ErrNotInHead]; the caller holds the agent lock, or the ensure lock for `ensure`.
func FollowAs(ctx context.Context, dir string, key *keys.AgentKey, now time.Time) (policydoc.Parsed, string, error) {
	head, err := Follow(ctx, dir, key.Read, now)
	if err != nil {
		return policydoc.Parsed{}, "", err
	}
	name, err := Self(head, key.PublicKey())
	if err != nil {
		return policydoc.Parsed{}, "", err
	}
	return head, name, nil
}

// Self is the name of the agent of head whose key is key, the 1 place that an agent learns its own name: never from its
// token, its invite or the coordination service, because only a verified policy is the owner's word. A head that holds none
// is [ErrNotInHead].
func Self(head policydoc.Parsed, key ssh.PublicKey) (string, error) {
	for agent := range head.Doc().Agents.All() {
		pub, err := names.KeyLine(agent.Value.Key)
		if err != nil {
			return "", fmt.Errorf("agentdir: the key of agent %q in the policy: %w", agent.Name, err)
		}
		if bytes.Equal(pub.Marshal(), key.Marshal()) {
			return agent.Name, nil
		}
	}
	return "", ErrNotInHead
}

// checkAnchor refuses an anchor that names no document. [Record.Check] runs it on every record that is read or written, so it
// runs before any call, because an anchor with no hash admits any document of version 1 ([policydoc.CheckFirst]).
func checkAnchor(a Anchor) error {
	if a.Version == 0 || !names.ValidPreviousHash(a.Hash) {
		return fmt.Errorf("agentdir: the anchor is version %d with hash %q, and an anchor is a version and the sha256: hash of its document", a.Version, a.Hash)
	}
	return nil
}

func recordService(dir string) (Record, *svc.Service, error) {
	rec, err := Load(dir)
	switch {
	case err != nil:
		return Record{}, nil, err
	case rec.Tenant == "" || rec.Service == nil:
		return Record{}, nil, errNoService
	}
	service, err := svc.New(rec.Service.URL, rec.Service.Pin, "", "")
	if err != nil {
		return Record{}, nil, fmt.Errorf("agentdir: the service that %s records: %w", RecordFile, err)
	}
	return rec, service, nil
}

func fetcher(service *svc.Service, tenant string, read coordinator.Signer) policydoc.Fetch {
	return func(ctx context.Context, version uint64) (policydoc.Signed, bool, error) {
		entry, ok, err := coordinator.AgentGetPolicy(ctx, service, tenant, read, version)
		if err != nil {
			return policydoc.Signed{}, false, fmt.Errorf("the coordination service could not be asked for policy version %d: %w", version, err)
		}
		return policydoc.Signed{Doc: entry.GetObject(), Sigs: entry.GetSigs()}, ok, nil
	}
}

// enrol writes the anchor a to store unless the record already holds it, from the document of that version, which must hash
// to a.Hash and belong to tenant. It writes nothing when the fetch or any check fails, so a crash after it leaves a record
// that the next run advances from.
func enrol(ctx context.Context, store *followerstore.Store, fetch policydoc.Fetch, tenant string, a Anchor) error {
	saved, ok, err := store.Load(ctx)
	if err != nil {
		return err
	}
	if ok && saved.Anchor.Version == a.Version && saved.Anchor.Hash == a.Hash {
		return nil
	}
	s, ok, err := fetch(ctx, a.Version)
	switch {
	case err != nil:
		return err
	case !ok:
		return fmt.Errorf("agentdir: the coordination service holds no policy version %d, which the join token names", a.Version)
	}
	if got := policydoc.Hash(s.Doc); got != a.Hash {
		return fmt.Errorf("agentdir: the coordination service served a document for version %d that hashes to %s, and the join token names %s: %w", a.Version, got, a.Hash, policydoc.ErrChain)
	}
	draft, err := policydoc.ParseDraft(s.Doc)
	if err != nil {
		return fmt.Errorf("agentdir: the policy that the join token names: %w", err)
	}
	doc := draft.DraftDoc()
	if err := checkTenant(doc.Tenant, tenant); err != nil {
		return err
	}
	anchor := policydoc.Anchor{Threshold: int(doc.AdminThreshold), Version: a.Version, Hash: a.Hash} //nolint:gosec // G115: the threshold is at most 15
	for _, k := range doc.AdminKeys.All() {
		anchor.Keys = append(anchor.Keys, k.Key)
	}
	return store.WriteAnchor(ctx, anchor)
}

// checkTenant refuses a policy of another tenant. The chain keeps the tenant of its first document, so the document that the
// anchor names and the head that the walk ends on are the 2 that need the check.
func checkTenant(got, want string) error {
	if got != want {
		return fmt.Errorf("agentdir: the policy belongs to tenant %q, and this agent directory is for tenant %q", got, want)
	}
	return nil
}
