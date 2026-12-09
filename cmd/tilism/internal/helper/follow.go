package helper

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// `follow` moves the baseline across the policy entries that another device published and holds the bases of the next
// publish's bundles. It signs nothing, and its answer carries what the app stores.

const (
	followAnswer  = "refusing to follow"
	followFraming = "bad follow framing"
)

var followCaps = map[string]int{policydoc.Namespace: 64, bundle.NamespaceGrants: 1024, bundle.NamespaceGrantsDelegated: 1024}

type followEntry struct {
	namespace string
	signed    policydoc.Signed
}

// crossed is a version that the walk stored. Change and Details are empty until the helper describes a change of a
// policy.
type crossed struct {
	Version uint64   `json:"version"`
	Hash    string   `json:"hash"`
	Change  string   `json:"change,omitempty"`
	Details []detail `json:"details,omitempty"`
}

type versionHash struct {
	Version uint64 `json:"version"`
	Hash    string `json:"hash"`
}

type base struct {
	Server string `json:"server"`
	Head   head   `json:"head"`
}

type baseline struct {
	Head   head   `json:"head"`
	Origin origin `json:"origin"`
}

// followed is the answer of `follow`: the baseline after the call, what it crossed and replaced, the bases it holds,
// and either the answer line or the refusal, which leaves stored what the steps before it stored.
type followed struct {
	Baseline       *baseline    `json:"baseline,omitempty"`
	BaselineTenant string       `json:"baseline_tenant,omitempty"`
	Moved          bool         `json:"moved"`
	Crossed        []crossed    `json:"crossed,omitempty"`
	Replaced       *versionHash `json:"replaced,omitempty"`
	Bases          []base       `json:"bases,omitempty"`
	FromAnchor     *anchor      `json:"from_anchor,omitempty"`
	Refusal        string       `json:"refusal,omitempty"`
	Answer         string       `json:"answer,omitempty"`
}

type trusted struct {
	doc  policydoc.Doc
	head head
	from origin
}

func (h trusted) hash() string { return "sha256:" + hex.EncodeToString(h.head.Hash[:]) }

func (o origin) unmatched() bool { return o.Kind == "recovery" && !o.Matched }

// verifierOnce makes the verifier of both checks the first time a signature needs it, so that a request with no
// entry to verify never runs its probe.
type verifierOnce = func() (*sshsig.OpenSSHVerifier, error)

func (c *call) follow() *followed {
	f := &followed{}
	h, err := c.walk(f)
	if h != nil {
		f.Baseline, f.BaselineTenant = &baseline{h.head, h.from}, h.doc.Tenant
		if c.Anchor != nil {
			f.FromAnchor = c.Anchor
		}
	} else if c.Anchor == nil && c.Policy != nil && c.Origin != nil {
		f.Baseline = &baseline{*c.Policy, *c.Origin}
	}
	switch {
	case err != nil:
		f.Refusal = err.Error()
	case f.Baseline != nil:
		word := "policy"
		if f.Baseline.Origin.unmatched() {
			word = "recovery"
		}
		f.Answer = fmt.Sprintf("%s %d sha256:%x", word, f.Baseline.Head.Version, f.Baseline.Head.Hash)
	case c.Anchor != nil:
		f.Answer = fmt.Sprintf("anchor %d sha256:%x", c.Anchor.Version, c.Anchor.Hash)
	default:
		f.Answer = "policy none"
	}
	return f
}

func entries(stdin []byte) (policies, grants []followEntry, ok bool) {
	all, ok := chunks(stdin, 2*(followCaps[policydoc.Namespace]+followCaps[bundle.NamespaceGrants]))
	if !ok || len(stdin) > followLimit || len(all)%2 != 0 {
		return nil, nil, false
	}
	for i := 0; i < len(all); i += 2 {
		sigs, ok := chunks(all[i+1], sshsig.MaxSignatures)
		if !ok || len(sigs) == 0 {
			return nil, nil, false
		}
		ns := ""
		for _, s := range sigs {
			n, err := sshsig.Namespace(s)
			if err != nil || len(s) > maxSignature || (ns != "" && n != ns) || followCaps[n] == 0 {
				return nil, nil, false
			}
			ns = n
		}
		e := followEntry{ns, policydoc.Signed{Doc: all[i], Sigs: sigs}}
		if ns == policydoc.Namespace {
			policies = append(policies, e)
		} else {
			grants = append(grants, e)
		}
		if (ns == policydoc.Namespace && len(grants) > 0) || len(policies) > followCaps[policydoc.Namespace] ||
			len(grants) > followCaps[bundle.NamespaceGrants] || grants != nil && grants[0].namespace != bundle.NamespaceGrants {
			return nil, nil, false
		}
	}
	return policies, grants, true
}

// walk keeps in f what each step stored, and returns the baseline that the steps that passed leave, nil for none, with
// the error of the step that failed.
func (c *call) walk(f *followed) (*trusted, error) {
	policies, grants, ok := entries(c.Stdin)
	if !ok {
		return nil, refusal{followFraming}
	}
	empty := len(policies)+len(grants) == 0
	var h *trusted
	switch {
	case c.Anchor != nil && empty:
		return nil, nil
	case c.Anchor != nil:
		var err error
		if h, policies, err = c.takeAnchor(f, policies); err != nil {
			return nil, err
		}
	case c.Policy != nil:
		doc, err := openPolicy(*c.Policy)
		if err != nil {
			return nil, reanswer(err, followAnswer)
		}
		o := origin{Kind: "followed"}
		if c.Origin != nil {
			o = *c.Origin
		}
		h = &trusted{*doc, *c.Policy, o}
	case !empty:
		return nil, refuse(followAnswer, "this helper holds no baseline, so it has no keys to verify the first entry with")
	default:
		return nil, nil
	}
	verifier := sync.OnceValues(func() (*sshsig.OpenSSHVerifier, error) {
		return sshsig.NewVerifierWithSecondCheck(context.Background(), secondCheck{c})
	})
	for _, e := range policies {
		if err := take(f, h, e, verifier); err != nil {
			return h, err
		}
	}
	if !h.from.unmatched() && len(grants) > 0 {
		f.Bases = bases(h.doc, grants, verifier)
	}
	return h, nil
}

// takeAnchor takes the first policy entry as the anchor's, with no signature.
func (c *call) takeAnchor(f *followed, policies []followEntry) (*trusted, []followEntry, error) {
	a := c.Anchor
	stop := func(s string) (*trusted, []followEntry, error) {
		return nil, nil, refuse(followAnswer, "the anchor's policy version %d %s", a.Version, s)
	}
	if len(policies) == 0 {
		return stop("is not in the request, which has no policy entry")
	}
	raw := policies[0].signed.Doc
	if sha256.Sum256(raw) != a.Hash {
		return stop("is not the first policy entry, whose bytes hash to another hash")
	}
	d, err := policydoc.ParseDraft(raw)
	switch {
	case err != nil:
		return stop("has its hash in the first policy entry, which is not a policy document that the reader accepts, " +
			err.Error())
	case d.DraftDoc().Version != a.Version:
		return stop("has its hash in the first policy entry, which is a policy at another version")
	case d.DraftDoc().Tenant != a.Tenant:
		return stop("has its hash in the first policy entry, which is a policy for another tenant than the anchor's")
	}
	f.Moved = true
	return &trusted{d.DraftDoc(), head{Version: a.Version, Hash: a.Hash, Document: raw}, origin{Kind: "followed"}}, policies[1:], nil
}

// take handles 1 policy entry: one at the baseline's hash matches it, one below it is skipped, one at its version is a
// fork unless it replaces this helper's own unmatched version, and any other is the version after it.
func take(f *followed, h *trusted, e followEntry, verifier verifierOnce) error {
	v := h.head.Version
	if sha256.Sum256(e.signed.Doc) == h.head.Hash {
		h.from.Matched = h.from.Kind != "followed"
		return nil
	}
	claimed := v + 1
	if d, err := policydoc.ParseDraft(e.signed.Doc); err == nil {
		claimed = d.DraftDoc().Version
	}
	switch o := h.from; {
	case claimed < v:
		return nil
	case o.unmatched():
		return refuse(followAnswer, "unconfirmed recovery at %d", v)
	case claimed > v:
		return advance(f, h, h, v+1, e, verifier)
	case o.Kind != "signed" || o.Before == nil || o.Matched || v < 2:
		return refuse(followAnswer, "fork at %d", v)
	}
	doc, err := openPolicy(*h.from.Before)
	if err != nil {
		return reanswer(err, followAnswer)
	}
	own := versionHash{v, h.hash()}
	if err := advance(f, h, &trusted{*doc, *h.from.Before, origin{}}, v, e, verifier); err != nil {
		return err
	}
	f.Replaced = &own
	return nil
}

// advance verifies e as the version after from and checks it against from as a fetched version is checked, and on a
// pass stores it in h. A refusal names version.
func advance(f *followed, h, from *trusted, version uint64, e followEntry, verifier verifierOnce) error {
	stop := func(format string, args ...any) error {
		return refuse(followAnswer, "policy version %d "+format, append([]any{version}, args...)...)
	}
	v, err := verifier()
	var p policydoc.Parsed
	if err == nil {
		p, err = policydoc.Admit(context.Background(), v, policydoc.NamespaceKeys(from.doc), 1, e.signed)
	}
	if err != nil {
		return stop("is refused: %v", err)
	}
	next := p.Doc()
	switch {
	case next.Tenant != from.doc.Tenant:
		return stop("is for another tenant than the version before it")
	case next.Version != from.head.Version+1:
		return stop("is missing")
	case next.Previous != from.hash():
		return stop("does not name the hash of the version before it")
	}
	if err := policydoc.Shortfall(from.doc, next, p.Keys()); err != nil {
		return stop("is refused: %v", err)
	}
	r, _ := policyReport(&from.doc, next)
	change := changes(r, "version "+strconv.FormatUint(from.head.Version, 10))
	*h = trusted{next, head{Version: next.Version, Hash: sha256.Sum256(p.Bytes()), Document: p.Bytes()}, origin{Kind: "followed"}}
	f.Moved, f.Crossed = true, append(f.Crossed, crossed{Version: next.Version, Hash: h.hash(), Change: change, Details: r.details()})
	return nil
}

// bases gives each server its base from the last run of grants entries, an owner document and the delegated ones after
// it, that bundle.CheckRun passes under the baseline.
func bases(d policydoc.Doc, grants []followEntry, verifier verifierOnce) []base {
	v, err := verifier()
	if err != nil {
		return nil
	}
	out := make([]base, 0, len(grants))
	for start := 0; start < len(grants); {
		end := start + 1
		for end < len(grants) && grants[end].namespace == bundle.NamespaceGrantsDelegated {
			end++
		}
		if b, ok := runBase(v, d, grants[start:end]); ok {
			if i := slices.IndexFunc(out, func(x base) bool { return x.Server == b.Server }); i >= 0 {
				out[i] = b
			} else {
				out = append(out, b)
			}
		}
		start = end
	}
	return out
}

func runBase(v sigdoc.Verifier, d policydoc.Doc, run []followEntry) (base, bool) {
	admin, threshold := policydoc.NamespaceKeys(d), int(d.AdminThreshold) //nolint:gosec // G115: at most 15
	keys, need := admin, threshold
	var parsed []bundle.Parsed
	for _, e := range run {
		vd, err := v.VerifyAll(context.Background(), keys, e.namespace, e.signed.Doc, e.signed.Sigs, need)
		var p bundle.Parsed
		if err == nil {
			p, err = bundle.Parse(vd)
		}
		if err != nil {
			return base{}, false
		}
		g, _ := p.Grants()
		parsed = append(parsed, p)
		keys, _ = bundle.NamespaceKeys(g, bundle.NamespaceGrantsDelegated)
		need = 1
	}
	g, err := bundle.CheckRun(d.Tenant, admin, threshold, parsed)
	if err != nil {
		return base{}, false
	}
	last := run[len(run)-1]
	return base{g.Server, head{Version: g.Version, Hash: sha256.Sum256(last.signed.Doc), Document: last.signed.Doc,
		Delegated: last.namespace == bundle.NamespaceGrantsDelegated}}, true
}

type secondCheck struct{ c *call }

// secondGood is whether the app's second check accepts armored over msg in ns by key. A check that is not registered,
// refuses or gives no verdict is no acceptance, because a signature is accepted only when both checks give Good.
func (c *call) secondGood(armored, msg []byte, ns, key string) bool {
	return c.second != nil && c.second(armored, msg, ns, key) == 0
}

func (s secondCheck) Check(_ context.Context, k ssh.PublicKey, ns string, msg, armored []byte) sshsig.Verdict {
	if s.c.second == nil {
		return sshsig.VerdictNone
	}
	switch s.c.second(armored, msg, ns, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))) {
	case 0:
		return sshsig.VerdictGood
	case 1:
		return sshsig.VerdictRefused
	}
	return sshsig.VerdictNone
}
