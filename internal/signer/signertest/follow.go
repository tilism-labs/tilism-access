package signertest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// ScratchEnv is the directory under which `follow` makes the working directory of the verifier that checks each entry's
// signatures. A test that sends `follow` any entry skips without it.
const ScratchEnv = "TLMACCESS_TEST_SCRATCH"

// NeedVerifier skips a test whose helper verifies `follow` entries where it has no [ScratchEnv] to do it in, and fails it
// in the build image, which always has one.
func NeedVerifier(t testing.TB) {
	t.Helper()
	if os.Getenv(ScratchEnv) != "" {
		return
	}
	if os.Getenv("TILISM_BUILD_IMAGE") == "1" {
		t.Fatalf("%s is not set in the build image, so the helper can't verify a follow entry", ScratchEnv)
	}
	t.Skipf("%s is not set: run the tests through make", ScratchEnv)
}

const (
	FaultFollowGarbage   = "follow-garbage"
	FaultFollowStill     = "follow-still"
	FaultFollowBasesNone = "follow-bases-none"
	// FaultFollowNoVerdict makes `follow` refuse its first policy entry with `CannotVerify`; FaultFollowBare refuses it
	// with no reason, FaultFollowForkAt1 as a fork at version 1, FaultFollowForkAtFirst as a fork at its own version, and
	// FaultFollowUnconfirmed as `unconfirmed recovery at` its version. Each stores nothing, and answers a request with no
	// entries as it would with no fault.
	FaultFollowNoVerdict   = "follow-no-verdict"
	FaultFollowBare        = "follow-bare"
	FaultFollowForkAt1     = "follow-fork-at-1"
	FaultFollowForkAtFirst = "follow-fork-at-first"
	FaultFollowUnconfirmed = "follow-unconfirmed"
)

const (
	followCmd     = "follow"
	FollowRefused = "refusing to follow"
	// unconfirmedReason starts the reason of the refusal for an unmatched recovery baseline, which the baseline's version
	// follows. It names no fork.
	unconfirmedReason = "unconfirmed recovery at "

	followPolicies = 64
	followGrants   = 1024
	followSigs     = 16
	followSig      = 16_384

	baselineDocFile = "baseline.policy"
	beforeFile      = "baseline.before"
	signedFile      = "baseline.signed"
	matchedFile     = "baseline.matched"
	// unmatchedFile is there while the baseline is a recovery publish that no `follow` entry has matched yet, which `follow`
	// answers as `recovery`.
	unmatchedFile = "baseline.unmatched"
	basesFile     = "bases"
	crossedFile   = "crossed"
	lostFile      = "lost"
	shownFile     = "shown"
)

type followEntry struct {
	doc  []byte
	sigs [][]byte
	ns   string
}

func (e followEntry) signed() policydoc.Signed { return policydoc.Signed{Doc: e.doc, Sigs: e.sigs} }

func (e followEntry) version() string {
	d, err := policydoc.ParseDraft(e.doc)
	if err != nil {
		return "?"
	}
	return strconv.FormatUint(d.DraftDoc().Version, 10)
}

type errRefused struct{ reason string }

func (e errRefused) Error() string { return e.reason }

func refuse(format string, args ...any) error {
	return errRefused{reason: fmt.Sprintf(format, args...)}
}

// follow is `follow`, with its baseline, its anchor and its bases in the state directory. A helper with none answers
// `unknown command`.
func follow(fault string, in io.Reader, out, errw io.Writer) int {
	st := stateFromEnv()
	switch {
	case st == "":
		return answer(errw, "unknown command follow", 2)
	case fault == FaultFollowGarbage:
		_, _ = fmt.Fprintln(out, "policy 7 seven")
		return 0
	}
	data, err := io.ReadAll(in)
	if err != nil {
		return answer(errw, "reading stdin: "+err.Error(), 1)
	}
	policies, grants, err := readFollow(data)
	if err != nil {
		return answer(errw, "bad follow framing: "+err.Error(), 1)
	}
	if refusal, ok := refusedByFault(fault, policies); ok {
		return answer(errw, refusal, 1)
	}
	still, err := st.follow(context.Background(), nil, nil)
	if err != nil {
		return answer(errw, "signertest: "+err.Error(), 1)
	}
	line, err := st.follow(context.Background(), policies, grants)
	switch {
	case fault == FaultFollowStill:
		line = still
	case fault == FaultFollowBasesNone && len(policies) == 0 && len(grants) > 0:
		line = "policy none"
	}
	var refused errRefused
	switch {
	case errors.As(err, &refused):
		return answer(errw, FollowRefused+": "+refused.reason, 1)
	case err != nil:
		return answer(errw, "signertest: "+err.Error(), 1)
	}
	_, _ = fmt.Fprintln(out, line)
	return 0
}

func refusedByFault(fault string, policies []followEntry) (string, bool) {
	if len(policies) == 0 {
		return "", false
	}
	switch fault {
	case FaultFollowNoVerdict:
		return FollowRefused + ": policy version " + policies[0].version() + ": CannotVerify: the second check gave no verdict", true
	case FaultFollowBare:
		return FollowRefused, true
	case FaultFollowForkAt1:
		return FollowRefused + ": fork at 1, where the entry is another document than the baseline", true
	case FaultFollowForkAtFirst:
		return FollowRefused + ": fork at " + policies[0].version() + ", where the entry is another document than the baseline", true
	case FaultFollowUnconfirmed:
		return FollowRefused + ": " + unconfirmedReason + policies[0].version(), true
	}
	return "", false
}

// readFollow reads the entries of stdin, each a document chunk and a chunk of 1 to 16 signatures, with the policies
// before the grants documents and a run's owner document first.
func readFollow(data []byte) (policies, grants []followEntry, err error) {
	chunks, err := unframe(data)
	if err != nil {
		return nil, nil, err
	}
	if len(chunks)%2 == 1 {
		return nil, nil, errors.New("the last entry has no chunk of signatures")
	}
	for i := 0; i < len(chunks); i += 2 {
		e, err := readEntry(chunks[i], chunks[i+1])
		if err != nil {
			return nil, nil, err
		}
		switch {
		case e.ns == policydoc.Namespace && len(grants) > 0:
			return nil, nil, errors.New("a policy entry comes after a grants entry")
		case e.ns == policydoc.Namespace:
			policies = append(policies, e)
		case e.ns == bundle.NamespaceGrantsDelegated && len(grants) == 0:
			return nil, nil, errors.New("the first grants entry is a delegated one")
		default:
			grants = append(grants, e)
		}
	}
	if len(policies) > followPolicies || len(grants) > followGrants {
		return nil, nil, fmt.Errorf("%d policy entries and %d grants entries, over the caps of %d and %d", len(policies), len(grants), followPolicies, followGrants)
	}
	return policies, grants, nil
}

func readEntry(doc, sigChunk []byte) (followEntry, error) {
	sigs, err := unframe(sigChunk)
	if err != nil {
		return followEntry{}, err
	}
	if len(sigs) == 0 || len(sigs) > followSigs {
		return followEntry{}, fmt.Errorf("an entry has %d signatures", len(sigs))
	}
	e := followEntry{doc: doc, sigs: sigs}
	for _, s := range sigs {
		if len(s) == 0 || len(s) > followSig {
			return followEntry{}, fmt.Errorf("a signature of %d bytes", len(s))
		}
		ns, err := sshsig.Namespace(s)
		if err != nil {
			return followEntry{}, err
		}
		if e.ns != "" && ns != e.ns {
			return followEntry{}, errors.New("the signatures of an entry name more than 1 namespace")
		}
		e.ns = ns
	}
	switch e.ns {
	case policydoc.Namespace, bundle.NamespaceGrants, bundle.NamespaceGrantsDelegated:
		return e, nil
	}
	return followEntry{}, fmt.Errorf("an entry of the namespace %q", e.ns)
}

type baseline struct {
	doc  policydoc.Doc
	raw  []byte
	hash string
}

func baselineOf(raw []byte) (baseline, error) {
	d, err := policydoc.ParseDraft(raw)
	if err != nil {
		return baseline{}, err
	}
	return baseline{doc: d.DraftDoc(), raw: raw, hash: policydoc.Hash(raw)}, nil
}

// heldBaseline is the baseline that the state directory holds, and ok false when it holds none. A baseline that
// [TakeAnchor] stood in for has no bytes, and its version and hash are the anchor's.
func (s state) heldBaseline() (b baseline, ok bool, err error) {
	raw, err := s.read(baselineDocFile)
	if err != nil || raw == "" {
		return baseline{}, false, err
	}
	b, err = baselineOf([]byte(raw))
	return b, err == nil, err
}

func (s state) follow(ctx context.Context, policies, grants []followEntry) (string, error) {
	b, ok, err := s.heldBaseline()
	if err != nil {
		return "", err
	}
	origin, err := s.read(baselineFile)
	if err != nil {
		return "", err
	}
	if anchor, stoodIn := strings.CutPrefix(origin, fromAnchor); !ok && stoodIn {
		if len(policies)+len(grants) > 0 {
			return "", errors.New("TakeAnchor stood in for the baseline, which holds no bytes to follow from")
		}
		_, versionHash, _ := strings.Cut(anchor, " ")
		return "policy " + versionHash, nil
	}
	if len(policies)+len(grants) == 0 {
		return s.answerLine(b, nil)
	}
	if !ok {
		if b, policies, err = s.takeAnchor(policies); err != nil {
			return "", err
		}
	}
	done, v, err := Verifier(ctx)
	if err != nil {
		return "", err
	}
	defer done()
	moved, b, err := s.followPolicies(ctx, v, b, policies)
	if err != nil {
		return "", err
	}
	if moved {
		if err := s.remove(basesFile); err != nil {
			return "", err
		}
	}
	if err := s.takeBases(ctx, v, b, grants); err != nil {
		return "", err
	}
	return s.answerLine(b, nil)
}

// answerLine is the answer line for b, the baseline after the call: `policy none` when there is none, `recovery` for an
// unmatched recovery publish, and `anchor` while the helper holds an anchor and no baseline.
func (s state) answerLine(b baseline, err error) (string, error) {
	switch {
	case err != nil:
		return "", err
	case b.raw != nil:
		unmatched, err := s.exists(unmatchedFile)
		word := "policy"
		if unmatched {
			word = "recovery"
		}
		return fmt.Sprintf("%s %d %s", word, b.doc.Version, b.hash), err
	}
	anchor, err := s.read(anchorFile)
	if err != nil || anchor == "" {
		return "policy none", err
	}
	_, versionHash, _ := strings.Cut(anchor, " ")
	return "anchor " + versionHash, nil
}

// takeAnchor serves a helper with no baseline that is sent entries, and with no anchor it refuses. With one, the first
// policy entry has to be the anchor's document, which becomes the baseline unverified because the owner carried its hash.
func (s state) takeAnchor(policies []followEntry) (baseline, []followEntry, error) {
	anchor, err := s.read(anchorFile)
	if err != nil {
		return baseline{}, nil, err
	}
	if anchor == "" {
		return baseline{}, nil, refuse("it holds no baseline and no anchor to verify the first entry with")
	}
	f := strings.Fields(anchor)
	tenant, version, hash := f[0], f[1], f[2]
	if len(policies) == 0 {
		return baseline{}, nil, refuse("the first policy entry is not the anchor at version %s", version)
	}
	b, err := baselineOf(policies[0].doc)
	if err != nil || strconv.FormatUint(b.doc.Version, 10) != version || b.hash != hash || b.doc.Tenant != tenant {
		return baseline{}, nil, refuse("the first policy entry is not the anchor at version %s", version)
	}
	if err := errors.Join(s.write(baselineDocFile, string(b.raw)), s.write(baselineFile, fromAnchor+anchor), s.remove(anchorFile)); err != nil {
		return baseline{}, nil, err
	}
	return b, policies[1:], nil
}

// followPolicies walks b forward through policies and stores each version that passes as the baseline before it reads the
// next. While b is a recovery baseline that no entry has matched, only an entry with its own bytes passes, and every
// other entry at or above its version is refused.
func (s state) followPolicies(ctx context.Context, v sigdoc.Verifier, b baseline, policies []followEntry) (moved bool, _ baseline, err error) {
	unmatched, err := s.exists(unmatchedFile)
	if err != nil {
		return false, b, err
	}
	for _, e := range policies {
		d, err := policydoc.ParseDraft(e.doc)
		if err != nil {
			return moved, b, refuse("an entry after version %d is no policy: %v", b.doc.Version, err)
		}
		version := d.DraftDoc().Version
		own := version == b.doc.Version && policydoc.Hash(e.doc) == b.hash
		switch {
		case version < b.doc.Version:
			continue
		case unmatched && !own:
			return moved, b, refuse("%s%d", unconfirmedReason, b.doc.Version)
		case own:
			if err := errors.Join(s.write(matchedFile, "matched"), s.remove(unmatchedFile)); err != nil {
				return moved, b, err
			}
			unmatched = false
			continue
		case version == b.doc.Version:
			if b, err = s.loseRace(ctx, v, b, e); err != nil {
				return moved, b, err
			}
		case version != b.doc.Version+1:
			return moved, b, refuse("policy version %d is missing", b.doc.Version+1)
		default:
			next, err := verifyNext(ctx, v, b, e)
			if err != nil {
				return moved, b, refuse("policy version %d: %v", version, err)
			}
			if err := s.keep(next, crossedLine(b, next)); err != nil {
				return moved, b, err
			}
			b = next
		}
		moved = true
	}
	return moved, b, nil
}

// loseRace treats e, with the version of b and another hash, as a fork, unless b is a policy of version 2 or later that
// this helper signed and no entry has matched since, and e verifies as the version after the baseline before b. Then e
// takes b's place, and the next approval says that b was not published.
func (s state) loseRace(ctx context.Context, v sigdoc.Verifier, b baseline, e followEntry) (baseline, error) {
	before, err := s.read(beforeFile)
	if err != nil {
		return b, err
	}
	signed, err := s.exists(signedFile)
	if err != nil {
		return b, err
	}
	matched, err := s.exists(matchedFile)
	if err != nil {
		return b, err
	}
	if !signed || matched || before == "" || b.doc.Version < 2 {
		return b, refuse("fork at %d, where the entry is another document than the baseline", b.doc.Version)
	}
	prev, err := baselineOf([]byte(before))
	if err != nil {
		return b, err
	}
	next, err := verifyNext(ctx, v, prev, e)
	if err != nil {
		return b, refuse("policy version %d, which another device published in place of this helper's: %v", b.doc.Version, err)
	}
	if err := s.write(lostFile, fmt.Sprintf("%d %s", b.doc.Version, b.hash)); err != nil {
		return b, err
	}
	return next, s.keep(next, crossedLine(prev, next))
}

// keep stores next as the baseline, which `follow` verified and the helper did not sign, and keeps line for the next
// approval.
func (s state) keep(next baseline, line string) error {
	crossed, err := s.read(crossedFile)
	if err != nil {
		return err
	}
	return errors.Join(s.write(baselineDocFile, string(next.raw)), s.write(crossedFile, crossed+line+"\n"),
		s.remove(beforeFile), s.remove(signedFile), s.remove(matchedFile))
}

// showCrossed appends to the approval's text in shownFile, which [Shown] reads, the helper's own version that another
// device's replaced and each version that `follow` crossed. It then forgets them, because the owner has seen them and
// this helper's approval always says yes.
func (s state) showCrossed() error {
	lost, err := s.read(lostFile)
	if err != nil {
		return err
	}
	crossed, err := s.read(crossedFile)
	if err != nil {
		return err
	}
	var lines []string
	if version, hash, ok := strings.Cut(lost, " "); ok {
		lines = append(lines, fmt.Sprintf("your version %s (%s) was not published, and another device's version %s took its place", version, hash, version))
	}
	if crossed = strings.TrimSpace(crossed); crossed != "" {
		lines = append(lines, strings.Split(crossed, "\n")...)
	}
	if len(lines) == 0 {
		return nil
	}
	shown, err := s.read(shownFile)
	if err != nil {
		return err
	}
	return errors.Join(s.write(shownFile, shown+strings.Join(lines, "\n")+"\n"), s.remove(lostFile), s.remove(crossedFile))
}

// Shown is each line that the approvals of the helper with the state directory stateDir named of the versions that it
// crossed, in the order that they were shown.
func Shown(stateDir string) ([]string, error) {
	text, err := state(stateDir).read(shownFile)
	if err != nil {
		return nil, fmt.Errorf("signertest: %w", err)
	}
	if text = strings.TrimSpace(text); text == "" {
		return nil, nil
	}
	return strings.Split(text, "\n"), nil
}

// pairFollows signs nothing while b is an unmatched recovery baseline, and otherwise holds the policy to follow b
// ([follows]). A refusal names the baseline's version, so that the owner sees which versions the helper has not followed.
func (s state) pairFollows(b baseline, policy []byte) error {
	unmatched, err := s.exists(unmatchedFile)
	if err != nil {
		return err
	}
	if unmatched {
		return fmt.Errorf("unconfirmed baseline: the helper holds the recovery publish at version %d, which no follow entry has matched", b.doc.Version)
	}
	next, err := baselineOf(policy)
	if err != nil {
		return err
	}
	if err := follows(b, next.doc); err != nil {
		return fmt.Errorf("the policy is version %d, and it does not follow this helper's baseline, version %d: %w", next.doc.Version, b.doc.Version, err)
	}
	return nil
}

// follows holds n to b: of b's tenant, the version after b's, and naming b's hash as `previous`. It is written again
// beside policydoc's followsHead on purpose, so a mistake in the production rule shows as a disagreement with it.
func follows(b baseline, n policydoc.Doc) error {
	switch {
	case n.Tenant != b.doc.Tenant:
		return fmt.Errorf("its tenant is %q, and the baseline's is %q", n.Tenant, b.doc.Tenant)
	case n.Version != b.doc.Version+1:
		return fmt.Errorf("it is not the version after %d", b.doc.Version)
	case n.Previous != b.hash:
		return fmt.Errorf("its previous is not the hash of version %d", b.doc.Version)
	}
	return nil
}

// signedPair stores policy, which the helper signs in a `sign-publish` over b, as its baseline, and b as the baseline
// before it. A moved baseline drops the bases.
func (s state) signedPair(b baseline, policy []byte) error {
	return errors.Join(s.write(beforeFile, string(b.raw)), s.write(baselineDocFile, string(policy)), s.write(signedFile, "signed"),
		s.remove(matchedFile), s.remove(basesFile))
}

// verifyNext is e verified as the version after b: admitted under b's admin keys, of b's tenant, the version after b's,
// naming b's hash as `previous`, and signed by keys that meet the 3 counts. It reads no expiry, as a walk of the chain
// does.
func verifyNext(ctx context.Context, v sigdoc.Verifier, b baseline, e followEntry) (baseline, error) {
	p, err := policydoc.Admit(ctx, v, policydoc.NamespaceKeys(b.doc), 1, e.signed())
	if err != nil {
		return baseline{}, err
	}
	n := p.Doc()
	if err := follows(b, n); err != nil {
		return baseline{}, err
	}
	if err := policydoc.Shortfall(b.doc, n, p.Keys()); err != nil {
		return baseline{}, err
	}
	return baseline{doc: n, raw: p.Bytes(), hash: p.Hash()}, nil
}

// crossedLine is what the approval says of next, a version that another device published after prev: its number and
// hash, the admin keys it added and removed by their labels, and its threshold when that changed.
func crossedLine(prev, next baseline) string {
	labels := func(d policydoc.Doc) map[string]string {
		out := map[string]string{}
		for _, k := range d.AdminKeys.All() {
			out[k.Key] = k.Label
		}
		return out
	}
	was, now := labels(prev.doc), labels(next.doc)
	var added, removed []string
	for k, l := range now {
		if _, ok := was[k]; !ok {
			added = append(added, l)
		}
	}
	for k, l := range was {
		if _, ok := now[k]; !ok {
			removed = append(removed, l)
		}
	}
	slices.Sort(added)
	slices.Sort(removed)
	line := fmt.Sprintf("version %d (%s), published by another device:", next.doc.Version, next.hash)
	switch {
	case len(added)+len(removed) == 0:
		line += " the admin keys are unchanged"
	default:
		line += fmt.Sprintf(" adds the admin keys [%s] and removes [%s]", strings.Join(added, ", "), strings.Join(removed, ", "))
	}
	if prev.doc.AdminThreshold != next.doc.AdminThreshold {
		line += fmt.Sprintf(", and the threshold goes from %d to %d", prev.doc.AdminThreshold, next.doc.AdminThreshold)
	}
	return line
}

var (
	ownerGrants     = sigdoc.Kind{Package: "signertest", Namespace: bundle.NamespaceGrants, MaxBytes: commonv1.MaxGrantsObject}
	delegatedGrants = sigdoc.Kind{Package: "signertest", Namespace: bundle.NamespaceGrantsDelegated, MaxBytes: commonv1.MaxGrantsObject}
)

func unchanged(msg []byte) ([]byte, error) { return msg, nil }

// takeBases reads grants in runs, each an owner document followed by its delegated documents, and takes the last
// document of each run that passes as its server's base. A run that fails gives no base and the request goes on.
func (s state) takeBases(ctx context.Context, v sigdoc.Verifier, b baseline, grants []followEntry) error {
	if len(grants) == 0 {
		return nil
	}
	bases, err := s.bases()
	if err != nil {
		return err
	}
	var runs [][]followEntry
	var run []followEntry
	for _, e := range grants {
		if e.ns == bundle.NamespaceGrants && len(run) > 0 {
			runs, run = append(runs, run), nil
		}
		run = append(run, e)
	}
	runs = append(runs, run)
	for _, run := range runs {
		if base, ok := baseOf(ctx, v, b, run); ok {
			g, _ := base.Grants()
			bases[g.Server] = base.Hash()
		}
	}
	var lines []string
	for _, server := range slices.Sorted(maps.Keys(bases)) {
		lines = append(lines, server+" "+bases[server])
	}
	return s.write(basesFile, strings.Join(lines, "\n"))
}

// baseOf is the last document of run when the run passes: its first is an owner document of b's tenant signed by at
// least b's threshold of b's admin keys, and each later one is a delegated document signed under a delegation of the one
// before and held to it by [bundle.CheckStep].
func baseOf(ctx context.Context, v sigdoc.Verifier, b baseline, run []followEntry) (bundle.Parsed, bool) {
	_, verified, err := sigdoc.Verify(ctx, v, policydoc.NamespaceKeys(b.doc), int(b.doc.AdminThreshold), ownerGrants, run[0].doc, run[0].sigs, unchanged) //nolint:gosec // G115: the threshold is at most 15
	if err != nil {
		return bundle.Parsed{}, false
	}
	parent, err := bundle.Parse(verified)
	if err != nil {
		return bundle.Parsed{}, false
	}
	if g, _ := parent.Grants(); g.Tenant != b.doc.Tenant {
		return bundle.Parsed{}, false
	}
	applied := parent.Current()
	for _, e := range run[1:] {
		was, _ := applied.Doc.Grants()
		keys, _ := bundle.NamespaceKeys(was, bundle.NamespaceGrantsDelegated)
		_, verified, err := sigdoc.Verify(ctx, v, keys, 1, delegatedGrants, e.doc, e.sigs, unchanged) // the quorum is CheckStep's
		if err != nil {
			return bundle.Parsed{}, false
		}
		next, err := bundle.Parse(verified)
		if err != nil {
			return bundle.Parsed{}, false
		}
		step, err := bundle.CheckStep(applied, next, nil)
		if err != nil {
			return bundle.Parsed{}, false
		}
		applied = step.Applied(next)
	}
	return *applied.Doc, true
}

func (s state) bases() (map[string]string, error) {
	text, err := s.read(basesFile)
	if err != nil {
		return nil, err
	}
	bases := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		if server, hash, ok := strings.Cut(line, " "); ok {
			bases[server] = hash
		}
	}
	return bases, nil
}

// Bases is the hash of the base that the helper with the state directory stateDir holds for each server, for a test of
// what `tilism` sends it.
func Bases(stateDir string) (map[string]string, error) {
	b, err := state(stateDir).bases()
	if err != nil {
		return nil, fmt.Errorf("signertest: %w", err)
	}
	return b, nil
}

// HoldBaseline stores policy in stateDir as a baseline that the helper signed, for a test whose helper starts at an
// account's head and not at its first publish.
func HoldBaseline(stateDir string, policy []byte) error {
	if err := state(stateDir).holdSigned(policy); err != nil {
		return fmt.Errorf("signertest: %w", err)
	}
	return nil
}

func (s state) holdSigned(policy []byte) error {
	return errors.Join(s.write(baselineFile, signedBaseline), s.write(baselineDocFile, string(policy)), s.write(signedFile, "signed"))
}

// HoldRecoveryBaseline stores policy in the state directory stateDir as the unmatched recovery baseline that
// `sign-recovery-publish` would store, which `follow` answers as `recovery` until an entry matches it.
func HoldRecoveryBaseline(stateDir string, policy []byte) error {
	if err := state(stateDir).holdRecovery(policy); err != nil {
		return fmt.Errorf("signertest: %w", err)
	}
	return nil
}

// holdRecovery stores policy as an unmatched recovery baseline, which the helper did not sign in a `sign-publish`, so
// no entry replaces it as a lost race.
func (s state) holdRecovery(policy []byte) error {
	return errors.Join(s.write(baselineFile, recoveryBaseline), s.write(baselineDocFile, string(policy)), s.write(unmatchedFile, "unmatched"),
		s.remove(beforeFile), s.remove(signedFile), s.remove(matchedFile), s.remove(basesFile))
}

// Baseline is the version and the hash of the baseline that the helper with the state directory stateDir holds, or 0 and
// "" when it holds none that it can follow from.
func Baseline(stateDir string) (uint64, string, error) {
	b, _, err := state(stateDir).heldBaseline()
	if err != nil {
		return 0, "", fmt.Errorf("signertest: %w", err)
	}
	return b.doc.Version, b.hash, nil
}

// Verifier is the verifier of `follow`, over a working directory of its own under [ScratchEnv], which done removes.
func Verifier(ctx context.Context) (done func(), v sigdoc.Verifier, err error) {
	parent := os.Getenv(ScratchEnv)
	if parent == "" {
		return nil, nil, fmt.Errorf("%s is not set, so follow has nowhere to verify a signature", ScratchEnv)
	}
	scratch, err := os.MkdirTemp(parent, "signertest-follow-")
	if err != nil {
		return nil, nil, err
	}
	done = func() { _ = os.RemoveAll(scratch) } //nolint:gosec // G703: scratch is the directory that MkdirTemp just made
	keygen, err := exec.LookPath("ssh-keygen")
	if err == nil {
		keygen, err = filepath.Abs(keygen)
	}
	if err != nil {
		done()
		return nil, nil, err
	}
	openssh, err := sshsig.NewOpenSSHVerifier(ctx, keygen, scratch)
	if err != nil {
		done()
		return nil, nil, err
	}
	return done, openssh, nil
}

func (s state) exists(name string) (bool, error) {
	_, err := os.Stat(filepath.Join(string(s), name))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

func (s state) remove(name string) error {
	if err := os.Remove(filepath.Join(string(s), name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
