package verify

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
)

// Grants verifies a grants document, owner's or delegated, that arrived with sigs, against the applied state; an error is
// a check that could not run, never a verdict. The quorum's threshold is raised to the floor that the host keeps, so a
// head that a revert brought back with a lower threshold still needs the signers that the floor names.
func (c *Checker) Grants(ctx context.Context, raw []byte, sigs [][]byte, now time.Time) (GrantsVerdict, error) {
	if len(raw) > commonv1.MaxGrantsObject {
		return GrantsVerdict{Verdict: oversize(len(raw), commonv1.MaxGrantsObject)}, nil
	}
	applied, have, err := c.state.AppliedCurrent(ctx)
	if err != nil {
		return GrantsVerdict{}, fmt.Errorf("verify: applied document: %w", err)
	}
	floor, err := c.state.ThresholdFloor(ctx)
	if err != nil {
		return GrantsVerdict{}, fmt.Errorf("verify: threshold floor: %w", err)
	}
	if !have {
		return c.first(ctx, raw, sigs, floor, now)
	}
	return c.next(ctx, applied, raw, sigs, floor, now)
}

// Floored is threshold raised to the floor that the host keeps and held to adminKeys, the number of admin keys that the
// quorum reads. A floor never weakens a quorum, and never makes a quorum that the keys cannot meet.
func Floored(threshold, floor, adminKeys int) int {
	return max(threshold, min(floor, adminKeys))
}

// first refuses a first document that is expired at now, apply's time high-water mark, and raises the anchor's quorum
// to the floor, since a host that enrols again after a revert must not take a lower quorum than it ran. A document that
// replaced.json lists is [bundle.ErrReplaced], so sync does not bring a withdrawn first document back on every run.
func (c *Checker) first(ctx context.Context, raw []byte, sigs [][]byte, floor int, now time.Time) (GrantsVerdict, error) {
	enrol, err := c.state.Enrolment(ctx)
	if err != nil {
		return GrantsVerdict{}, fmt.Errorf("verify: enrolment: %w", err)
	}
	anchor, err := bundle.NewAnchor(enrol.Tenant, enrol.Server, enrol.AdminKeys, enrol.Threshold, enrol.BreakGlass, enrol.RecoveryKeys, enrol.Version)
	if err != nil {
		return GrantsVerdict{}, fmt.Errorf("verify: the enrolment cannot anchor a first document: %w", err)
	}
	anchor = anchor.WithQuorum(Floored(enrol.Threshold, floor, len(enrol.AdminKeys)))
	doc, err := c.parse(ctx, raw, sigs, []sigdoc.Candidate{{Namespace: bundle.NamespaceGrants, Keys: enrol.AdminKeys}})
	if err != nil || doc.Outcome != Accepted {
		return doc, err
	}
	replaced, err := c.state.Replaced(ctx)
	if err != nil {
		return GrantsVerdict{}, fmt.Errorf("verify: replaced documents: %w", err)
	}
	if slices.Contains(replaced, doc.Doc.Hash()) {
		return failed(fmt.Errorf("%w: the host withdrew it as a first document that the login probe refused", bundle.ErrReplaced))
	}
	err = bundle.CheckFirst(anchor, doc.Doc, now)
	if errors.Is(err, bundle.ErrStale) {
		// There is no applied document for the version to be at or below, so this is a coordinator's attempt to enrol the host
		// at an older or expired document, which is refused and not dropped.
		return GrantsVerdict{Verdict: Verdict{Refused, err}}, nil
	}
	return withDoc(doc.Doc, bundle.Step{}, err)
}

// next verifies a document that follows the applied one, which cur holds with the last owner version, since a delegated
// document is held to [bundle.MaxDelegatedRun] above the last owner document's. A document that is the applied one, byte for
// byte, is a Replay.
func (c *Checker) next(ctx context.Context, cur bundle.Current, raw []byte, sigs [][]byte, floor int, now time.Time) (GrantsVerdict, error) {
	g, _ := cur.Doc.Grants()
	doc, err := c.parse(ctx, raw, sigs, candidates(g, bundle.NamespaceGrants, bundle.NamespaceGrantsDelegated))
	if err != nil || doc.Outcome != Accepted {
		return doc, err
	}
	if doc.Doc.Hash() == cur.Head.Hash {
		return GrantsVerdict{Verdict: Verdict{Outcome: Replay}}, nil
	}
	replaced, err := c.state.Replaced(ctx)
	if err != nil {
		return GrantsVerdict{}, fmt.Errorf("verify: replaced documents: %w", err)
	}
	cur.Head.Threshold = Floored(cur.Head.Threshold, floor, len(cur.Head.AdminKeys))
	step, err := bundle.CheckNext(cur, doc.Doc, replaced, now)
	return withDoc(doc.Doc, step, err)
}

// parse verifies the signatures over raw under cands and parses the verified bytes. Its verdict is Accepted when both
// held, and the chain checks are the caller's.
func (c *Checker) parse(ctx context.Context, raw []byte, sigs [][]byte, cands []sigdoc.Candidate) (GrantsVerdict, error) {
	verified, err := c.verifyAny(ctx, raw, sigs, cands)
	if err != nil {
		return failed(err)
	}
	doc, err := bundle.Parse(verified)
	if err != nil {
		return failed(err)
	}
	return GrantsVerdict{Verdict: Verdict{Outcome: Accepted}, Doc: doc}, nil
}

func withDoc(doc bundle.Parsed, step bundle.Step, err error) (GrantsVerdict, error) {
	if err != nil {
		return failed(err)
	}
	return GrantsVerdict{Verdict: Verdict{Outcome: Accepted}, Doc: doc, Step: step}, nil
}

func failed(err error) (GrantsVerdict, error) {
	v, err := judge(err)
	return GrantsVerdict{Verdict: v}, err
}
