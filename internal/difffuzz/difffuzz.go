// Package difffuzz holds the 2 sides of the differential fuzz of the document parsers, the Go parsers and the Rust
// decoder, and the check that they agree. The fuzz targets are behind the difffuzz build tag, so that no other test run
// starts a Rust process.
package difffuzz

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

type Kind string

// The sync proof and the narrowing and delegated forms have no Rust reader, so the fuzz leaves them out.
const (
	Policy      Kind = "policy"
	Grants      Kind = "grants"
	RevokeOwner Kind = "revoke-owner"
	RevokeAgent Kind = "revoke-agent"
)

var Kinds = []Kind{Policy, Grants, RevokeOwner, RevokeAgent}

type Verdict struct {
	Accept bool
	Reason string
}

func (v Verdict) String() string {
	if v.Accept {
		return "accept"
	}
	return "refuse " + v.Reason
}

type namedError struct {
	name string
	err  error
}

// policyReasons and bundleReasons are the sentinels that each package's Parse returns. A refusal that matches none of
// these fails the check, so a new sentinel shows up as a failure here and never as a silent mismatch.
var (
	policyReasons = []namedError{
		{"NotCanonical", policydoc.ErrNotCanonical}, {"DuplicateKey", policydoc.ErrDuplicateKey},
		{"UnknownField", policydoc.ErrUnknownField}, {"MissingField", policydoc.ErrMissingField},
		{"FieldType", policydoc.ErrFieldType}, {"Limit", policydoc.ErrLimit},
		{"Key", policydoc.ErrKey}, {"Name", policydoc.ErrName}, {"Invalid", policydoc.ErrInvalid},
	}
	bundleReasons = []namedError{
		{"NotCanonical", bundle.ErrNotCanonical}, {"DuplicateKey", bundle.ErrDuplicateKey},
		{"UnknownField", bundle.ErrUnknownField}, {"MissingField", bundle.ErrMissingField},
		{"FieldType", bundle.ErrFieldType}, {"Limit", bundle.ErrLimit},
		{"Key", bundle.ErrKey}, {"Name", bundle.ErrName}, {"Invalid", bundle.ErrInvalid},
	}
)

var bundleKinds = map[Kind]bundle.Kind{
	Grants:      bundle.KindGrants,
	RevokeOwner: bundle.KindRevokeOwner,
	RevokeAgent: bundle.KindRevokeAgent,
}

// GoVerdict gives doc to the Go parser of kind, ParseDraft, which applies Parse's decoder, caps and rules with no
// signature to verify. It returns an error, and no verdict, for a refusal that wraps none of the package's sentinels
// and for a kind it has no parser for.
func GoVerdict(kind Kind, doc []byte) (Verdict, error) {
	if kind == Policy {
		_, err := policydoc.ParseDraft(doc)
		return verdictOf(err, policyReasons)
	}
	bk, ok := bundleKinds[kind]
	if !ok {
		return Verdict{}, fmt.Errorf("difffuzz: no Go parser for the kind %q", kind)
	}
	_, err := bundle.ParseDraft(bk, doc)
	return verdictOf(err, bundleReasons)
}

func verdictOf(err error, reasons []namedError) (Verdict, error) {
	if err == nil {
		return Verdict{Accept: true}, nil
	}
	for _, r := range reasons {
		if errors.Is(err, r.err) {
			return Verdict{Reason: r.name}, nil
		}
	}
	return Verdict{}, fmt.Errorf("difffuzz: the Go parser refused with an error that is no sentinel of its package: %w", err)
}

type Decoder interface {
	Verdict(ctx context.Context, kind Kind, doc []byte) (Verdict, error)
}

type Disagreement struct {
	Kind     Kind
	Doc      []byte
	Go, Rust Verdict
}

func (d *Disagreement) Error() string {
	return fmt.Sprintf("the Go parser and the Rust decoder disagree on a %s document of %d bytes\n  go:    %s\n  rust:  %s\n  input: %s",
		d.Kind, len(d.Doc), d.Go, d.Rust, canon.Quote(d.Doc))
}

// Check gives doc to both sides and returns a [*Disagreement] when they differ in accepting or refusing it, or, when
// sameReason is set, in the reason. Set sameReason only for a document known to break 1 rule, because for one that
// breaks several the spec fixes only the verdict.
func Check(ctx context.Context, dec Decoder, kind Kind, doc []byte, sameReason bool) error {
	goVerdict, err := GoVerdict(kind, doc)
	if err != nil {
		return err
	}
	rustVerdict, err := dec.Verdict(ctx, kind, doc)
	if err != nil {
		return err
	}
	if goVerdict.Accept != rustVerdict.Accept || (sameReason && goVerdict != rustVerdict) {
		return &Disagreement{Kind: kind, Doc: doc, Go: goVerdict, Rust: rustVerdict}
	}
	return nil
}

func parseVerdict(out string) (Verdict, error) {
	line, ok := strings.CutSuffix(out, "\n")
	if !ok {
		return Verdict{}, fmt.Errorf("difffuzz: the Rust entry's output %q does not end in a newline", out)
	}
	if line == "accept" {
		return Verdict{Accept: true}, nil
	}
	reason, ok := strings.CutPrefix(line, "refuse ")
	if !ok || reason == "" || strings.ContainsAny(reason, " \n") {
		return Verdict{}, fmt.Errorf("difffuzz: the Rust entry's output %q is neither \"accept\" nor \"refuse REASON\"", out)
	}
	return Verdict{Reason: reason}, nil
}
