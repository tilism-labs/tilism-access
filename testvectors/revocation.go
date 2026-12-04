package testvectors

import (
	"errors"
	"fmt"
	"io/fs"
	"iter"
	"regexp"
	"slices"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
)

var ErrRevocationCase = errors.New("testvectors: a revocation case breaks a rule of its family")

const RevocationFamily = "revocation"

var revocationThreats = []string{"stale", "withheld", "replay", "rotation"}

const (
	OpApply     = "apply"
	OpReceive   = "receive"
	OpMark      = "mark"
	OpReport    = "report"
	OpProof     = "proof"
	OpFreshHost = "fresh-host"
)

// VerdictSync is the verdict of a proof that counts as a sync. A proof that does not is [Refuse].
const VerdictSync = "sync"

const proofChecks = 6

// RevocationObject is a signed object of a case: the path of its canonical bytes and the paths of its armored signatures.
// Namespace is set exactly on a record, and the fields are in the order RFC 8785 writes them.
type RevocationObject struct {
	Msg       string             `bundle:"msg"`
	Namespace string             `bundle:"namespace,omitempty"`
	Sigs      canon.List[string] `bundle:"sigs"`
}

// RevocationActive is 1 active entry of a host: the ID of the record that holds it and its place in the record's add list.
type RevocationActive struct {
	ID    string `bundle:"id"`
	Index uint64 `bundle:"index"`
}

// RevocationWant is what a host holds after a step. Its fields are in the order RFC 8785 writes them.
type RevocationWant struct {
	// Active are the host's active entries, in ascending order of ID and then of index.
	Active canon.List[RevocationActive] `bundle:"active"`
	// Check is the number of the first check that a refused proof fails, set exactly on a refusal.
	Check uint64 `bundle:"check,omitempty"`
	// Count and Digest are the host's records digest and the number of IDs that it covers.
	Count  uint64 `bundle:"count"`
	Digest string `bundle:"digest"`
	// Verdict is set exactly on a proof step: [VerdictSync] or [Refuse].
	Verdict string `bundle:"verdict,omitempty"`
}

// RevocationStep is 1 step of a scenario: its op, the fields that the op names and no others, and what the host holds
// after it. Its fields are in the order RFC 8785 writes them.
type RevocationStep struct {
	Document string `bundle:"document,omitempty"`
	// Mark is the time mark of a mark step, in Unix seconds.
	Mark int64 `bundle:"mark,omitempty"`
	// Nonce is the nonce of a report, 64 lower-case hexadecimal digits.
	Nonce string `bundle:"nonce,omitempty"`
	// Now is the host's clock at a proof, in Unix seconds.
	Now   int64  `bundle:"now,omitempty"`
	Op    string `bundle:"op"`
	Proof string `bundle:"proof,omitempty"`
	// Records are the names of the records of a receive, in the order that the host takes them.
	Records canon.List[string] `bundle:"records,omitempty"`
	Want    RevocationWant     `bundle:"want"`
}

// RevocationEntry is 1 case of the revocation family. Its fields are in the order RFC 8785 writes them.
type RevocationEntry struct {
	// Aud is the audience that the host writes for its tenant and its coordination service.
	Aud string `bundle:"aud"`
	// Documents, Records and Proofs map a name to a signed object of the case.
	Documents canon.Entries[RevocationObject] `bundle:"documents"`
	Host      string                          `bundle:"host"`
	ID        string                          `bundle:"id"`
	Proofs    canon.Entries[RevocationObject] `bundle:"proofs"`
	Records   canon.Entries[RevocationObject] `bundle:"records"`
	Steps     canon.List[RevocationStep]      `bundle:"steps"`
	Threat    string                          `bundle:"threat"`
}

type RevocationManifest = manifestOf[RevocationEntry]

func (e RevocationEntry) caseID() string { return e.ID }

func (e RevocationEntry) caseFiles() canon.Entries[string] {
	var pairs []canon.Entry[string]
	for p := range e.paths() {
		pairs = append(pairs, canon.Entry[string]{Name: p, Value: p})
	}
	files, _ := canon.NewEntries(pairs...)
	return files
}

func (e RevocationEntry) paths() iter.Seq[string] {
	return func(yield func(string) bool) {
		for _, objects := range []canon.Entries[RevocationObject]{e.Documents, e.Records, e.Proofs} {
			for o := range objects.All() {
				if !yield(o.Value.Msg) {
					return
				}
				for _, s := range o.Value.Sigs.All() {
					if !yield(s) {
						return
					}
				}
			}
		}
	}
}

type RevocationCase struct {
	RevocationEntry
	files map[string][]byte
}

// Object returns the bytes of o and its signatures, in the order of the case.
func (c RevocationCase) Object(o RevocationObject) (msg []byte, sigs [][]byte) {
	for _, s := range o.Sigs.All() {
		sigs = append(sigs, c.files[s])
	}
	return c.files[o.Msg], sigs
}

// ProvesSync reports whether the case holds a report or a proof step. The host's drivers split the family by it, so each
// case runs in exactly 1 of them.
func (e RevocationEntry) ProvesSync() bool {
	for _, s := range e.Steps.All() {
		if s.Op == OpReport || s.Op == OpProof {
			return true
		}
	}
	return false
}

// LoadRevocation returns the cases of the revocation family from the embedded corpus, in manifest order. It fails as
// [Load] does, and with [ErrRevocationCase] when a case breaks a rule of the family.
func LoadRevocation() ([]RevocationCase, error) { return LoadRevocationFS(corpus) }

// LoadRevocationFS is [LoadRevocation] over any file system whose root holds the families.
func LoadRevocationFS(fsys fs.FS) ([]RevocationCase, error) {
	read, err := readFamily[RevocationEntry](fsys, RevocationFamily)
	if err != nil {
		return nil, err
	}
	cases := make([]RevocationCase, len(read))
	for i, r := range read {
		cases[i] = RevocationCase{RevocationEntry: r.entry, files: r.files}
	}
	return cases, nil
}

var (
	nonceHex       = regexp.MustCompile(`^[0-9a-f]{64}$`)
	revocationPath = regexp.MustCompile(`^([a-z0-9]+(?:-[a-z0-9]+)*)/[a-z0-9]+(?:-[a-z0-9]+)*\.(?:json|sig)$`)
)

func (e RevocationEntry) check() error {
	fail := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s", ErrRevocationCase, fmt.Sprintf(format, args...))
	}
	if !caseWords.MatchString(e.ID) || !slices.Contains(revocationThreats, e.Threat) {
		return fail("the id %q is not lower-case words joined by -, or the threat %q is not 1 of %v", e.ID, e.Threat, revocationThreats)
	}
	if !names.ValidHost(e.Host) || e.Aud == "" {
		return fail("the host %q is not a server name, or the aud is empty", e.Host)
	}
	if err := e.checkObjects(); err != nil {
		return fmt.Errorf("%w: %w", ErrRevocationCase, err)
	}
	var mark int64
	for i, s := range e.Steps.All() {
		if err := e.checkStep(s); err != nil {
			return fail("step %d (%s): %v", i+1, s.Op, err)
		}
		if s.Op == OpMark {
			if s.Mark <= mark {
				return fail("step %d marks %d, which is not above the mark before it, %d", i+1, s.Mark, mark)
			}
			mark = s.Mark
		}
	}
	if e.Steps.Len() == 0 {
		return fail("a scenario with no step")
	}
	return nil
}

func (e RevocationEntry) checkObjects() error {
	seen := map[string]bool{}
	for p := range e.paths() {
		if m := revocationPath.FindStringSubmatch(p); m == nil || m[1] != e.ID || seen[p] {
			return fmt.Errorf("the path %q is not a file of %s/ named in lower-case words, or it is named twice", p, e.ID)
		}
		seen[p] = true
	}
	for _, objects := range []struct {
		kind      string
		of        canon.Entries[RevocationObject]
		namespace bool
	}{{"document", e.Documents, false}, {"record", e.Records, true}, {"proof", e.Proofs, false}} {
		for o := range objects.of.All() {
			switch {
			case !caseWords.MatchString(o.Name):
				return fmt.Errorf("the %s name %q is not lower-case words joined by -", objects.kind, o.Name)
			case (o.Value.Namespace != "") != objects.namespace:
				return fmt.Errorf("the %s %s has the namespace %q, and exactly a record has one", objects.kind, o.Name, o.Value.Namespace)
			case o.Value.Sigs.Len() == 0 || objects.kind == "proof" && o.Value.Sigs.Len() != 1:
				return fmt.Errorf("the %s %s has %d signatures, and an object has at least 1 and a proof exactly 1", objects.kind, o.Name, o.Value.Sigs.Len())
			}
		}
	}
	return nil
}

func (e RevocationEntry) checkStep(s RevocationStep) error {
	set := map[string]bool{"document": s.Document != "", "mark": s.Mark != 0, "nonce": s.Nonce != "", "now": s.Now != 0,
		"proof": s.Proof != "", "records": s.Records.Len() != 0}
	fields, ok := map[string][]string{
		OpApply: {"document"}, OpReceive: {"records"}, OpMark: {"mark"}, OpReport: {"nonce"}, OpProof: {"proof", "now"}, OpFreshHost: nil,
	}[s.Op]
	if !ok {
		return errors.New("not an op of the family")
	}
	for f, has := range set {
		if has != slices.Contains(fields, f) {
			return fmt.Errorf("the field %s is set %t, and the op names %v", f, has, fields)
		}
	}
	_, docOK := e.Documents.Get(s.Document)
	_, proofOK := e.Proofs.Get(s.Proof)
	switch {
	case s.Op == OpApply && !docOK:
		return fmt.Errorf("no document %q", s.Document)
	case s.Op == OpProof && !proofOK:
		return fmt.Errorf("no proof %q", s.Proof)
	case s.Op == OpReport && !nonceHex.MatchString(s.Nonce):
		return fmt.Errorf("the nonce %q is not 64 lower-case hexadecimal digits", s.Nonce)
	}
	for _, r := range s.Records.All() {
		if _, ok := e.Records.Get(r); !ok {
			return fmt.Errorf("no record %q", r)
		}
	}
	return s.Want.check(s.Op == OpProof)
}

func (w RevocationWant) check(proof bool) error {
	if !sha256Hash.MatchString(w.Digest) {
		return fmt.Errorf("the digest %q is not sha256: and 64 lower-case hex digits", w.Digest)
	}
	for i, a := range w.Active.All() {
		if !sha256Hash.MatchString(a.ID) {
			return fmt.Errorf("the active entry %d has the ID %q", i, a.ID)
		}
		if i > 0 {
			if prev := w.Active.At(i - 1); strings.Compare(prev.ID, a.ID) > 0 || prev.ID == a.ID && prev.Index >= a.Index {
				return fmt.Errorf("the active entry %d is not after the one before it", i)
			}
		}
	}
	switch {
	case !proof && (w.Verdict != "" || w.Check != 0):
		return errors.New("a verdict or a check on a step that is not a proof")
	case proof && w.Verdict == VerdictSync && w.Check != 0:
		return errors.New("a check on a sync")
	case proof && w.Verdict == Refuse && (w.Check < 1 || w.Check > proofChecks):
		return fmt.Errorf("the check %d of a refusal is not from 1 to %d", w.Check, proofChecks)
	case proof && w.Verdict != VerdictSync && w.Verdict != Refuse:
		return fmt.Errorf("the verdict %q is not %s or %s", w.Verdict, VerdictSync, Refuse)
	}
	return nil
}
