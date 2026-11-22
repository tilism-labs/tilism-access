package difffuzz

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fixed Verdict

func (f fixed) Verdict(context.Context, Kind, []byte) (Verdict, error) { return Verdict(f), nil }

func TestGoVerdictGivesTheCorpusVerdictOfEachDocumentOfEveryKind(t *testing.T) {
	for _, kind := range Kinds {
		docs, err := CorpusDocuments(kind)
		if err != nil {
			t.Fatal(err)
		}
		if len(docs) == 0 {
			t.Errorf("%s: the corpus holds no document of this kind, so the fuzz has no seed for it", kind)
		}
		for _, d := range docs {
			if got, err := GoVerdict(kind, d.Bytes); err != nil || got != d.Want {
				t.Errorf("%s %s: GoVerdict = %v, %v; the corpus records %v", kind, d.ID, got, err, d.Want)
			}
		}
	}
}

func TestCheckFailsOnAnyDifferenceOfVerdictAndOfReasonWhenTheDocumentBreaksOneRule(t *testing.T) {
	const doc = "{}"
	for _, c := range []struct {
		name       string
		rust       Verdict
		sameReason bool
		want       string
	}{
		{"both refuse for the same reason", Verdict{Reason: "MissingField"}, true, ""},
		{"Rust accepts what Go refuses", Verdict{Accept: true}, false, "rust:  accept"},
		{"Rust refuses for another reason, which a document of 1 rule may not get", Verdict{Reason: "Key"}, true, "rust:  refuse Key"},
		{"Rust refuses for another reason, which a document of several rules may get", Verdict{Reason: "Key"}, false, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := Check(t.Context(), fixed(c.rust), Policy, []byte(doc), c.sameReason)
			if c.want == "" {
				if err != nil {
					t.Fatalf("Check = %v, want agreement", err)
				}
				return
			}
			var d *Disagreement
			if !errors.As(err, &d) || !strings.Contains(err.Error(), "go:    refuse MissingField") || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Check = %v, want a disagreement that shows both verdicts, with %q", err, c.want)
			}
		})
	}
}

func TestGoVerdictFailsOnWhatItCannotName(t *testing.T) {
	if _, err := verdictOf(errors.New("a refusal that wraps no sentinel"), policyReasons); err == nil {
		t.Error("verdictOf named a refusal that is no sentinel of the package")
	}
	if _, err := GoVerdict("sync", nil); err == nil {
		t.Error("GoVerdict gave a verdict for a kind that has no Go parser here")
	}
}

func TestParseVerdictTakesOnlyTheEntrysLine(t *testing.T) {
	for _, c := range []struct {
		out  string
		want Verdict
		ok   bool
	}{
		{"accept\n", Verdict{Accept: true}, true},
		{"refuse Key\n", Verdict{Reason: "Key"}, true},
		{"accept", Verdict{}, false},
		{"refuse\n", Verdict{}, false},
		{"refuse \n", Verdict{}, false},
		{"refuse Key Name\n", Verdict{}, false},
		{"refuse Key\nrefuse Name\n", Verdict{}, false},
	} {
		got, err := parseVerdict(c.out)
		if (err == nil) != c.ok || got != c.want {
			t.Errorf("parseVerdict(%q) = %v, %v; want %v, ok %v", c.out, got, err, c.want, c.ok)
		}
	}
}

// A decoder that panics exits 101, and its half-written output must not count as a verdict.
func TestRustVerdictFailsWhenTheEntryExitsNonZeroAfterPrintingAVerdict(t *testing.T) {
	entry := filepath.Join(t.TempDir(), "entry")
	if err := os.WriteFile(entry, []byte("#!/bin/sh\necho accept\necho 'thread panicked' >&2\nexit 101\n"), 0o700); err != nil { //nolint:gosec // G306: the stand-in for the Rust entry has to be executable
		t.Fatal(err)
	}
	v, err := (Rust{Path: entry}).Verdict(t.Context(), Policy, []byte("{}"))
	if err == nil || !strings.Contains(err.Error(), "thread panicked") {
		t.Fatalf("Verdict = %v, %v; want an error that carries the entry's stderr", v, err)
	}
}
