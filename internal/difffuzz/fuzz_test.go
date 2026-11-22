//go:build difffuzz

package difffuzz

import (
	"os"
	"testing"
)

// decoderEnv names the Rust entry that `make difffuzz` built. These targets fail without it, so that a run that lost
// the build does not pass with nothing to compare.
const decoderEnv = "TLA_DIFFUZZ_DECODE"

func fuzzKind(f *testing.F, kind Kind) {
	path := os.Getenv(decoderEnv)
	if path == "" {
		f.Fatalf("%s is not set: run this through make difffuzz, which builds the Rust entry", decoderEnv)
	}
	rust := Rust{Path: path}
	docs, err := CorpusDocuments(kind)
	if err != nil {
		f.Fatal(err)
	}
	caseOf := map[string]string{}
	for _, d := range docs {
		f.Add(d.Bytes)
		caseOf[string(d.Bytes)] = d.ID
	}
	f.Fuzz(func(t *testing.T, doc []byte) {
		id, inCorpus := caseOf[string(doc)]
		if err := Check(t.Context(), rust, kind, doc, inCorpus); err != nil {
			if inCorpus {
				t.Fatalf("corpus case %s: %v", id, err)
			}
			t.Fatal(err)
		}
	})
}

func FuzzPolicy(f *testing.F)      { fuzzKind(f, Policy) }
func FuzzGrants(f *testing.F)      { fuzzKind(f, Grants) }
func FuzzRevokeOwner(f *testing.F) { fuzzKind(f, RevokeOwner) }
func FuzzRevokeAgent(f *testing.F) { fuzzKind(f, RevokeAgent) }
