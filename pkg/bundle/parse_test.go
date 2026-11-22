package bundle

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func grantsDoc() string {
	raw, err := canon.Encode(ptr(baseGrants()))
	if err != nil {
		panic(err)
	}
	return string(raw)
}

func ptr[T any](v T) *T { return &v }

func newVerifier(t *testing.T, keygen string) *sshsig.OpenSSHVerifier {
	t.Helper()
	parent := os.Getenv("TLMACCESS_TEST_SCRATCH")
	if parent == "" {
		if os.Getenv("TILISM_BUILD_IMAGE") == "1" {
			t.Fatal("TLMACCESS_TEST_SCRATCH is not set in the build image, so the tests of Parse cannot run")
		}
		t.Skip("TLMACCESS_TEST_SCRATCH is not set: run the tests through make, which gives the build container a private scratch directory")
	}
	scratch, err := os.MkdirTemp(parent, "bundle-test-") //nolint:usetesting // t.TempDir is under /tmp, which the verifier refuses
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(scratch) }) //nolint:gosec // scratch is the directory MkdirTemp just made
	v, err := sshsig.NewOpenSSHVerifier(t.Context(), keygen, scratch)
	if err != nil {
		t.Fatalf("NewOpenSSHVerifier: %v", err)
	}
	return v
}

func verify(t *testing.T, namespace string, msg []byte) (sshsig.Verified, ssh.PublicKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return verifyBy(t, namespace, msg, []ssh.PublicKey{signer.PublicKey()}, signer), signer.PublicKey()
}

func verifyBy(t *testing.T, namespace string, msg []byte, trusted []ssh.PublicKey, signers ...ssh.Signer) sshsig.Verified {
	t.Helper()
	var armored [][]byte
	for _, s := range signers {
		a, err := sshsig.Sign(s, namespace, msg)
		if err != nil {
			t.Fatal(err)
		}
		armored = append(armored, a)
	}
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Fatal(err)
	}
	keygen, err = filepath.Abs(keygen)
	if err != nil {
		t.Fatal(err)
	}
	v := newVerifier(t, keygen)
	ver, err := v.VerifyAll(context.WithoutCancel(t.Context()), trusted, namespace, msg, armored, len(armored))
	if err != nil {
		t.Fatalf("VerifyAll: %v", err)
	}
	return ver
}

func TestParseTakesTheObjectTypeFromTheNamespace(t *testing.T) {
	grantsHeader := grantsDoc()
	record := revocationDoc(t, KindRevokeNarrowing)
	for _, row := range []struct {
		name      string
		namespace string
		kind      Kind
		msg       string
	}{
		{"a grants document", NamespaceGrants, KindGrants, grantsHeader},
		{"a delegated grants document, which is its own kind", NamespaceGrantsDelegated, KindGrantsDelegated, grantsHeader},
		{"a revocation record", NamespaceRevokeNarrowing, KindRevokeNarrowing, record},
		{"the largest sync proof", NamespaceSync, KindSync, string(syncProofBytes(t, largestSyncProof()))},
	} {
		t.Run(row.name, func(t *testing.T) {
			ver, key := verify(t, row.namespace, []byte(row.msg))
			p, err := Parse(ver)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if p.Namespace() != row.namespace || len(p.Keys()) != 1 || !bytes.Equal(p.Keys()[0].Marshal(), key.Marshal()) || p.Kind() != row.kind {
				t.Errorf("signer or kind lost: %q, %d keys, %v", p.Namespace(), len(p.Keys()), p.Kind())
			}
			d, derr := ParseDraft(row.kind, []byte(row.msg))
			if derr != nil || d.DraftKind() != row.kind {
				t.Fatalf("ParseDraft = %v, %v; want the object Parse read", d.DraftKind(), derr)
			}
			if row.kind == KindSync {
				s, ok := p.SyncProof()
				_, isGrants := p.Grants()
				_, isRecord := p.Revocation()
				if !ok || isGrants || isRecord || s != largestSyncProof() {
					t.Errorf("Parse read %+v, %v; want the proof it was given, and no other object", s, ok)
				}
				return
			}
			if isRevocation(row.kind) {
				r, ok := p.Revocation()
				dr, dok := d.DraftRevocation()
				if _, isGrants := p.Grants(); isGrants || !ok || !dok || string(revocationBytes(t, r)) != row.msg || string(revocationBytes(t, dr)) != row.msg {
					t.Errorf("Parse read %+v, %v; want the record it was given, and no grants document", r, ok)
				}
				return
			}
			g, ok := p.Grants()
			dg, dok := d.DraftGrants()
			if _, isRevocation := p.Revocation(); isRevocation || !ok || !dok || string(grantsBytes(t, g)) != row.msg || string(grantsBytes(t, dg)) != row.msg {
				t.Errorf("Parse read %+v, %v; want the document it was given, and no record", g, ok)
			}
		})
	}
}

func TestParseDraftRefusesAKindItCannotRead(t *testing.T) {
	for _, kind := range []Kind{0, 99} {
		if _, err := ParseDraft(kind, []byte(`{}`)); !errors.Is(err, ErrUnsupported) {
			t.Errorf("ParseDraft(%v) = %v; want ErrUnsupported", kind, err)
		}
	}
}

func TestParsedPanicsWhenParseDidNotMakeIt(t *testing.T) {
	for _, row := range []struct {
		name string
		use  func()
	}{
		{"the zero value's kind", func() { Parsed{}.Kind() }},
		{"the zero value's grants", func() { Parsed{}.Grants() }},
		{"the zero value's revocation", func() { Parsed{}.Revocation() }},
	} {
		t.Run(row.name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Error("no panic")
				}
			}()
			row.use()
		})
	}
}

// TestDraftAndParsedShareNoMethod guards that no interface satisfied by a Parsed is satisfied by a Draft, which would
// let an unsigned draft stand where a verified object is required.
func TestDraftAndParsedShareNoMethod(t *testing.T) {
	parsed := map[string]bool{}
	for m := range reflect.TypeFor[Parsed]().Methods() {
		parsed[m.Name] = true
	}
	for m := range reflect.TypeFor[Draft]().Methods() {
		if parsed[m.Name] {
			t.Errorf("Draft and Parsed both have the method %s", m.Name)
		}
	}
}
