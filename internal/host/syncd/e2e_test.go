//go:build unix

package syncd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"iter"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	hostsyncv1 "github.com/tilism-labs/tilism-access/pkg/proto/hostsync/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func TestAFetchedDocumentAndAForgedProofReachApplyAsSent(t *testing.T) {
	v := newVerifier(t)
	admin, syncKey, forger := testSigner(t, "admin"), testSigner(t, "sync"), testSigner(t, "forger")
	_, doc, err := bundle.NewGrantsDraft(bundle.Grants{
		Tenant: testTenant, Server: "s1", Version: 1, Expires: 2_000_000_000,
		AdminKeys: bundle.NewList(keyLine(admin)), AdminThreshold: 1, SyncKeys: bundle.NewList(keyLine(syncKey)),
		NarrowingKey: keyLine(testSigner(t, "narrowing")), RoutineCA: keyLine(testSigner(t, "routine")),
	})
	if err != nil {
		t.Fatal(err)
	}
	docSig := sign(t, admin, bundle.NamespaceGrants, doc)
	head := bundle.RecordID(doc)

	f := newFixture(t)
	k := newCoordinator(t)
	sent := make(chan *hostsyncv1.Proof, 1)
	k.fetch = func(_ context.Context, req *hostsyncv1.FetchRequest) (*hostsyncv1.FetchResponse, error) {
		switch {
		case req.Previous == nil && req.After == nil:
			return &hostsyncv1.FetchResponse{Answer: &hostsyncv1.FetchResponse_Grants{Grants: &commonv1.Entry{Object: doc, Sigs: [][]byte{docSig}}}}, nil
		case req.GetPrevious() == head:
			raw := fmt.Appendf(nil, `{"aud":"a1.example.test %s %s","head_hash":%q,"head_version":1,"host":"s1","nonce":%q,"records":"sha256:%s","ts":%d}`,
				k.url, k.pin, head, req.GetNonce(), strings.Repeat("0", 64), time.Now().Unix())
			sig, err := sshsig.Sign(forger, bundle.NamespaceSync, raw)
			if err != nil {
				return nil, err
			}
			p := &hostsyncv1.Proof{Proof: raw, Sig: sig}
			sent <- p
			return &hostsyncv1.FetchResponse{Answer: &hostsyncv1.FetchResponse_Proof{Proof: p}}, nil
		}
		return &hostsyncv1.FetchResponse{}, nil
	}
	f.point(k)
	f.report("")
	s, w := f.start()
	if _, err := s.round(t.Context(), w); err != nil {
		t.Fatal(err)
	}
	got := f.drain()
	if len(got.Items) != 1 || got.Items[0].Kind != wire.KindGrants || !bytes.Equal(got.Items[0].Object, doc) || !slices.EqualFunc(got.Items[0].Sigs, [][]byte{docSig}, bytes.Equal) {
		t.Fatalf("apply read %d files; want the grants document and its signature as sent", len(got.Items))
	}

	nonce := f.report(head)
	if _, err := s.round(t.Context(), w); err != nil {
		t.Fatal(err)
	}
	p := <-sent
	got = f.drain()
	if len(got.Items) != 1 || got.Items[0].Kind != wire.KindSync || !bytes.Equal(got.Items[0].Object, p.Proof) || !bytes.Equal(got.Items[0].Sigs[0], p.Sig) {
		t.Fatalf("apply read %d files; want the proof and its signature as sent", len(got.Items))
	}
	verified, err := v.VerifyAll(t.Context(), []ssh.PublicKey{admin.PublicKey()}, bundle.NamespaceGrants, doc, [][]byte{docSig}, 1)
	if err != nil {
		t.Fatal(err)
	}
	applied, err := bundle.Parse(verified)
	if err != nil {
		t.Fatal(err)
	}
	want := verify.Expect{Aud: fmt.Sprintf("a1.example.test %s %s", k.url, k.pin), Host: "s1", Nonces: []string{nonce}, Records: "sha256:" + strings.Repeat("0", 64), Now: time.Now()}
	_, err = verify.New(v, appliedState{applied}, nil).SyncProof(t.Context(), got.Items[0].Object, got.Items[0].Sigs[0], want)
	if !errors.Is(err, verify.ErrNotSync) {
		t.Errorf("verify gave %v for the forged proof, want ErrNotSync", err)
	}
}

// A signature covers the bytes of an object as the coordinator sent them, so sync hands them to apply unchanged. These bytes
// are not canonical JSON, and a parse followed by an encode would write them differently.
func TestASignedObjectThatAReEncodeWouldChangeReachesApplyAsSent(t *testing.T) {
	odd := []byte("{ \"k\" : 1 }\n")
	sig := sign(t, testSigner(t, "admin"), bundle.NamespaceGrants, odd)
	entry := &commonv1.Entry{Object: odd, Sigs: [][]byte{sig}}
	for _, c := range []struct {
		name   string
		kind   wire.Kind
		answer *hostsyncv1.FetchResponse
	}{
		{"a grants document", wire.KindGrants, &hostsyncv1.FetchResponse{Answer: &hostsyncv1.FetchResponse_Grants{Grants: entry}}},
		{"a record", wire.KindRevocation, &hostsyncv1.FetchResponse{Answer: &hostsyncv1.FetchResponse_Records{Records: &hostsyncv1.Records{Entries: []*commonv1.Entry{entry}}}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			k := newCoordinator(t)
			k.fetch = func(_ context.Context, req *hostsyncv1.FetchRequest) (*hostsyncv1.FetchResponse, error) {
				if req.After == nil && req.AfterRecord == nil {
					return c.answer, nil
				}
				return &hostsyncv1.FetchResponse{}, nil
			}
			f.point(k)
			f.report("")
			s, w := f.start()
			if _, err := s.round(t.Context(), w); err != nil {
				t.Fatal(err)
			}
			got := f.drain()
			if len(got.Items) != 1 {
				t.Fatalf("apply read %d files, want 1 %s", len(got.Items), c.kind)
			}
			if item := got.Items[0]; item.Kind != c.kind || !bytes.Equal(item.Object, odd) || !slices.EqualFunc(item.Sigs, [][]byte{sig}, bytes.Equal) {
				t.Errorf("apply read a %s of %q, want a %s of %q with the signature as sent", item.Kind, item.Object, c.kind, odd)
			}
		})
	}
}

func testSigner(t *testing.T, name string) ssh.Signer {
	t.Helper()
	seed := sha256.Sum256([]byte("syncd e2e key " + name))
	s, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed[:]))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func keyLine(s ssh.Signer) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
}

func sign(t *testing.T, s ssh.Signer, namespace string, msg []byte) []byte {
	t.Helper()
	sig, err := sshsig.Sign(s, namespace, msg)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

type appliedState struct{ doc bundle.Parsed }

func (s appliedState) AppliedCurrent(context.Context) (bundle.Current, bool, error) {
	return s.doc.Current(), true, nil
}
func (appliedState) Enrolment(context.Context) (verify.Enrolment, error) {
	return verify.Enrolment{}, nil
}
func (appliedState) ThresholdFloor(context.Context) (int, error) { return 0, nil }
func (appliedState) Replaced(context.Context) ([]string, error)  { return nil, nil }
func (appliedState) Records(context.Context) iter.Seq2[bundle.Stored, error] {
	return func(func(bundle.Stored, error) bool) {}
}

// newVerifier is the real verifier, which needs the scratch directory that only the build container provides in
// TLMACCESS_TEST_SCRATCH. Outside the image the test is skipped, and inside it the test fails, so that a change to the
// container cannot drop it unnoticed.
func newVerifier(t *testing.T) *sshsig.OpenSSHVerifier {
	t.Helper()
	parent := os.Getenv("TLMACCESS_TEST_SCRATCH")
	if parent == "" {
		if os.Getenv("TILISM_BUILD_IMAGE") == "1" {
			t.Fatal("TLMACCESS_TEST_SCRATCH is not set in the build image, so the real verifier cannot run")
		}
		t.Skip("TLMACCESS_TEST_SCRATCH is not set: run the tests through make, which gives the build container a private scratch directory")
	}
	scratch, err := os.MkdirTemp(parent, "syncd-test-") //nolint:usetesting // t.TempDir is under /tmp, which the verifier refuses
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(scratch) }) //nolint:gosec // scratch is the directory MkdirTemp just made
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Fatal(err)
	}
	if keygen, err = filepath.Abs(keygen); err != nil {
		t.Fatal(err)
	}
	v, err := sshsig.NewOpenSSHVerifier(t.Context(), keygen, scratch)
	if err != nil {
		t.Fatalf("NewOpenSSHVerifier: %v", err)
	}
	return v
}
