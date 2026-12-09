package enrol

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/hostcert"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func signerOf(t *testing.T, seed byte) ssh.Signer {
	t.Helper()
	s, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func reportSignerOf(seed byte) ssh.Signer {
	return sshsigtest.P384(fmt.Sprint("tlmaccess enrol report key ", seed))
}

func headOf(admins ...ssh.Signer) policydoc.Doc {
	var keys []policydoc.AdminKey
	for _, a := range admins {
		keys = append(keys, policydoc.AdminKey{Key: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(a.PublicKey())))})
	}
	return policydoc.Doc{AdminKeys: policydoc.NewList(keys...)}
}

func realVerifier(t *testing.T) *sshsig.OpenSSHVerifier {
	t.Helper()
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Fatal(err)
	}
	if keygen, err = filepath.Abs(keygen); err != nil {
		t.Fatal(err)
	}
	v, err := sshsig.NewOpenSSHVerifier(t.Context(), keygen, sshsigtest.ScratchDir(t))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func signedBy(t *testing.T, owner ssh.Signer, tenant, host string, ts int64) (doc, sig []byte) {
	t.Helper()
	report := reportSignerOf(9).PublicKey()
	doc, err := hostcert.NewKeyDoc(tenant, host, report, time.Unix(ts, 0))
	if err != nil {
		t.Fatal(err)
	}
	if sig, err = sshsig.Sign(owner, hostreport.NamespaceHostKey, doc); err != nil {
		t.Fatal(err)
	}
	return doc, sig
}

func keptBy(t *testing.T, owner ssh.Signer, ts int64) *hosts.KeptKeyDoc {
	t.Helper()
	doc, sig := signedBy(t, owner, tenant, host, ts)
	return &hosts.KeptKeyDoc{Doc: string(doc), Sig: string(sig), Floor: uint64(ts)} //nolint:gosec // G115: ts is positive
}

func readOf(t *testing.T, head policydoc.Doc, dropped []ssh.PublicKey, kept *hosts.KeptKeyDoc, served *commonv1.Signed) (hostreport.KeyDoc, *hosts.KeptKeyDoc, error) {
	t.Helper()
	f, s := startFake(t, nil)
	if served != nil {
		f.held.Store(&ownerv1.GetHostKeyResponse{KeyDoc: served})
	}
	return ReadKeyDoc(t.Context(), KeyDocRead{Service: s, Tenant: tenant, Host: host, Read: token, Verifier: realVerifier(t), Head: head, Kept: kept, Dropped: dropped, Now: now})
}

func TestReadKeyDocRefusesWhatTheHeadDidNotVouchFor(t *testing.T) {
	const otherTenant = "223e4567-e89b-42d3-a456-426614174000"
	admin, removed, outsider := signerOf(t, 1), signerOf(t, 2), signerOf(t, 3)
	for _, tc := range []struct {
		name      string
		signer    ssh.Signer
		docTenant string
		docHost   string
		at        int64
		kept      *hosts.KeptKeyDoc
		notFound  bool
		forged    bool
		want      error
		uncounted bool
	}{
		{name: "a document signed by a key that this device's chain never held is not the uncounted kind", signer: outsider, at: base + 100, want: sshsig.ErrUntrustedKey},
		{name: "a document signed by a key that the head has since dropped is the uncounted kind", signer: removed, at: base + 100, want: ErrKeyDocUncounted, uncounted: true},
		{name: "a document whose dropped key's signature is over another document is not the uncounted kind", signer: removed, forged: true, at: base + 100, want: ErrKeyDocUnverified},
		{name: "a document of another host that a dropped key signed is not the uncounted kind", signer: removed, docHost: "db1.example.test", at: base + 100, want: ErrKeyDocUnverified},
		{name: "a document whose admin signature is over another document is the unverified kind", forged: true, at: base + 100, want: ErrKeyDocUnverified},
		{name: "a document of another host", docHost: "db1.example.test", at: base + 100, want: ErrKeyDocScope},
		{name: "a document of another tenant", docTenant: otherTenant, at: base + 100, want: ErrKeyDocScope},
		{name: "a document older than the kept one", at: base + 100, kept: keptBy(t, admin, base+200), want: hostreport.ErrNotNewer},
		{name: "a document older than a kept one whose signer the head has since dropped", at: base + 150, kept: keptBy(t, removed, base+200), want: hostreport.ErrNotNewer},
		{name: "the kept document served again under a current admin, whose signer the head has since dropped", at: base + 200, kept: keptBy(t, removed, base+200), want: hostreport.ErrNotNewer},
		{name: "no document held by the service", notFound: true, want: ErrNoKeyDoc},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var served *commonv1.Signed
			if !tc.notFound {
				doc, sig := signedBy(t, cmp.Or(tc.signer, admin), cmp.Or(tc.docTenant, tenant), cmp.Or(tc.docHost, host), tc.at)
				if tc.forged {
					_, sig = signedBy(t, cmp.Or(tc.signer, admin), tenant, host, tc.at+1)
				}
				served = &commonv1.Signed{Payload: doc, Sig: sig}
			}
			got, rec, err := readOf(t, headOf(admin), []ssh.PublicKey{removed.PublicKey()}, tc.kept, served)
			if !errors.Is(err, tc.want) || rec != nil || got != (hostreport.KeyDoc{}) {
				t.Fatalf("ReadKeyDoc = %+v, %+v, %v, want %v, no document and no record", got, rec, err, tc.want)
			}
			if uncounted := errors.Is(err, ErrKeyDocUncounted); uncounted != tc.uncounted {
				t.Errorf("ReadKeyDoc = %v, which is ErrKeyDocUncounted: %v, want %v", err, uncounted, tc.uncounted)
			}
		})
	}
}

func TestReadKeyDocKeepsADocumentThatTheHeadVouchesForAndTheFloorAllows(t *testing.T) {
	admin, second := signerOf(t, 1), signerOf(t, 4)
	held := keptBy(t, admin, base+200)
	held.HeadVersion, held.RekeyedAfter = 7, 2
	newer, newerSig := signedBy(t, admin, tenant, host, base+300)
	otherKey, err := hostcert.NewKeyDoc(tenant, host, reportSignerOf(8).PublicKey(), time.Unix(base+200, 0))
	if err != nil {
		t.Fatal(err)
	}
	otherSig, err := sshsig.Sign(admin, hostreport.NamespaceHostKey, otherKey)
	if err != nil {
		t.Fatal(err)
	}
	_, s := startFake(t, reply(ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED, nil))
	uploadHead := headOf(admin)
	uploadHead.Version = 3
	uploaded, err := UploadKeyDoc(t.Context(), token, s, tenant, KeptTrust{Verifier: realVerifier(t), Head: uploadHead}, nil, otherKey, otherSig, now)
	if err != nil {
		t.Fatal(err)
	}
	unstamped := &hosts.KeptKeyDoc{Doc: string(otherKey), Sig: string(otherSig), Floor: base + 200}
	head := headOf(admin, second)
	head.Version = 6
	fresh := keptBy(t, admin, base+100)
	fresh.HeadVersion = 6
	for _, tc := range []struct {
		name   string
		signer ssh.Signer
		kept   *hosts.KeptKeyDoc
		ts     int64
		want   *hosts.KeptKeyDoc
	}{
		{name: "any document that verifies, when none is kept, is kept under the read's head", ts: base + 100, want: fresh},
		{name: "a newer document of the same key replaces the kept one and keeps its key change mark", kept: held, ts: base + 300,
			want: &hosts.KeptKeyDoc{Doc: string(newer), Sig: string(newerSig), Floor: base + 300, HeadVersion: 6, RekeyedAfter: 2}},
		{name: "a newer document of another key over this device's upload is marked as rekeyed after the upload's head", kept: uploaded, ts: base + 300,
			want: &hosts.KeptKeyDoc{Doc: string(newer), Sig: string(newerSig), Floor: base + 300, HeadVersion: 6, RekeyedAfter: 3}},
		{name: "a newer document of another key over a record with no head is marked as rekeyed after the read's head", kept: unstamped, ts: base + 300,
			want: &hosts.KeptKeyDoc{Doc: string(newer), Sig: string(newerSig), Floor: base + 300, HeadVersion: 6, RekeyedAfter: 6}},
		{name: "the kept document served under another current admin is a duplicate, and the record keeps its own signature", signer: second, kept: held, ts: base + 200, want: held},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, sig := signedBy(t, cmp.Or(tc.signer, admin), tenant, host, tc.ts)
			got, rec, err := readOf(t, head, nil, tc.kept, &commonv1.Signed{Payload: doc, Sig: sig})
			if err != nil || rec == nil || *rec != *tc.want || got.Host != host || got.TS != uint64(tc.ts) { //nolint:gosec // G115: ts is positive
				t.Fatalf("ReadKeyDoc = %+v, %+v, %v, want the document at %d and the record %+v", got, rec, err, tc.ts, tc.want)
			}
		})
	}
}
