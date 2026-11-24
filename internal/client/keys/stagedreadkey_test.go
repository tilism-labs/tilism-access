package keys

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

type countingSigner struct {
	ssh.Signer
	signs *int
}

func (c countingSigner) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	*c.signs++
	return c.Signer.Sign(r, data)
}

func TestTheBackupSignsTokensAndNothingElseThroughTheGate(t *testing.T) {
	signs := 0
	key := softSigner(t)
	tokens := adminTokens(gate.New(countingSigner{key, &signs}))
	msg := []byte("a message")
	refused := []struct {
		name string
		data []byte
		want error
	}{
		{"a policy", sshsig.Preimage(policydoc.Namespace, msg), errAdminTokenNamespace},
		{"a key list", sshsig.Preimage(policydoc.KeyListNamespace, msg), errAdminTokenNamespace},
		{"a read token's preimage of another message", sshsig.Preimage(readauth.Namespace, []byte("another message")), errAdminTokenNamespace},
		{"bytes that are no preimage", []byte("bytes"), errAdminTokenNamespace},
		{"an agent's revocation record", sshsig.Preimage(bundle.NamespaceRevokeAgent, msg), errStagedAgentRecord},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tokens.SignMessage(tc.data, msg); !errors.Is(err, tc.want) {
				t.Errorf("SignMessage = %v, want %v", err, tc.want)
			}
		})
	}
	if _, err := tokens.Sign(rand.Reader, sshsig.Preimage(readauth.Namespace, msg)); !errors.Is(err, errAdminTokenNamespace) {
		t.Errorf("Sign = %v, want %v", err, errAdminTokenNamespace)
	}
	if signs != 0 {
		t.Fatalf("the key signed %d times for what was refused", signs)
	}
	for _, namespace := range []string{readauth.Namespace, readauth.CallNamespace} {
		armored, err := sshsig.Sign(tokens, namespace, msg)
		if err != nil {
			t.Fatalf("a token in %s: %v", namespace, err)
		}
		if _, err := sshsig.Verify([]ssh.PublicKey{key.PublicKey()}, namespace, msg, armored); err != nil {
			t.Errorf("the signature in %s does not verify under the key: %v", namespace, err)
		}
	}
	if signs != 2 {
		t.Errorf("the key signed %d times for a read token and a call token, want 2", signs)
	}
}

func TestAWalkSignsOneReadTokenForEachProcedureAndRenewsItBeforeItEnds(t *testing.T) {
	service, err := svc.New("https://coordinator.example", svc.LeafPin([]byte("leaf")).String(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	aud, err := readauth.Audience("123e4567-e89b-42d3-a456-426614174000", service)
	if err != nil {
		t.Fatal(err)
	}
	const getPolicy, listKeyLists, approve = "/tilism.access.owner.v1.OwnerService/GetPolicy", "/tilism.access.owner.v1.OwnerService/ListKeyLists", "/tilism.access.owner.v1.OwnerService/ApproveRequest"
	now, signs := checkTime, 0
	a := Admin{Now: func() time.Time { return now }}
	k := a.adminReadKey(gate.New(countingSigner{softSigner(t), &signs}))
	read := func(proc string) {
		t.Helper()
		if _, err := k.Read(aud, proc, nil); err != nil {
			t.Fatal(err)
		}
	}
	for range 40 {
		read(getPolicy)
	}
	read(listKeyLists)
	if signs != 2 {
		t.Fatalf("a walk of 40 versions signed %d read tokens, want 1 for GetPolicy and 1 for ListKeyLists", signs)
	}
	now = checkTime.Add(readauth.Life - reuseFor)
	read(getPolicy)
	if signs != 2 {
		t.Errorf("a token with exactly a minute left was signed again: %d signatures", signs)
	}
	now = checkTime.Add(readauth.Life - reuseFor + time.Second)
	read(getPolicy)
	if signs != 3 {
		t.Errorf("a token with 59 seconds left was kept: %d signatures, want 3", signs)
	}
	for range 2 {
		if _, err := k.Call(aud, approve, []byte("body")); err != nil {
			t.Fatal(err)
		}
	}
	if signs != 5 {
		t.Errorf("2 call tokens made %d signatures in all, want 5, because a call token is signed for each call", signs)
	}
}

func TestOpenReadKeyRoutesEveryReaderToTheBackupWhileTheReadKeyIsStaged(t *testing.T) {
	service, err := svc.New("https://coordinator.example", svc.LeafPin([]byte("leaf")).String(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	aud, err := readauth.Audience("123e4567-e89b-42d3-a456-426614174000", service)
	if err != nil {
		t.Fatal(err)
	}
	w := newWorld(t, "", presence)
	backup := recoveryKeyOf(w)
	handle, err := handleFile(false)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, backup.Signer.Path, string(handle))
	w.saveWithReadKey(t, []Key{backup})
	w.setState(t, func(s *State) { s.ReadKeyStaged, s.Published = true, true })
	signedBy := func(s State, call bool) string {
		t.Helper()
		k, err := w.admin.OpenReadKey(t.Context(), w.paths.Owner, s)
		if err != nil {
			t.Fatal(err)
		}
		header, err := k.Read(aud, "/tilism.access.owner.v1.OwnerService/GetPolicy", nil)
		if call {
			header, err = k.Call(aud, "/tilism.access.owner.v1.OwnerService/PublishPolicy", []byte("body"))
		}
		if err != nil {
			t.Fatal(err)
		}
		if call {
			tok, err := readauth.ParseCall(header)
			if err != nil {
				t.Fatal(err)
			}
			return tok.Claims().Key
		}
		tok, err := readauth.Parse(header)
		if err != nil {
			t.Fatal(err)
		}
		return tok.Claims().Key
	}
	s := w.ownerState(t)
	readPub, err := names.KeyLine(s.ReadKey)
	if err != nil {
		t.Fatal(err)
	}
	backupFingerprint, readFingerprint := ssh.FingerprintSHA256(w.recovery.PublicKey()), ssh.FingerprintSHA256(readPub)
	for _, call := range []bool{false, true} {
		if got := signedBy(s, call); got != backupFingerprint {
			t.Errorf("while the read key is staged a token (call %v) names %s, want the backup's %s", call, got, backupFingerprint)
		}
	}
	k, err := w.admin.OpenReadKey(t.Context(), w.paths.Owner, s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.SignAgentRecord([]byte("a record")); err == nil || !strings.Contains(err.Error(), "Publish first") {
		t.Errorf("SignAgentRecord = %v, want a refusal that says to publish first", err)
	}
	s.Accepted(policydoc.Doc{Version: 2, ReadKeys: policydoc.NewList(policydoc.ReadKey{Key: s.ReadKey, Device: backup.Label})}, []byte("raw"))
	if s.ReadKeyStaged {
		t.Fatal("a policy that holds the read key left it staged")
	}
	if got := signedBy(s, false); got != readFingerprint {
		t.Errorf("once a policy holds the read key a token names %s, want the read key's %s", got, readFingerprint)
	}
}

func TestAnAdminThatSharesTokensOpensTheBackupOnceAndNeverGivesItToAnotherKey(t *testing.T) {
	w := newWorld(t, "", presence)
	backup := recoveryKeyOf(w)
	handle, err := handleFile(false)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, backup.Signer.Path, string(handle))
	w.saveWithReadKey(t, []Key{backup})
	w.setState(t, func(s *State) { s.ReadKeyStaged, s.Published = true, true })
	s := w.ownerState(t)
	other := Key{Label: "other", Pub: keyLine(w.sk.PublicKey()), Storage: signer.StorageSK, Kind: signer.StorageSK, Signer: signer.Config{Kind: signer.KindSK, Path: filepath.Join(w.paths.Owner, "other")}}
	loads := 0
	inner := w.admin.load
	w.admin.load = func(ctx context.Context, c signer.Config, ask signer.Ask) (*gate.Gate, error) {
		loads++
		return inner(ctx, c, ask)
	}
	tokens := func(a Admin, k Key) *ReadKey {
		t.Helper()
		got, err := a.BackupTokens(t.Context(), k)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	shared := w.admin.ShareTokens()
	first := tokens(shared, backup)
	staged, err := shared.OpenReadKey(t.Context(), w.paths.Owner, s)
	if err != nil {
		t.Fatal(err)
	}
	if staged != first || loads != 1 {
		t.Errorf("a sharing Admin opened the backup %d times and gave 2 readers %p and %p, want 1 opening and the same key", loads, first, staged)
	}
	if got := tokens(shared, other); got == first || loads != 2 {
		t.Errorf("a sharing Admin asked for another key gave the backup's tokens (%v) after %d openings, want a new key after 2", got == first, loads)
	}
	loads = 0
	if a, b := tokens(w.admin, backup), tokens(w.admin, backup); a == b || loads != 2 {
		t.Errorf("an Admin that does not share made %d openings, and gave the same key twice = %v, want 2 openings and 2 keys", loads, a == b)
	}
}
