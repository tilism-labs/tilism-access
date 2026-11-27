package signer

import (
	"bytes"
	"cmp"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func sealedToHelper(t *testing.T, key *ecdh.PrivateKey) (agentdoc.Invite, []byte) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	inviteKey, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	inv := agentdoc.Invite{
		Agent: "agent-m", Expires: 1_700_000_900, InviteID: strings.Repeat("1f", 16), Tenant: "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77",
		InviteKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(inviteKey))), TS: 1_700_000_000,
	}
	head := policydoc.Doc{Version: 7, ReadKeys: policydoc.NewList(policydoc.ReadKey{
		Device: "mac", SealKey: base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()),
	})}
	inv, seal, err := agentdoc.SealInvite(inv, head)
	if err != nil {
		t.Fatal(err)
	}
	return inv, seal
}

func TestOpenSealTellsTheCallerWhatTheHelperAnswered(t *testing.T) {
	sealKey, err := signertest.Key("seal key").ECDH()
	if err != nil {
		t.Fatal(err)
	}
	other, err := signertest.Key("another seal key").ECDH()
	if err != nil {
		t.Fatal(err)
	}
	inv, seal := sealedToHelper(t, sealKey)
	for _, row := range []struct {
		name      string
		key       *ecdh.PrivateKey
		fault     string
		inviteKey string
		notExec   bool
		want      error
	}{
		{name: "a helper that holds the entry's seal key answers its nonce", key: sealKey},
		{name: "an entry that does not open under the helper's seal key is Seal", key: sealKey, inviteKey: "ssh-ed25519 AAAA another", want: agentdoc.ErrSeal},
		{name: "a refusal of another step is no Seal", key: other, want: ErrHelper},
		{name: "a helper with no seal key answers unknown command", want: ErrHelper},
		{name: "a helper that fails for a reason of its own", key: sealKey, fault: signertest.FaultOpenSealFail, want: ErrHelper},
		{name: "an answer that is not the nonce is the helper's fault", key: sealKey, fault: signertest.FaultOpenSealGarbage, want: ErrHelperOutput},
		{name: "a signer that is not an exec helper holds no seal key", notExec: true, want: ErrSealPubUnsupported},
	} {
		t.Run(row.name, func(t *testing.T) {
			setting := ""
			if row.key != nil {
				setting = signertest.SealKeySetting(row.key)
			}
			t.Setenv(signertest.SealKeyEnv, setting)
			t.Setenv(signertest.FaultEnv, row.fault)
			var written [][]byte
			ctx := WithCallbacks(t.Context(), func(argv []string, stdin []byte) ([]byte, []byte, int, error) {
				if argv[0] == openSealCmd {
					written = append(written, slices.Clone(stdin))
				}
				return serveCallback(argv, stdin)
			}, nil)
			s, err := Load(ctx, callbackConfig())
			if err != nil {
				t.Fatal(err)
			}
			if row.notExec {
				_, priv, err := ed25519.GenerateKey(nil)
				if err != nil {
					t.Fatal(err)
				}
				if s, err = ssh.NewSignerFromKey(priv); err != nil {
					t.Fatal(err)
				}
			}
			inviteKey := cmp.Or(row.inviteKey, inv.InviteKey)
			nonce, err := OpenSeal(s, seal, inviteKey)
			if !errors.Is(err, row.want) || (row.want != nil && nonce != nil) {
				t.Fatalf("OpenSeal = %d bytes, %v; want %v", len(nonce), err, row.want)
			}
			if !errors.Is(row.want, agentdoc.ErrSeal) && errors.Is(err, agentdoc.ErrSeal) {
				t.Errorf("OpenSeal = %v, which has the caller cancel the invite on an answer that is no Seal", err)
			}
			if row.want == nil {
				commit, err := agentdoc.Commitment(agentdoc.FlowAgentInvite, inv.Tenant, inv.InviteID, nonce, nil)
				if err != nil || commit != inv.Commits.At(0).Commit {
					t.Errorf("the nonce misses the invite's commitment (%v)", err)
				}
			}
			if want := frameChunks([][]byte{seal, []byte(inviteKey)}); !row.notExec && (len(written) != 1 || !bytes.Equal(written[0], want)) {
				t.Errorf("the helper was sent %d open-seal requests, want 1 that is the seal and the invite key as 2 chunks", len(written))
			}
		})
	}
}

func TestOpenSealClearsTheHelpersAnswer(t *testing.T) {
	key, err := signertest.Key("seal key").ECDH()
	if err != nil {
		t.Fatal(err)
	}
	inv, seal := sealedToHelper(t, key)
	t.Setenv(signertest.SealKeyEnv, signertest.SealKeySetting(key))
	t.Setenv(signertest.FaultEnv, "")
	s, err := Load(WithCallbacks(t.Context(), serveCallback, nil), callbackConfig())
	if err != nil {
		t.Fatal(err)
	}
	e, ok := s.(*execSigner)
	if !ok {
		t.Fatalf("Load gave a %T, want the exec helper", s)
	}
	out := secretCapture()
	nonce, err := e.openSeal(out, seal, inv.InviteKey)
	if err != nil || len(nonce) != agentdoc.NonceSize {
		t.Fatalf("openSeal = %d bytes, %v; want the nonce", len(nonce), err)
	}
	if len(out.b) <= len(nonceAnswer) {
		t.Fatalf("the capture holds %d bytes, so it never held the answer", len(out.b))
	}
	if left := len(out.b[:cap(out.b)]) - bytes.Count(out.b[:cap(out.b)], []byte{0}); left != 0 {
		t.Errorf("the capture still holds %d bytes of the helper's answer after OpenSeal", left)
	}
}
