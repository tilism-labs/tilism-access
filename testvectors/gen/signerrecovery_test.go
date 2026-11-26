package main

import (
	"bytes"
	"encoding/binary"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/testvectors"
)

func recoveryChunks(t *testing.T, stdin []byte) (chunks [][]byte, sigs [][]byte) {
	t.Helper()
	split := func(b []byte) [][]byte {
		var out [][]byte
		for len(b) > 0 {
			if len(b) < 4 || int64(binary.BigEndian.Uint32(b)) > int64(len(b)-4) {
				t.Fatalf("a chunk runs past the %d bytes that are left", len(b))
			}
			n := binary.BigEndian.Uint32(b)
			out, b = append(out, b[4:4+n]), b[4+n:]
		}
		return out
	}
	if chunks = split(stdin); len(chunks) != 5 {
		t.Fatalf("the request has %d chunks; want the pair's 4 and the chunk of signatures", len(chunks))
	}
	return chunks, split(chunks[4])
}

func TestEveryRecoveryRowIsRefusedForItsOwnGuard(t *testing.T) {
	g := &gen{root: ".."}
	rows, err := g.signerRows()
	if err != nil {
		t.Fatal(err)
	}
	_, helperPub, err := g.readKey("ecdsa-p256")
	if err != nil {
		t.Fatal(err)
	}
	helper := string(bytes.TrimSpace(helperPub))
	cases, err := testvectors.LoadSigner()
	if err != nil {
		t.Fatal(err)
	}
	corpus := map[string][]byte{}
	for _, c := range cases {
		corpus[c.ID] = c.File("stdin")
	}
	for _, want := range []struct {
		id         string
		signed     bool
		threshold  uint64
		version    uint64
		helperKey  bool
		policyList bool
	}{
		{id: "sign-recovery-publish-accept-recovery-key-signs", signed: true, threshold: 1, version: 2, helperKey: true, policyList: true},
		{id: "sign-recovery-publish-refuse-no-recovery-key-signer", signed: false, threshold: 1, version: 2, helperKey: true, policyList: true},
		{id: "sign-recovery-publish-refuse-admin-threshold-2", signed: true, threshold: 2, version: 2, helperKey: true, policyList: true},
		{id: "sign-recovery-publish-refuse-version-1", signed: true, threshold: 1, version: 1, helperKey: true, policyList: true},
		{id: "sign-recovery-publish-refuse-helper-key-not-admin", signed: true, threshold: 1, version: 2, helperKey: false, policyList: true},
		{id: "sign-recovery-publish-refuse-key-list-not-the-policys", signed: true, threshold: 1, version: 2, helperKey: true, policyList: false},
	} {
		t.Run(want.id, func(t *testing.T) {
			var stdin []byte
			for _, r := range rows {
				if r.id == want.id {
					stdin = r.stdin
				}
			}
			if stdin == nil {
				t.Fatal("no row has this id")
			}
			if !bytes.Equal(corpus[want.id], stdin) {
				t.Error("the checked-in stdin is not the bytes that the row builds")
			}
			chunks, sigs := recoveryChunks(t, stdin)
			draft, err := policydoc.ParseDraft(chunks[1])
			if err != nil {
				t.Fatal(err)
			}
			doc := draft.DraftDoc()
			if doc.AdminThreshold != want.threshold {
				t.Errorf("admin_threshold = %d; want %d", doc.AdminThreshold, want.threshold)
			}
			if doc.Version != want.version {
				t.Errorf("version = %d; want %d", doc.Version, want.version)
			}
			helperKey := false
			for _, k := range doc.AdminKeys.All() {
				helperKey = helperKey || k.Key == helper
			}
			if helperKey != want.helperKey {
				t.Errorf("the helper's key is an admin key: %t; want %t", helperKey, want.helperKey)
			}
			policyList, err := policydoc.EncodeKeyList(policydoc.NewKeyList(doc, policydoc.Hash(chunks[1])))
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(policyList, chunks[3]) != want.policyList {
				t.Errorf("the key list is the policy's: %t; want %t", !want.policyList, want.policyList)
			}
			var recovery []ssh.PublicKey
			for _, line := range doc.RecoveryKeys() {
				pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
				if err != nil {
					t.Fatal(err)
				}
				recovery = append(recovery, pk)
			}
			passed, err := sshsig.CheckAll(recovery, policydoc.Namespace, chunks[1], sigs, 1)
			if want.signed && (err != nil || passed != 1) {
				t.Errorf("CheckAll = %d, %v; want the 1 signature of the policy's recovery key", passed, err)
			}
			if !want.signed && err == nil {
				t.Errorf("CheckAll = %d, nil; want a refusal, since no recovery key of the policy signed", passed)
			}
		})
	}
}
