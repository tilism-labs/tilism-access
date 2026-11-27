package main

import (
	"bytes"
	"encoding/binary"
	"slices"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/testvectors"
)

const (
	recoveryChunkCount = 5
	moveChunkCount     = 6
	moveHeadChunk      = 4
)

func requestChunks(t *testing.T, stdin []byte, n int) (chunks [][]byte, sigs [][]byte) {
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
	if chunks = split(stdin); len(chunks) != n {
		t.Fatalf("the request has %d chunks; want %d, the last the chunk of signatures", len(chunks), n)
	}
	return chunks, split(chunks[n-1])
}

type signaturesGuards struct {
	threshold  uint64
	version    uint64
	helperKey  bool
	policyList bool
	recovery   bool
}

type signaturesFixture struct {
	rows   []signerRow
	corpus map[string][]byte
	helper string
	kit    *carryKit
}

func newSignaturesFixture(t *testing.T) signaturesFixture {
	t.Helper()
	g := &gen{root: ".."}
	rows, err := g.signerRows()
	if err != nil {
		t.Fatal(err)
	}
	_, helperPub, err := g.readKey("ecdsa-p256")
	if err != nil {
		t.Fatal(err)
	}
	k, err := g.newSignerKit()
	if err != nil {
		t.Fatal(err)
	}
	cases, err := testvectors.LoadSigner()
	if err != nil {
		t.Fatal(err)
	}
	corpus := map[string][]byte{}
	for _, c := range cases {
		corpus[c.ID] = c.File("stdin")
	}
	return signaturesFixture{rows: rows, corpus: corpus, helper: string(bytes.TrimSpace(helperPub)), kit: newCarryKit(k)}
}

// hold holds the checked-in stdin of row id to the row's bytes, so that a rerun repeats the signatures, and holds the row's
// policy and key list to want.
func (f signaturesFixture) hold(t *testing.T, id string, n int, want signaturesGuards) (policydoc.Doc, [][]byte, [][]byte) {
	t.Helper()
	var stdin []byte
	for _, r := range f.rows {
		if r.id == id {
			stdin = r.stdin
		}
	}
	if stdin == nil {
		t.Fatal("no row has this id")
	}
	if !bytes.Equal(f.corpus[id], stdin) {
		t.Error("the checked-in stdin is not the bytes that the row builds")
	}
	chunks, sigs := requestChunks(t, stdin, n)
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
	if got := hasAdminKey(doc, f.helper); got != want.helperKey {
		t.Errorf("the helper's key is an admin key: %t; want %t", got, want.helperKey)
	}
	if got := slices.Contains(doc.RecoveryKeys(), f.helper); got != want.recovery {
		t.Errorf("the helper's key is a recovery key: %t; want %t", got, want.recovery)
	}
	policyList, err := policydoc.EncodeKeyList(policydoc.NewKeyList(doc, policydoc.Hash(chunks[1])))
	if err != nil {
		t.Fatal(err)
	}
	if got := bytes.Equal(policyList, chunks[3]); got != want.policyList {
		t.Errorf("the key list is the policy's: %t; want %t", got, want.policyList)
	}
	return doc, chunks, sigs
}

func hasAdminKey(doc policydoc.Doc, line string) bool {
	for _, k := range doc.AdminKeys.All() {
		if k.Key == line {
			return true
		}
	}
	return false
}

func parseKeys(t *testing.T, lines []string) []ssh.PublicKey {
	t.Helper()
	keys := make([]ssh.PublicKey, 0, len(lines))
	for _, line := range lines {
		pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, pk)
	}
	return keys
}

func TestEveryRecoveryRowIsRefusedForItsOwnGuard(t *testing.T) {
	f := newSignaturesFixture(t)
	for _, want := range []struct {
		id     string
		signed bool
		signaturesGuards
	}{
		{"sign-recovery-publish-accept-recovery-key-signs", true, signaturesGuards{1, 2, true, true, false}},
		{"sign-recovery-publish-refuse-no-recovery-key-signer", false, signaturesGuards{1, 2, true, true, false}},
		{"sign-recovery-publish-refuse-admin-threshold-2", true, signaturesGuards{2, 2, true, true, false}},
		{"sign-recovery-publish-refuse-version-1", true, signaturesGuards{1, 1, true, true, false}},
		{"sign-recovery-publish-refuse-helper-key-not-admin", true, signaturesGuards{1, 2, false, true, false}},
		{"sign-recovery-publish-refuse-helper-key-recovery", true, signaturesGuards{1, 2, true, true, true}},
		{"sign-recovery-publish-refuse-key-list-not-the-policys", true, signaturesGuards{1, 2, true, false, false}},
	} {
		t.Run(want.id, func(t *testing.T) {
			doc, chunks, sigs := f.hold(t, want.id, recoveryChunkCount, want.signaturesGuards)
			passed, err := sshsig.CheckAll(parseKeys(t, doc.RecoveryKeys()), policydoc.Namespace, chunks[1], sigs, 1)
			if want.signed && (err != nil || passed != 1) {
				t.Errorf("CheckAll = %d, %v; want the 1 signature of the policy's recovery key", passed, err)
			}
			if !want.signed && err == nil {
				t.Errorf("CheckAll = %d, nil; want a refusal, since no recovery key of the policy signed", passed)
			}
		})
	}
}
