package main

import (
	"bytes"
	"testing"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

type moveGuards struct {
	tenant   bool
	below    bool
	previous bool
	inHead   bool
	exact    bool
	signed   bool
}

func TestEveryMoveRowIsRefusedForItsOwnGuard(t *testing.T) {
	f := newSignaturesFixture(t)
	for _, want := range []struct {
		id string
		signaturesGuards
		moveGuards
	}{
		{"sign-move-publish-accept-old-key-signs", signaturesGuards{1, 2, true, true, false}, moveGuards{true, true, true, false, true, true}},
		{"sign-move-publish-refuse-admin-threshold-2", signaturesGuards{2, 2, true, true, false}, moveGuards{true, true, true, false, true, true}},
		{"sign-move-publish-refuse-version-1", signaturesGuards{1, 1, true, true, false}, moveGuards{true, false, false, false, true, true}},
		{"sign-move-publish-refuse-helper-key-not-admin", signaturesGuards{1, 2, false, true, false}, moveGuards{true, true, true, false, true, true}},
		{"sign-move-publish-refuse-helper-key-recovery", signaturesGuards{1, 2, true, true, true}, moveGuards{true, true, true, false, true, true}},
		{"sign-move-publish-refuse-key-list-not-the-policys", signaturesGuards{1, 2, true, false, false}, moveGuards{true, true, true, false, true, true}},
		{"sign-move-publish-refuse-head-other-tenant", signaturesGuards{1, 2, true, true, false}, moveGuards{false, true, true, false, true, true}},
		{"sign-move-publish-refuse-head-not-version-below", signaturesGuards{1, 2, true, true, false}, moveGuards{true, false, true, false, true, true}},
		{"sign-move-publish-refuse-head-not-previous", signaturesGuards{1, 2, true, true, false}, moveGuards{true, true, false, false, true, true}},
		{"sign-move-publish-refuse-helper-key-in-head", signaturesGuards{1, 2, true, true, false}, moveGuards{true, true, true, true, true, true}},
		{"sign-move-publish-refuse-policy-not-head-plus-helper-key", signaturesGuards{1, 2, true, true, false}, moveGuards{true, true, true, false, false, true}},
		{"sign-move-publish-refuse-signer-not-old", signaturesGuards{1, 2, true, true, false}, moveGuards{true, true, true, false, true, false}},
	} {
		t.Run(want.id, func(t *testing.T) {
			doc, chunks, sigs := f.hold(t, want.id, moveChunkCount, want.signaturesGuards)
			raw := chunks[moveHeadChunk]
			draft, err := policydoc.ParseDraft(raw)
			if err != nil {
				t.Fatalf("the head chunk is no policy: %v", err)
			}
			head := draft.DraftDoc()
			if got := head.Tenant == doc.Tenant; got != want.tenant {
				t.Errorf("the head is of the policy's tenant: %t; want %t", got, want.tenant)
			}
			if got := head.Version+1 == doc.Version; got != want.below {
				t.Errorf("the head is at the version below the policy's: %t; want %t", got, want.below)
			}
			if got := doc.Previous == policydoc.Hash(raw); got != want.previous {
				t.Errorf("the policy's previous is the head's hash: %t; want %t", got, want.previous)
			}
			if got := hasAdminKey(head, f.helper); got != want.inHead {
				t.Errorf("the head holds the helper's key: %t; want %t", got, want.inHead)
			}
			moved, exact := movedDevice(t, head, doc)
			if exact != want.exact {
				t.Errorf("the policy is the head with only the move's change: %t; want %t", exact, want.exact)
			}
			var old []string
			for _, k := range head.AdminKeys.All() {
				if k.Label == moved {
					old = append(old, k.Key)
				}
			}
			passed, err := sshsig.CheckAll(parseKeys(t, old), policydoc.Namespace, chunks[1], sigs, 1)
			if got := err == nil && passed >= 1; got != want.signed {
				t.Errorf("the admin key of the head whose read key moves signed the policy: %t; want %t", got, want.signed)
			}
		})
	}
}

func movedDevice(t *testing.T, head, next policydoc.Doc) (string, bool) {
	t.Helper()
	inHead := map[policydoc.AdminKey]bool{}
	for _, k := range head.AdminKeys.All() {
		inHead[k] = true
	}
	var added []policydoc.AdminKey
	for _, k := range next.AdminKeys.All() {
		if !inHead[k] {
			added = append(added, k)
		}
		delete(inHead, k)
	}
	headReads := map[policydoc.ReadKey]bool{}
	for _, k := range head.ReadKeys.All() {
		headReads[k] = true
	}
	moved, changed := "", 0
	for _, k := range next.ReadKeys.All() {
		if headReads[k] {
			delete(headReads, k)
			continue
		}
		changed++
		for h := range headReads {
			if h.Key == k.Key && h.SealKey == k.SealKey {
				moved = h.Device
				delete(headReads, h)
				if len(added) == 1 && k.Device != added[0].Label {
					changed++
				}
			}
		}
	}
	shape := len(added) == 1 && len(inHead) == 0 && changed == 1 && moved != "" && len(headReads) == 0
	rest := head
	rest.Tenant, rest.Version, rest.Previous, rest.Expires = next.Tenant, next.Version, next.Previous, next.Expires
	rest.AdminKeys, rest.ReadKeys = next.AdminKeys, next.ReadKeys
	a, errA := policydoc.Encode(&rest)
	b, errB := policydoc.Encode(&next)
	if errA != nil || errB != nil {
		t.Fatalf("encode: %v, %v", errA, errB)
	}
	return moved, shape && bytes.Equal(a, b)
}
