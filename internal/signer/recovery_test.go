package signer

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func recoveryRequest(t testing.TB) (policy, keyList Document, sigs [][]byte) {
	t.Helper()
	d := policyDoc(t, tenantA, 2)
	d.AdminKeys = canon.NewList(
		policydoc.AdminKey{Key: keyLine(t, 1), Label: "laptop", Kind: "software"},
		policydoc.AdminKey{Key: keyLine(t, 5), Label: "recovery", Kind: policydoc.KindRecovery})
	policy, keyList = policyOf(t, d)
	sig, err := sshsig.Sign(chainSigner(t, 5), policydoc.Namespace, policy.Msg)
	if err != nil {
		t.Fatal(err)
	}
	return policy, keyList, [][]byte{sig}
}

func TestSignRecoveryPublishRefusesAShapeBeforeTheHelperRuns(t *testing.T) {
	for _, row := range []struct {
		name   string
		change func(sigs *[][]byte)
		text   string
	}{
		{name: "no signature", text: "0 signatures", change: func(sigs *[][]byte) { *sigs = nil }},
		{name: "16 signatures", text: "16 signatures, and a helper takes 1 to 15", change: func(sigs *[][]byte) {
			*sigs = slices.Repeat((*sigs)[:1], 16)
		}},
		{name: "an empty signature", text: "a signature of 0 bytes", change: func(sigs *[][]byte) {
			*sigs = append(*sigs, nil)
		}},
		{name: "a signature of 16,385 bytes", text: "a signature of 16385 bytes", change: func(sigs *[][]byte) {
			*sigs = append(*sigs, bytes.Repeat([]byte{'x'}, maxFollowSig+1))
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, logPath := loadHelper(t, "")
			policy, keyList, sigs := recoveryRequest(t)
			row.change(&sigs)
			_, err := SignRecoveryPublish(s, policy, keyList, sigs)
			if !errors.Is(err, ErrShape) || !strings.Contains(err.Error(), row.text) {
				t.Errorf("error = %v, want %v and the text %q", err, ErrShape, row.text)
			}
			if c := batchCalls(t, logPath); len(c) != 0 {
				t.Errorf("the helper was asked %q, and it should not have been run", c)
			}
		})
	}
}

func TestTheLargestRecoveryRequestIsTheSpecsFloor(t *testing.T) {
	const floor = 4_514_089
	p := Publish{
		Policy:  document(policydoc.Namespace, make([]byte, policydoc.MaxDocument)),
		KeyList: document(policydoc.KeyListNamespace, make([]byte, policydoc.MaxKeyList)),
	}
	sigs := slices.Repeat([][]byte{make([]byte, maxFollowSig)}, maxRecoverySigs)
	if got := len(recoveryStdin(p, sigs)); got != floor {
		t.Errorf("the largest request is %d bytes, want %d", got, floor)
	}
}

// A stop is a stop with nothing signed: the helper is asked once, and the recovery is never asked again with fewer
// chunks or signed on its own.
func TestSignRecoveryPublishMapsEachAnswer(t *testing.T) {
	signertest.NeedVerifier(t)
	for _, row := range []struct {
		name     string
		fault    string
		want     error
		wantText string
		wantNot  string
	}{
		{name: "a signed pair"},
		{name: "bad framing", fault: signertest.FaultBadFraming, want: ErrFramingRefused, wantText: "the recovery stops", wantNot: "asks again"},
		{name: "refused", fault: signertest.FaultDecline, want: ErrDeclined, wantText: recoveryDeclined},
		{name: "unknown command", fault: signertest.FaultNoBatch, want: ErrBatchUnsupported},
	} {
		t.Run(row.name, func(t *testing.T) {
			state := t.TempDir()
			t.Setenv(signertest.StateEnv, state)
			s, logPath := loadHelper(t, row.fault)
			policy, keyList, sigs := recoveryRequest(t)
			got, err := SignRecoveryPublish(s, policy, keyList, sigs)
			assertOnly(t, err, row.want)
			if c := batchCalls(t, logPath); !slices.Equal(c, []string{recoveryPublishCmd}) {
				t.Errorf("the helper was asked %q, want 1 %s", c, recoveryPublishCmd)
			}
			if err != nil {
				if !strings.Contains(err.Error(), row.wantText) || (row.wantNot != "" && strings.Contains(err.Error(), row.wantNot)) {
					t.Errorf("the error %v should say %q and not %q", err, row.wantText, row.wantNot)
				}
				if got.Policy != nil || got.KeyList != nil {
					t.Errorf("signatures came back with %v", err)
				}
				if a, err := signertest.Approvals(state); err != nil || len(a) != 0 {
					t.Errorf("the owner was asked %v, %v, want no approval", a, err)
				}
				return
			}
			verifyDoc(t, s, policydoc.Namespace, policy, got.Policy)
			verifyDoc(t, s, policydoc.KeyListNamespace, keyList, got.KeyList)
			if v, h, err := signertest.Baseline(state); err != nil || v != 2 || h != policydoc.Hash(policy.Msg) {
				t.Errorf("the helper's baseline is version %d with hash %q, %v, want the recovery policy's version 2 and hash", v, h, err)
			}
		})
	}
}
