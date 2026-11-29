package gate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"slices"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

type touchSigner struct {
	ssh.Signer
	signs *int
}

func (s touchSigner) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	*s.signs++
	return s.Signer.Sign(r, data)
}

func publishRecords(t *testing.T) [][]byte {
	t.Helper()
	retire := bundle.NewList(bundle.RecordID([]byte("a record")))
	return [][]byte{
		ownerRecord(t, bundle.Revocation{Add: bundle.NewList(bundle.Target{Key: adminKeyLine(t)})}),
		ownerRecord(t, bundle.Revocation{Add: bundle.NewList(bundle.Target{Key: adminKeyLine(t)})}),
		ownerRecord(t, bundle.Revocation{Retire: retire}),
	}
}

func publishEntries() []signer.Entry {
	return []signer.Entry{{Doc: []byte("a record"), Sigs: [][]byte{[]byte("armored signature")}}}
}

func TestEachRecordOfAPublishTakesOneSignatureOfItsOwn(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	policy, keyList := policyWithHosts(t, "a")
	records := publishRecords(t)
	tests := []struct {
		name string
		sign func(g *Gate) (Signed, error)
		pair int
	}{
		{"SignPublish", func(g *Gate) (Signed, error) {
			return g.SignPublish(Publish{Policy: policy, KeyList: keyList, Grants: [][]byte{grantsFor(t, policy, "a")}, Entries: publishEntries(), Records: records})
		}, 3},
		{"SignHostCerts then SignApproved", func(g *Gate) (Signed, error) {
			cert := newHostCert(t, "a")
			approval, err := g.SignHostCerts([]*ssh.Certificate{cert}, Publish{Policy: policy, KeyList: keyList, Grants: [][]byte{grantsFor(t, policy, "a")}, Entries: publishEntries(), Records: records})
			if err != nil {
				return Signed{}, err
			}
			return g.SignApproved(approval, [][]byte{grantsOf(t, policy, "a", cert, nil)})
		}, 4},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var signs int
			g := New(touchSigner{key, &signs}).WithBaseline(Baseline{Published: true})
			signed, err := tc.sign(g)
			if err != nil {
				t.Fatal(err)
			}
			if want := tc.pair + len(records); signs != want {
				t.Errorf("a FIDO key was asked for %d touches, want %d: %d for the other documents and 1 for each of %d records", signs, want, tc.pair, len(records))
			}
			if len(signed.Records) != len(records) {
				t.Fatalf("%d record signatures for %d records", len(signed.Records), len(records))
			}
			for i, rec := range records {
				if _, err := sshsig.Verify([]ssh.PublicKey{g.PublicKey()}, bundle.NamespaceRevokeOwner, rec, signed.Records[i]); err != nil {
					t.Errorf("the signature of record %d does not verify in the owner record namespace: %v", i, err)
				}
			}
		})
	}
}

func TestAHelperSignsTheRecordsInTheBatchOrEachOnItsOwnBeforeTheRequestWithoutThem(t *testing.T) {
	policy, keyList := policyWithHosts(t, "a")
	records := publishRecords(t)
	eachRecord := slices.Repeat([]string{"sign-record"}, len(records))
	signedAlone := slices.Concat([]string{"sign-record", "sign", "sign"}, slices.Repeat([]string{"sign-record", "sign"}, len(records)))
	pastTheFloor := append(publishEntries(), signer.Entry{Doc: bytes.Repeat([]byte{'{'}, 16_777_216), Sigs: [][]byte{[]byte("armored signature")}})
	publish := func(entries []signer.Entry, grants ...[]byte) func(g *Gate) (Signed, error) {
		return func(g *Gate) (Signed, error) {
			return g.SignPublish(Publish{Policy: policy, KeyList: keyList, Grants: grants, Entries: entries, Records: records})
		}
	}
	followOn := func(g *Gate) (Signed, error) {
		cert := newHostCert(t, "a")
		approval, err := g.SignHostCerts([]*ssh.Certificate{cert}, Publish{Policy: policy, KeyList: keyList, Grants: [][]byte{grantsFor(t, policy, "a")}, Entries: publishEntries(), Records: records})
		if err != nil {
			return Signed{}, err
		}
		return g.SignApproved(approval, [][]byte{grantsOf(t, policy, "a", cert, nil)})
	}
	answered := func(answer error) func(g *Gate) (Signed, error) {
		return func(g *Gate) (Signed, error) {
			g.WithConfirm(func() error { return answer })
			return publish(publishEntries())(g)
		}
	}
	tests := []struct {
		name    string
		fault   string
		noState bool
		sign    func(g *Gate) (Signed, error)
		asked   []string
		want    error
		pair    bool
		records bool
	}{
		{"a request that carries the records", "", false, publish(publishEntries()), []string{"sign-publish"}, nil, true, true},
		{"a request past the floor", "", false, publish(pastTheFloor), slices.Concat(eachRecord, []string{"sign-publish"}), nil, true, true},
		{"a helper that answers the framing of the records stops the publish", signertest.FaultPairOnly, false, publish(publishEntries()), []string{"sign-publish"}, signer.ErrFramingRefused, false, false},
		{"a request past the floor to a helper with no batch", signertest.FaultNoBatch, false, publish(pastTheFloor), slices.Concat(eachRecord, []string{"sign-publish", "sign", "sign"}), nil, true, true},
		{"a helper that keeps no bases", "", true, publish(publishEntries()), slices.Concat(eachRecord, []string{"sign-publish"}), nil, true, true},
		{"the follow-on of sign-host-certs", "", false, followOn, slices.Concat([]string{"sign-host-certs", "sign-publish"}, eachRecord), nil, true, true},
		{"a request past the floor whose bundle is then declined", signertest.FaultDeclineExtras, false, publish(pastTheFloor, grantsFor(t, policy, "a")),
			slices.Concat(eachRecord, []string{"sign-publish", "sign-publish"}), signer.ErrExtrasDeclined, true, true},
		{"a record that fails past the floor", signertest.FaultNoRecord, false, publish(pastTheFloor), []string{"sign-record"}, signer.ErrRecordUnsupported, false, false},
		{"a record that fails after the follow-on", signertest.FaultNoRecord, false, followOn, []string{"sign-host-certs", "sign-publish", "sign-record"}, signer.ErrRecordUnsupported, true, false},
		{"a helper with only pub and sign signs each record by sign after the owner's yes", signertest.FaultSignOnly, false, answered(nil), signedAlone, nil, true, true},
		{"a helper with only pub and sign signs nothing after the owner's no", signertest.FaultSignOnly, false, answered(errNo), []string{"sign-record"}, errNo, false, false},
		{"a helper with only pub and sign signs no record when the gate has no question", signertest.FaultSignOnly, false, publish(publishEntries()),
			[]string{"sign-record", "sign", "sign", "sign-record"}, signer.ErrRecordUnsupported, false, false},
		{"a helper with a batch and neither follow nor sign-record is sent no batch", signertest.FaultNoRecord, true, answered(nil), signedAlone, nil, true, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			state := t.TempDir()
			if tc.noState {
				state = ""
			}
			t.Setenv(signertest.StateEnv, state)
			g, logPath := helperGate(t, tc.fault, Baseline{Published: true})
			g.WithFollow(signer.Chain{})
			signed, err := tc.sign(g)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if got, err := signertest.Signing(logPath); err != nil || !slices.Equal(got, tc.asked) {
				t.Errorf("the helper was asked %v, %v, want %v", got, err, tc.asked)
			}
			if (signed.Policy != nil) != tc.pair {
				t.Errorf("the pair's signatures came back: %v, want %v", signed.Policy != nil, tc.pair)
			}
			if !tc.records {
				if len(signed.Records) != 0 {
					t.Errorf("%d record signatures came back, want none", len(signed.Records))
				}
				return
			}
			if len(signed.Records) != len(records) {
				t.Fatalf("%d record signatures for %d records", len(signed.Records), len(records))
			}
			for i, rec := range records {
				if _, err := sshsig.Verify([]ssh.PublicKey{g.PublicKey()}, bundle.NamespaceRevokeOwner, rec, signed.Records[i]); err != nil {
					t.Errorf("the signature of record %d does not verify in the owner record namespace: %v", i, err)
				}
			}
		})
	}
}
