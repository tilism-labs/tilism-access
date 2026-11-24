package gate

import (
	"errors"
	"slices"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
)

func TestTheGateAsksBeforeItSignsOnItsOwn(t *testing.T) {
	policy, keyList := policyAt(t, 1)
	hostsPolicy, hostsKeyList := policyWithHosts(t, "a", "b")
	hostsRequest := Publish{Policy: hostsPolicy, KeyList: hostsKeyList, Grants: [][]byte{grantsFor(t, hostsPolicy, "a"), grantsFor(t, hostsPolicy, "b")}}
	firstPublish := func(g *Gate) error {
		_, _, err := g.SignFirstPublish(policy, keyList)
		return err
	}
	hostCerts := func(g *Gate) error {
		_, err := g.SignHostCerts([]*ssh.Certificate{newHostCert(t, "a"), newHostCert(t, "b")}, hostsRequest)
		return err
	}
	hostCertsThenPublish := func(g *Gate) error {
		certs := []*ssh.Certificate{newHostCert(t, "a"), newHostCert(t, "b")}
		approval, err := g.SignHostCerts(certs, hostsRequest)
		if err != nil {
			return err
		}
		_, err = g.SignApproved(approval, [][]byte{grantsOf(t, hostsPolicy, "a", certs[0], nil), grantsOf(t, hostsPolicy, "b", certs[1], nil)})
		return err
	}
	errNo := errors.New("the owner said no")
	tests := []struct {
		name     string
		sign     func(g *Gate) error
		baseline Baseline
		fault    string
		answer   error
		want     error
		asks     int
		asked    []string
	}{
		{"a first publish that the helper batches", firstPublish, Baseline{NewAccount: true}, "", nil, nil, 0, []string{"sign-first-publish"}},
		{"a first publish with no batch and a yes", firstPublish, Baseline{NewAccount: true}, signertest.FaultNoBatch, nil, nil, 1, []string{"sign-first-publish", "sign", "sign"}},
		{"a first publish with no batch and a no", firstPublish, Baseline{NewAccount: true}, signertest.FaultNoBatch, errNo, errNo, 1, []string{"sign-first-publish"}},
		{"a first publish that the helper declines", firstPublish, Baseline{NewAccount: true}, signertest.FaultDecline, errNo, signer.ErrDeclined, 0, []string{"sign-first-publish"}},
		{"host certificates that the helper batches", hostCerts, Baseline{Published: true}, "", nil, nil, 0, []string{"sign-host-certs"}},
		{"host certificates with no batch and a yes", hostCerts, Baseline{Published: true}, signertest.FaultNoBatch, nil, nil, 1, []string{"sign-host-certs", "sign", "sign"}},
		{"host certificates with no batch and a no", hostCerts, Baseline{Published: true}, signertest.FaultNoBatch, errNo, errNo, 1, []string{"sign-host-certs"}},
		{"host certificates and the publish after them with no batch and a yes", hostCertsThenPublish, Baseline{Published: true}, signertest.FaultNoBatch, nil, nil, 1,
			[]string{"sign-host-certs", "sign", "sign", "sign-publish", "sign", "sign", "sign", "sign"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			g, logPath := helperGate(t, tc.fault, tc.baseline)
			asks := 0
			g.WithConfirm(func() error {
				asks++
				return tc.answer
			})
			if err := tc.sign(g); !errors.Is(err, tc.want) {
				t.Fatalf("the signing = %v, want %v", err, tc.want)
			}
			if asks != tc.asks {
				t.Errorf("the owner was asked %d times, want %d", asks, tc.asks)
			}
			if got, err := signertest.Signing(logPath); err != nil || !slices.Equal(got, tc.asked) {
				t.Errorf("the helper was asked %v, %v, want %v", got, err, tc.asked)
			}
		})
	}
}
