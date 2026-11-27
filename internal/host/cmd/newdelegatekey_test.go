//go:build unix

package cmd

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/tpmkey"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func TestNewDelegateKeyRotatesAndPrintsTheKeyItMade(t *testing.T) {
	r := newRig(t)
	r.grants = func(g *bundle.Grants) { delegatingTo(t, r.heldKey())(g) }
	r.withApplied()
	applied := r.heldKey()
	hostPub := keyLine(pubKey(t, "sshd"))
	var pending [2]string
	for round := range 2 {
		if code := r.run("", "new-delegate-key"); code != exitOK {
			t.Fatalf("round %d exited %d: %s", round, code, r.errOut.String())
		}
		got, err := r.answered()
		held := r.keys()
		pending[round] = held.Pending
		if err != nil || keyLine(got.DelegatePub) != held.Pending || got.EKIssuer != "CN="+ekIssuer || keyLine(got.HostPub) != hostPub {
			t.Errorf("round %d answered %+v, %v; want the pending key %q, the issuer %q and sshd's host key", round, got, err, held.Pending, "CN="+ekIssuer)
		}
		if want := []string{applied, held.Pending}; !slices.Equal(held.Pubs(), want) || held.Pending == applied {
			t.Errorf("round %d left the keys %q with pending %q, want the applied key %q and the new one", round, held.Pubs(), held.Pending, applied)
		}
	}
	if pending[0] == pending[1] {
		t.Errorf("the 2 rotations printed the same key %q, want 2 keys", pending[0])
	}
}

func TestNewDelegateKeyRefusesAndLeavesTheKeysAsTheyWere(t *testing.T) {
	enrolled := func(t *testing.T) *rig { return newRig(t).enrolled(testTenant) }
	for _, c := range []struct {
		name  string
		setup func(t *testing.T) *rig
		args  []string
		code  int
		why   string
	}{
		{"a host with no TPM", func(t *testing.T) *rig { r := enrolled(t); r.tpm.createErr = tpmkey.ErrNoTPM; return r }, nil, exitFail,
			"this server has no TPM, so it can't hold a delegate key"},
		{"a TPM that fails", func(t *testing.T) *rig { r := enrolled(t); r.tpm.createErr = errors.New("TPM_RC_FAILURE"); return r }, nil, exitFail, "the TPM failed"},
		{"a TPM that refuses to read its certificate", func(t *testing.T) *rig { r := enrolled(t); r.tpm.certErr = errors.New("TPM_RC_FAILURE"); return r }, nil, exitFail,
			"to read the issuer"},
		{"a host that is not enrolled", newRig, nil, exitFail, "not enrolled"},
		{"a host that is rolled back", func(t *testing.T) *rig {
			r := enrolled(t)
			r.write(r.path("state", "rolled-back.json"), "{}")
			return r
		}, nil, exitFail, "rolled back"},
		{"a write of the key set that fails", func(t *testing.T) *rig { r := enrolled(t); r.failWrite = r.path("state", delegateKeysFile); return r }, nil, exitFail,
			"delegate-keys.json"},
		{"an argument", enrolled, []string{"again"}, exitUsage, "Usage: tlmaccess-apply new-delegate-key"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := c.setup(t)
			before := r.read(r.path("state", delegateKeysFile))
			code := r.run("", append([]string{"new-delegate-key"}, c.args...)...)
			if code != c.code || !strings.Contains(r.errOut.String(), c.why) || r.out.Len() != 0 {
				t.Errorf("new-delegate-key exited %d with %q and printed %q; want %d, %q and no answer", code, r.errOut.String(), r.out.String(), c.code, c.why)
			}
			if after := r.read(r.path("state", delegateKeysFile)); after != before {
				t.Errorf("the refused run changed delegate-keys.json from %d to %d bytes", len(before), len(after))
			}
		})
	}
}
