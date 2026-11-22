package gate

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func policyAt(t *testing.T, version uint64) (policy, keyList []byte) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	d := policydoc.Doc{
		Tenant: testTenant, Version: version, Expires: 2_000_000_000, AdminThreshold: 1,
		AdminKeys: policydoc.NewList(policydoc.AdminKey{Key: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))), Label: "laptop", Kind: "software"}),
	}
	if version > 1 {
		d.Previous = policydoc.Hash([]byte("an earlier policy"))
	}
	if policy, err = policydoc.Encode(&d); err != nil {
		t.Fatal(err)
	}
	if keyList, err = policydoc.EncodeKeyList(policydoc.NewKeyList(d, policydoc.Hash(policy))); err != nil {
		t.Fatal(err)
	}
	return policy, keyList
}

func TestNoBaselineNoSignature(t *testing.T) {
	v1, _ := policyAt(t, 1)
	v2, _ := policyAt(t, 2)
	tests := []struct {
		name      string
		baseline  Baseline
		namespace string
		msg       []byte
		want      error
	}{
		{"a policy with no baseline", Baseline{}, policydoc.Namespace, v1, ErrNoBaseline},
		{"a grants document with no baseline", Baseline{}, bundle.NamespaceGrants, []byte("{}"), ErrNoBaseline},
		{"a revocation with no baseline", Baseline{}, bundle.NamespaceRevokeOwner, []byte("{}"), ErrNoBaseline},
		{"a new account's version 2", Baseline{NewAccount: true}, policydoc.Namespace, v2, ErrNoBaseline},
		{"a new account's bytes that are no policy", Baseline{NewAccount: true}, policydoc.Namespace, []byte("{}"), ErrNoBaseline},
		{"a new account's version 1", Baseline{NewAccount: true}, policydoc.Namespace, v1, nil},
		{"a new account's grants document", Baseline{NewAccount: true}, bundle.NamespaceGrants, []byte("{}"), nil},
		{"a published account's version 2", Baseline{Published: true}, policydoc.Namespace, v2, nil},
		{"a host key document with no baseline", Baseline{}, hostreport.NamespaceHostKey, []byte("{}"), ErrNoBaseline},
		{"a host key document of a new account", Baseline{NewAccount: true}, hostreport.NamespaceHostKey, []byte("{}"), ErrNoBaseline},
		{"a host key document of a published account", Baseline{Published: true}, hostreport.NamespaceHostKey, []byte("{}"), nil},
		{"another namespace with no baseline", Baseline{}, testNamespace, []byte("a"), nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := New(nil).WithBaseline(tc.baseline).Register(tc.namespace, tc.msg); !errors.Is(err, tc.want) {
				t.Errorf("Register = %v, want %v", err, tc.want)
			}
		})
	}
}
