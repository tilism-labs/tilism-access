package gate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func adminKeyLine(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

func ownerRecord(t *testing.T, rev bundle.Revocation) []byte {
	t.Helper()
	rev.Tenant, rev.Role, rev.Scope, rev.TS = testTenant, "owner", "tenant", 1_700_000_000
	_, raw, err := bundle.NewRevocationDraft(bundle.KindRevokeOwner, rev)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func namedRecords(t *testing.T, n int) (record []byte, named [][]byte) {
	t.Helper()
	var ids []string
	for i := range n {
		raw := []byte("named record " + strconv.Itoa(i))
		named, ids = append(named, raw), append(ids, bundle.RecordID(raw))
	}
	return ownerRecord(t, bundle.Revocation{Retire: bundle.NewList(ids...)}), named
}

func TestRegisterRefusesAnOwnerRecordThatHoldsARetire(t *testing.T) {
	retire := ownerRecord(t, bundle.Revocation{Retire: bundle.NewList(bundle.RecordID([]byte("a record")))})
	add := ownerRecord(t, bundle.Revocation{Add: bundle.NewList(bundle.Target{Key: adminKeyLine(t)})})
	tests := []struct {
		name      string
		namespace string
		msg       []byte
		want      error
	}{
		{"an owner record that retires, which only SignRecord signs", bundle.NamespaceRevokeOwner, retire, ErrUseSignRecord},
		{"an owner record that adds an entry", bundle.NamespaceRevokeOwner, add, nil},
		{"a retire in the narrowing namespace, which only an owner record is", bundle.NamespaceRevokeNarrowing, retire, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := New(nil).WithBaseline(Baseline{Published: true}).Register(tc.namespace, tc.msg); !errors.Is(err, tc.want) {
				t.Errorf("Register = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestSignRecordOverAHelper(t *testing.T) {
	record, named := namedRecords(t, 3)
	published := Baseline{Published: true}
	tests := []struct {
		name     string
		fault    string
		baseline Baseline
		file     bool
		want     error
		asked    []string
	}{
		{"1 request signs the retire", "", published, false, nil, []string{"sign-record"}},
		{"a helper that has no sign-record is told to update", signertest.FaultNoRecord, published, false, ErrNoSignRecord, []string{"sign-record"}},
		{"a key file has no sign-record", "", published, true, ErrNoSignRecord, nil},
		{"a helper that cannot read the request signs nothing", signertest.FaultBadFraming, published, false, signer.ErrRecordFraming, []string{"sign-record"}},
		{"a helper that refuses the record signs nothing", signertest.FaultRefuseRecord, published, false, signer.ErrRecordRefused, []string{"sign-record"}},
		{"a helper with an unconfirmed baseline signs nothing", signertest.FaultUnconfirmedBaseline, published, false, signer.ErrUnconfirmedBaseline, []string{"sign-record"}},
		{"a signature of another key is refused", signertest.FaultOtherKey, published, false, sshsig.ErrBadSignature, []string{"sign-record"}},
		{"no baseline never reaches the helper", "", Baseline{}, false, ErrNoBaseline, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			logPath := filepath.Join(t.TempDir(), "calls")
			t.Setenv(helperEnv, "1")
			t.Setenv("GORACE", "atexit_sleep_ms=0")
			t.Setenv(signertest.FaultEnv, tc.fault)
			t.Setenv(signertest.LogEnv, logPath)
			var s ssh.Signer
			if tc.file {
				_, priv, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				if s, err = ssh.NewSignerFromKey(priv); err != nil {
					t.Fatal(err)
				}
			} else {
				var err error
				if s, err = signer.Load(context.Background(), signer.Config{Kind: signer.KindExec, Cmd: []string{os.Args[0], "--"}, Pub: signertest.Pub()}); err != nil {
					t.Fatal(err)
				}
			}
			g := New(s).WithBaseline(tc.baseline)
			sig, err := g.SignRecord(record, named)
			if !errors.Is(err, tc.want) {
				t.Fatalf("SignRecord = %v, want %v", err, tc.want)
			}
			if err == nil {
				if _, err := sshsig.Verify([]ssh.PublicKey{g.PublicKey()}, bundle.NamespaceRevokeOwner, record, sig); err != nil {
					t.Errorf("the signature does not verify: %v", err)
				}
			} else if sig != nil {
				t.Errorf("a signature came back with %v", err)
			}
			if got, err := signertest.Signing(logPath); err != nil || !slices.Equal(got, tc.asked) {
				t.Errorf("the helper was asked %v, %v, want %v", got, err, tc.asked)
			}
		})
	}
}
