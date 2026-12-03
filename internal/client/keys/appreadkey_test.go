package keys

import (
	"bytes"
	"crypto/ecdsa"
	"io"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/secretstore/secretstoretest"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

type serveFunc func(args []string, in io.Reader, out, errw io.Writer) int

type appKeys map[string]serveFunc

func phoneKeys(with appKeys) appKeys {
	keys := appKeys{appReadKeyRole: signertest.ServeOther}
	for _, role := range recoveryLabels {
		keys[role] = signertest.ServeKey(appRecoveryKey(role))
	}
	for role, serve := range with {
		keys[role] = serve
	}
	return keys
}

func appRecoveryKey(role string) *ecdsa.PrivateKey { return signertest.Key(appRecoveryPrefix + role) }

func appCallback(t *testing.T, keys appKeys, asked *[]string) signer.Callback {
	return func(argv []string, stdin []byte) ([]byte, []byte, int, error) {
		if len(argv) < 3 || argv[0] != "--key" {
			t.Errorf("the app was asked %q, which names no key", argv)
			return nil, nil, 2, nil
		}
		*asked = append(*asked, argv[1]+" "+argv[2])
		serve, ok := keys[argv[1]]
		if !ok {
			serve = signertest.Serve
		}
		var out, errOut bytes.Buffer
		status := serve(argv[2:], bytes.NewReader(stdin), &out, &errOut)
		return out.Bytes(), errOut.Bytes(), status, nil
	}
}

func readAudience(t *testing.T) string {
	t.Helper()
	service, err := svc.New("https://coordinator.example", svc.LeafPin([]byte("leaf")).String(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	aud, err := readauth.Audience("123e4567-e89b-42d3-a456-426614174000", service)
	if err != nil {
		t.Fatal(err)
	}
	return aud
}

func TestOpenReadKeyInACallSignsOnlyWithTheReadKeyThatTheAppHolds(t *testing.T) {
	aud := readAudience(t)
	adminKey, readKey := signertest.PublicKey(), signertest.OtherPublicKey()
	rows := []struct {
		name   string
		store  string
		staged bool
		call   bool
		read   serveFunc
		signer ssh.PublicKey
		err    string
		policy bool
		asked  []string
	}{
		{name: "the app's read key, once a policy holds it", store: appReadKeyStore, call: true, read: signertest.ServeOther, signer: readKey, asked: []string{"read pub", "read sign"}},
		{name: "the app's read key while it is staged", store: appReadKeyStore, staged: true, call: true, read: signertest.ServeOther, signer: adminKey, asked: []string{"admin pub", "admin sign"}},
		{name: "the app's read key asked to sign a policy", store: appReadKeyStore, call: true, read: signertest.ServeOther, policy: true, err: ErrReadNamespace.Error(), asked: []string{"read pub"}},
		{name: "the app's read key outside a call", store: appReadKeyStore, err: "held by the Tilism Access app"},
		{name: "an app whose read key is its admin key", store: appReadKeyStore, call: true, read: signertest.Serve, err: "not the key recorded for it", asked: []string{"read pub"}},
		{name: "a read key that a store holds, in a call", store: "fake-store", call: true, read: signertest.ServeOther, err: "which a call does not open"},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			var asked []string
			ctx := t.Context()
			if r.call {
				ctx = signer.WithCallbacks(ctx, appCallback(t, appKeys{appReadKeyRole: r.read}, &asked), nil)
			}
			a := New(func(string) string { return "" })
			a.Stores = secretstoretest.New(t, "fake-store")
			s := State{
				Keys: []Key{{Label: "phone", Pub: keyLine(adminKey), Storage: signer.StorageSE, Kind: signer.StorageSE,
					Signer: signer.Config{Kind: signer.KindExec, Cmd: []string{"--key", "admin"}, Pub: signertest.Pub()}}},
				ReadKey: keyLine(readKey), ReadKeyStore: r.store, ReadKeyStaged: r.staged, Published: true,
			}
			k, err := a.OpenReadKey(ctx, t.TempDir(), s)
			var header string
			switch {
			case err == nil && r.policy:
				_, err = sshsig.Sign(k.signer, policydoc.Namespace, []byte("a policy"))
			case err == nil:
				header, err = k.Read(aud, "/tilism.access.owner.v1.OwnerService/GetPolicy", nil)
			}
			switch {
			case r.signer == nil:
				if err == nil || !strings.Contains(err.Error(), r.err) {
					t.Errorf("got %v, want a refusal that says %q", err, r.err)
				}
			case err != nil:
				t.Fatal(err)
			default:
				tok, err := readauth.Parse(header)
				if err != nil {
					t.Fatal(err)
				}
				if got, want := tok.Claims().Key, ssh.FingerprintSHA256(r.signer); got != want {
					t.Errorf("the read token names %s, want %s", got, want)
				}
			}
			if strings.Join(asked, ", ") != strings.Join(r.asked, ", ") {
				t.Errorf("the app was asked %q, want %q", asked, r.asked)
			}
		})
	}
}
