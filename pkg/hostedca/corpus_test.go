package hostedca

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/testvectors"
	"github.com/tilism-labs/tilism-access/testvectors/vectest"
)

var corpusIDs = []string{
	"binding-accept-admin-keys-in-another-order",
	"binding-accept-spec-example",
	"binding-refuse-1-signature",
	"binding-refuse-first-not-by-routine-ca",
	"binding-refuse-key-twice",
	"binding-refuse-nonce-upper-case",
	"binding-refuse-not-canonical",
	"binding-refuse-other-admin-keys",
	"binding-refuse-other-namespace",
	"binding-refuse-other-nonce",
	"binding-refuse-other-tenant",
	"binding-refuse-other-threshold",
	"binding-refuse-relay-key-not-pinned",
	"binding-refuse-second-not-by-relay-key",
	"binding-refuse-signatures-swapped",
	"binding-refuse-unknown-field",
}

var corpusSentinels = map[string]error{
	"NotCanonical": ErrNotCanonical,
	"UnknownField": ErrUnknownField,
	"Key":          ErrKey,
	"Invalid":      ErrInvalid,
	"Count":        ErrCount,
	"RelayKey":     ErrRelayKey,
	"Tenant":       ErrTenant,
	"Anchor":       ErrAnchor,
	"Nonce":        ErrNonce,
	"UntrustedKey": sshsig.ErrUntrustedKey,
	"Namespace":    sshsig.ErrNamespace,
}

var statefulOnly = map[string]string{
	"Unpinned":     "Check",
	"DuplicateKey": "DecodeBinding",
	"MissingField": "DecodeBinding",
	"FieldType":    "DecodeBinding",
	"Limit":        "DecodeBinding",
	"Name":         "DecodeBinding",
}

func TestCorpusIsCheckedAsItWasRecorded(t *testing.T) {
	cases := vectest.Check(t, vectest.Family{Name: "hostedca", IDs: corpusIDs, ErrorsFile: "hostedca.go", Sentinels: corpusSentinels, StatefulOnly: statefulOnly})
	verifier := newVerifier(t)
	for _, c := range cases {
		t.Run(c.ID, func(t *testing.T) {
			relay, err := names.KeyLine(strings.TrimSpace(string(c.File("pin"))))
			if err != nil {
				t.Fatal(err)
			}
			var sigs [][]byte
			for _, role := range []string{"sig-1", "sig-2"} {
				if sig := c.File(role); sig != nil {
					sigs = append(sigs, sig)
				}
			}
			msg := c.File("msg")
			_, err = Check(t.Context(), verifier, relay, corpusRun(t, c), msg, sigs)
			if c.Want == testvectors.Accept {
				if err != nil {
					t.Fatalf("Check refused an accept case: %v", err)
				}
				if sum := sha256.Sum256(msg); hex.EncodeToString(sum[:]) != c.Hashes.At(0) {
					t.Errorf("the binding hashes to %x, and the case says %s", sum, c.Hashes.At(0))
				}
				return
			}
			if want := corpusSentinels[c.Reason]; !errors.Is(err, want) {
				t.Errorf("got %v, want %v", err, want)
			}
		})
	}
}

func corpusRun(t *testing.T, c testvectors.Case) Run {
	t.Helper()
	var doc struct {
		AdminKeys      []string `json:"admin_keys"`
		AdminThreshold int      `json:"admin_threshold"`
		Nonce          string   `json:"nonce"`
		Tenant         string   `json:"tenant"`
	}
	if err := json.Unmarshal(c.File("run"), &doc); err != nil {
		t.Fatal(err)
	}
	run := Run{Tenant: doc.Tenant, AdminKeys: doc.AdminKeys, AdminThreshold: doc.AdminThreshold}
	nonce, err := hex.DecodeString(doc.Nonce)
	if err != nil || len(nonce) != NonceLen {
		t.Fatalf("run.json's nonce is %q, want %d bytes of hexadecimal", doc.Nonce, NonceLen)
	}
	copy(run.Nonce[:], nonce)
	return run
}

func newVerifier(t *testing.T) *sshsig.OpenSSHVerifier {
	t.Helper()
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Fatal(err)
	}
	if keygen, err = filepath.Abs(keygen); err != nil {
		t.Fatal(err)
	}
	v, err := sshsig.NewOpenSSHVerifier(t.Context(), keygen, sshsigtest.ScratchDir(t))
	if err != nil {
		t.Fatal(err)
	}
	return v
}
