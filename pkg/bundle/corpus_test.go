package bundle

import (
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/testvectors"
	"github.com/tilism-labs/tilism-access/testvectors/vectest"
)

var corpusIDs = []string{
	"grants-accept-base",
	"grants-accept-confirm-by",
	"grants-accept-customer-run-routine-ca",
	"grants-accept-host-cert",
	"grants-accept-host-cert-keep",
	"grants-accept-recovery-keys",
	"grants-accept-root-and-break-glass-account",
	"grants-delegated-accept-base",
	"grants-delegated-refuse-confirm-by",
	"grants-refuse-admin-key-twice",
	"grants-refuse-bad-tenant",
	"grants-refuse-duplicate-key",
	"grants-refuse-host-cert-and-keep",
	"grants-refuse-host-cert-that-is-a-user-cert",
	"grants-refuse-key-line-with-2-spaces",
	"grants-refuse-key-line-with-a-leading-space",
	"grants-refuse-key-line-with-a-negative-rsa-modulus",
	"grants-refuse-key-line-with-a-nul-at-the-end-of-a-fido-application",
	"grants-refuse-key-line-with-a-small-ecdsa-coordinate",
	"grants-refuse-key-line-with-a-non-minimal-rsa-integer",
	"grants-refuse-key-line-with-a-trailing-space",
	"grants-refuse-key-line-with-trailing-bits-in-the-base64",
	"grants-refuse-missing-field",
	"grants-refuse-not-canonical",
	"grants-refuse-over-a-cap",
	"grants-refuse-recovery-key-not-admin",
	"grants-refuse-unknown-field",
	"grants-refuse-unknown-namespace",
	"grants-refuse-version-0",
	"grants-refuse-wrong-type",
	"revoke-agent-accept",
	"revoke-delegated-accept",
	"revoke-narrowing-accept",
	"revoke-narrowing-refuse-retire",
	"revoke-owner-accept-every-entry-shape",
	"revoke-owner-accept-tenant-scope",
	"revoke-owner-refuse-bad-scope",
	"revoke-owner-refuse-clear",
	"revoke-owner-refuse-entry-that-is-a-key-and-a-ca",
	"revoke-owner-refuse-key-that-is-not-a-key",
	"revoke-owner-refuse-no-entries",
	"revoke-owner-refuse-of",
	"revoke-owner-refuse-role-of-another-namespace",
	"sync-accept",
	"sync-refuse-aud-over-cap",
	"sync-refuse-empty-aud",
	"sync-refuse-head-hash-without-prefix",
	"sync-refuse-head-version-0",
	"sync-refuse-host-that-is-no-host-name",
	"sync-refuse-missing-field",
	"sync-refuse-nonce-of-63-digits",
	"sync-refuse-not-canonical",
	"sync-refuse-ns-field",
	"sync-refuse-records-in-upper-case",
	"sync-refuse-wrong-type",
}

var statefulOnly = map[string]string{
	"Scope":       "CheckFirst, CheckNext, Admit, AdmitFrom, CheckStored, CheckSafetyNet, Tally.Check and Tally.CheckSafetyNet",
	"Quorum":      "CheckFirst, CheckNext, Admit and AdmitFrom",
	"Cap":         "Admit, AdmitFrom, CheckStored, CheckSafetyNet, Tally.Check and Tally.CheckSafetyNet",
	"Stale":       "CheckFirst and CheckNext",
	"Chain":       "CheckNext",
	"Step":        "CheckNext",
	"Replaced":    "CheckNext",
	"DuplicateID": "DigestOf",
	"Unloadable":  "ReadStored, DigestOf and RevokeFrom",
	"RevokedFull": "RevokeAround",
	"HeldRefused": "AdmitFrom",
	"IDMismatch":  "AdmitFrom, ReadStored, DigestOf and RevokeFrom",
	// Parse takes its kind from the namespace, so only a caller's own choice of kind reaches this.
	"Unsupported": "ParseDraft and NewRevocationDraft",
}

var corpusSentinels = map[string]error{
	"NotCanonical":     ErrNotCanonical,
	"DuplicateKey":     ErrDuplicateKey,
	"UnknownField":     ErrUnknownField,
	"MissingField":     ErrMissingField,
	"FieldType":        ErrFieldType,
	"Limit":            ErrLimit,
	"UnknownNamespace": ErrUnknownNamespace,
	"Name":             ErrName,
	"Key":              ErrKey,
	"Invalid":          ErrInvalid,
}

func TestCorpusIsParsedAsItWasRecorded(t *testing.T) {
	cases := vectest.Check(t, vectest.Family{Name: "bundle", IDs: corpusIDs, ErrorsFile: "errors.go", Sentinels: corpusSentinels, StatefulOnly: statefulOnly})
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Fatal(err)
	}
	if keygen, err = filepath.Abs(keygen); err != nil {
		t.Fatal(err)
	}
	verifier := newVerifier(t, keygen)
	for _, c := range cases {
		t.Run(c.ID, func(t *testing.T) {
			keys, err := sshsig.ParseKeys([]string{string(c.File("pub"))})
			if err != nil {
				t.Fatal(err)
			}
			v, err := verifier.VerifyAll(context.WithoutCancel(t.Context()), keys, c.Namespace, c.File("msg"), [][]byte{c.File("sig")}, 1)
			if err != nil {
				t.Fatalf("VerifyAll: %v (the corpus holds signed documents)", err)
			}
			_, err = Parse(v)
			if c.Want == testvectors.Accept {
				if err != nil {
					t.Errorf("Parse: %v, want it accepted", err)
				}
				return
			}
			if want := corpusSentinels[c.Reason]; !errors.Is(err, want) {
				t.Errorf("Parse: got %v, want %v", err, want)
			}
		})
	}
}
