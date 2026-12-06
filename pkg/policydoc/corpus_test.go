package policydoc

import (
	"context"
	"errors"
	"testing"

	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/testvectors"
	"github.com/tilism-labs/tilism-access/testvectors/vectest"
)

var corpusIDs = []string{
	"policy-accept-base",
	"policy-accept-console-url",
	"policy-accept-console-url-at-cap",
	"policy-accept-grants-that-give-the-same-access",
	"policy-accept-host-delegation",
	"policy-accept-p256-read-key",
	"policy-accept-revoked-host-keys",
	"policy-accept-second-version",
	"policy-accept-services-with-ca-roots",
	"policy-accept-target-address",
	"policy-refuse-5-recovery-keys",
	"policy-refuse-admin-key-twice",
	"policy-refuse-bad-tenant",
	"policy-refuse-console-url-over-cap",
	"policy-refuse-delegation-expires-over-cap",
	"policy-refuse-duplicate-key",
	"policy-refuse-expires-over-cap",
	"policy-refuse-host-delegation-2-keys",
	"policy-refuse-host-delegation-alias",
	"policy-refuse-host-delegation-host-twice",
	"policy-refuse-host-delegation-kind-twice",
	"policy-refuse-host-delegation-not-lower-case",
	"policy-refuse-host-delegation-policy-kind",
	"policy-refuse-host-delegation-shared-host",
	"policy-refuse-host-delegation-unknown-host",
	"policy-refuse-host-reserved-ca-name",
	"policy-refuse-missing-field",
	"policy-refuse-not-canonical",
	"policy-refuse-other-namespace",
	"policy-refuse-over-a-cap",
	"policy-refuse-revoked-host-key-fido",
	"policy-refuse-revoked-host-key-in-2-roles",
	"policy-refuse-root-over-cap",
	"policy-refuse-sk-ecdsa-read-key",
	"policy-refuse-target-bracketed-address",
	"policy-refuse-target-port",
	"policy-refuse-target-zone",
	"policy-refuse-threshold-0",
	"policy-refuse-unknown-field",
	"policy-refuse-vendor-routine-ttl-over-3600",
	"policy-refuse-wrong-type",
}

// statefulOnly names the sentinels that only a check beyond the parse rules returns, each with the exported checks that
// return it. A sentinel is on this list only when Parse cannot return it, and one that Parse can return has a case.
var statefulOnly = map[string]string{
	"Chain":       "Check and CheckFirst",
	"Quorum":      "Check, CheckFirst and CheckAnchor",
	"Expired":     "Check, CheckFirst and DelegateAllows",
	"Scope":       "DelegateAllows and CheckHandleFor",
	"NotNewer":    "CheckKeyListReplaces and CheckHandleReplaces",
	"RootGroup":   "CheckRootGroups",
	"CannotClose": "ClosureShortfall",
}

var corpusSentinels = map[string]error{
	"NotCanonical": ErrNotCanonical,
	"DuplicateKey": ErrDuplicateKey,
	"UnknownField": ErrUnknownField,
	"MissingField": ErrMissingField,
	"FieldType":    ErrFieldType,
	"Limit":        ErrLimit,
	"Namespace":    ErrNamespace,
	"Name":         ErrName,
	"Key":          ErrKey,
	"Invalid":      ErrInvalid,
}

func TestCorpusIsParsedAsItWasRecorded(t *testing.T) {
	cases := vectest.Check(t, vectest.Family{Name: "policydoc", IDs: corpusIDs, ErrorsFile: "errors.go", Sentinels: corpusSentinels, StatefulOnly: statefulOnly})
	verifier := newVerifier(t)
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
