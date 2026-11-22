package sshsig

import (
	"os/exec"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/testvectors"
)

const refusalPrefix = "refusal-"

// reasonErrors names the sentinel of each reason a corpus case may give. A reason not here fails the test, so a new
// sentinel cannot enter the corpus without a harness that knows what it means.
var reasonErrors = map[string]error{
	"Armor":              ErrArmor,
	"Format":             ErrFormat,
	"Namespace":          ErrNamespace,
	"HashAlgorithm":      ErrHashAlgorithm,
	"SignatureAlgorithm": ErrSignatureAlgorithm,
	"UntrustedKey":       ErrUntrustedKey,
	"BadSignature":       ErrBadSignature,
	"UserPresence":       ErrUserPresence,
}

const oneEncoding = "one signature has one armor and one blob encoding, so nothing downstream has to normalise bytes before it compares them."

var refusalIDs = []string{
	"refusal-armor-blank-line-after-footer",
	"refusal-armor-blank-line-before-header",
	"refusal-armor-blank-line-inside-body",
	"refusal-armor-carriage-return-inside-line",
	"refusal-armor-character-outside-base64",
	"refusal-armor-crlf-line-ends",
	"refusal-armor-empty-input",
	"refusal-armor-footer-altered",
	"refusal-armor-footer-cut-short",
	"refusal-armor-header-altered",
	"refusal-armor-header-and-footer-only",
	"refusal-armor-no-footer",
	"refusal-armor-no-header",
	"refusal-armor-over-the-size-limit",
	"refusal-armor-text-after-footer",
	"refusal-armor-text-before-header",
	"refusal-blob-byte-after-signature",
	"refusal-blob-cut-after-version",
	"refusal-blob-cut-inside-public-key",
	"refusal-blob-cut-inside-signature",
	"refusal-blob-length-runs-past-the-end",
	"refusal-blob-magic-is-not-sshsig",
	"refusal-blob-reserved-tag-signed",
	"refusal-blob-reserved-tag-unsigned",
	"refusal-blob-second-signature-after-the-first",
	"refusal-blob-version-0",
	"refusal-blob-version-16777217",
	"refusal-blob-version-2",
	"refusal-control-unmodified",
	"refusal-ecdsa-byte-after-s",
	"refusal-ecdsa-redundant-leading-zeros",
	"refusal-ed25519-byte-after-signature",
	"refusal-ed25519-key-ecdsa-signature-format",
	"refusal-ed25519-s-plus-group-order",
	"refusal-hash-sha1",
	"refusal-hash-sha384",
	"refusal-message-changed",
	"refusal-namespace-other",
	"refusal-rsa-sha1",
	"refusal-sk-ecdsa-byte-after-counter",
	"refusal-sk-ecdsa-no-counter",
	"refusal-sk-ecdsa-no-user-presence",
	"refusal-sk-ecdsa-user-verification-without-presence",
	"refusal-sk-ecdsa-webauthn-format",
	"refusal-sk-ed25519-byte-after-counter",
	"refusal-untrusted-key-hash-sha384",
}

var stricter = map[string]string{
	"refusal-armor-text-after-footer":                     "OpenSSH accepts text after the footer. Here " + oneEncoding,
	"refusal-armor-blank-line-after-footer":               "OpenSSH accepts a blank line after the footer. Here " + oneEncoding,
	"refusal-armor-carriage-return-inside-line":           "OpenSSH accepts a carriage return inside a line. Here " + oneEncoding,
	"refusal-armor-crlf-line-ends":                        "OpenSSH accepts CRLF line ends. Here " + oneEncoding,
	"refusal-armor-blank-line-inside-body":                "OpenSSH accepts a blank line in the body. Here " + oneEncoding,
	"refusal-blob-version-0":                              "PROTOCOL.sshsig only says to refuse versions greater than the one supported, and OpenSSH takes 0. Version 0 is not defined, and the one defined version is 1.",
	"refusal-blob-reserved-tag-unsigned":                  "PROTOCOL.sshsig says to ignore the reserved field, and OpenSSH checks the signature over an empty one whatever the blob holds. An unknown tag is a statement this package cannot read.",
	"refusal-ed25519-s-plus-group-order":                  "OpenSSH accepts S + L as a second encoding of the same signature. Go requires S < L, and RFC 8032 says to.",
	"refusal-ecdsa-redundant-leading-zeros":               "OpenSSH accepts a redundant zero byte in an mpint. Here the encoding is canonical.",
	"refusal-sk-ecdsa-no-user-presence":                   "ssh-keygen -Y verify does not check user presence by default. A bundle signed by a backup key is meant to carry a touch.",
	"refusal-sk-ecdsa-user-verification-without-presence": "ssh-keygen -Y verify does not check the flags by default. Another flag bit does not stand in for the touch.",
	"refusal-sk-ecdsa-webauthn-format":                    "OpenSSH checks a webauthn clientData wrapper. This package takes only the plain sk signature, the one a security key makes for ssh-keygen -t ecdsa-sk.",
}

func corpusCases(t *testing.T) []testvectors.Case {
	t.Helper()
	cases, err := testvectors.Load("sshsig")
	if err != nil {
		t.Fatal(err)
	}
	return cases
}

// localOpenSSH returns the id of the OpenSSH that the tests run. The corpus must hold the verdicts of that version,
// since a test compares what the real ssh-keygen says with what the corpus recorded.
func localOpenSSH(t *testing.T) string {
	t.Helper()
	out, err := exec.CommandContext(t.Context(), "ssh", "-V").CombinedOutput()
	if err != nil {
		t.Fatalf("ssh -V: %v (the build image ships OpenSSH): %s", err, out)
	}
	id, ok := testvectors.OpenSSHID(string(out))
	if !ok {
		t.Fatalf("ssh -V says %q, which has no OpenSSH version", out)
	}
	return id
}

func corpusRow(t *testing.T, c testvectors.Case, local string) refusal {
	t.Helper()
	keys, err := ParseKeys([]string{string(c.File("pub"))})
	if err != nil || len(keys) != 1 {
		t.Fatalf("case %s: public key: %v", c.ID, err)
	}
	row := refusal{name: c.ID, key: keys[0], namespace: c.Namespace, msg: c.File("msg"), sig: c.File("sig"), why: stricter[c.ID]}
	switch c.Want {
	case testvectors.Accept:
	case testvectors.Refuse:
		row.goErr = reasonErrors[c.Reason]
		if row.goErr == nil {
			t.Fatalf("case %s: the reason %q has no sentinel in this harness", c.ID, c.Reason)
		}
	default:
		t.Fatalf("case %s: want is %q, which is not accept or refuse", c.ID, c.Want)
	}
	verdict, ok := c.OpenSSH.Get(local)
	if !ok {
		t.Fatalf("case %s has no verdict for %s, the OpenSSH of the build image: add its version to testvectors/README.md and run make vectors", c.ID, local)
	}
	row.ssh = sshRefuses
	if verdict == testvectors.Accept {
		row.ssh = sshAccepts
	}
	return row
}

func corpusRefusals(t *testing.T) []refusal {
	t.Helper()
	local := localOpenSSH(t)
	var rows []refusal
	known := map[string]bool{}
	for _, c := range corpusCases(t) {
		known[c.ID] = true
		if strings.HasPrefix(c.ID, refusalPrefix) {
			if !slices.Contains(refusalIDs, c.ID) {
				t.Errorf("case %s is a row of the refusal table and is not in refusalIDs, so deleting it would fail nothing", c.ID)
			}
			rows = append(rows, corpusRow(t, c, local))
		}
	}
	for _, id := range refusalIDs {
		if !known[id] {
			t.Errorf("no case %s, which is a row of the refusal table", id)
		}
	}
	for id := range stricter {
		if !known[id] {
			t.Errorf("a reason is given for case %s, which the corpus does not have", id)
		}
	}
	return rows
}

func TestCorpusHasEveryKeyHashAndVersion(t *testing.T) {
	cases := corpusCases(t)
	versions, err := testvectors.Versions()
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]testvectors.Case{}
	for _, c := range cases {
		if _, dup := have[c.ID]; dup {
			t.Errorf("case id %s is in the manifest twice", c.ID)
		}
		have[c.ID] = c
	}
	require := func(id string) {
		if _, ok := have[id]; !ok {
			t.Errorf("no case %s", id)
		}
	}
	for _, v := range versions {
		for _, kk := range keyKinds {
			require(kk.name + "-sha512-" + v.ID)
			if v.HashAlg {
				require(kk.name + "-sha256-" + v.ID)
			}
		}
	}
	skName := map[string]string{ssh.KeyAlgoSKED25519: "sk-ed25519", ssh.KeyAlgoSKECDSA256: "sk-ecdsa"}
	for _, typ := range skTypes {
		id := skName[typ] + "-sha512-authored"
		require(id)
		if keys, err := ParseKeys([]string{string(have[id].File("pub"))}); err != nil || len(keys) != 1 || keys[0].Type() != typ {
			t.Errorf("case %s: want a %s key, got %v (%v)", id, typ, keys, err)
		}
	}
	reasons := map[string]bool{}
	for _, c := range cases {
		if c.OpenSSH.Len() != len(versions) {
			t.Errorf("case %s has %d verdicts of OpenSSH, and README.md lists %d versions", c.ID, c.OpenSSH.Len(), len(versions))
		}
		for _, v := range versions {
			if _, ok := c.OpenSSH.Get(v.ID); !ok {
				t.Errorf("case %s has no verdict for %s", c.ID, v.ID)
			}
		}
		if (c.Reason != "") != (c.Want == testvectors.Refuse) {
			t.Errorf("case %s wants %s with the reason %q, and only a refusal has a reason", c.ID, c.Want, c.Reason)
		}
		if c.Want == testvectors.Refuse {
			reasons[c.Reason] = true
		}
		if _, known := reasonErrors[c.Reason]; c.Reason != "" && !known {
			t.Errorf("case %s: the reason %q has no sentinel in this harness", c.ID, c.Reason)
		}
	}
	for name := range reasonErrors {
		if !reasons[name] {
			t.Errorf("no refusal case has the reason %s", name)
		}
	}

	for _, c := range cases {
		if strings.HasPrefix(c.ID, refusalPrefix) {
			continue
		}
		t.Run(c.ID, func(t *testing.T) {
			keys, err := ParseKeys([]string{string(c.File("pub"))})
			if err != nil {
				t.Fatal(err)
			}
			if c.Want != testvectors.Accept {
				t.Fatalf("an interop case is accepted, and this one is %s", c.Want)
			}
			if _, err := Verify(keys, c.Namespace, c.File("msg"), c.File("sig")); err != nil {
				t.Errorf("Verify: %v", err)
			}
		})
	}
}
