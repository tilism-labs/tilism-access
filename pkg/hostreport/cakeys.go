package hostreport

import (
	"bytes"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// CustodyTPM and CustodyFile are the 2 values of ca_custody: the routine CA key is held in the server's TPM, or in a file that
// only the CA's own account reads.
const (
	CustodyTPM  = "tpm"
	CustodyFile = "file"
)

// KindCAKeyTPM is a host whose TPM is there and could not make the routine CA key, KindCAKeyAccount a host with an account
// tlmaccess-ca that the host service did not create, and KindCAStart a host whose applied grants document names its own key as
// routine_ca and whose CA did not start.
const (
	KindCAKeyTPM     = "ca-key-tpm"
	KindCAKeyAccount = "ca-key-account"
	KindCAStart      = "ca-start"
)

// IsCAKind is whether kind is the kind of a notice of the host's routine CA, which a host writes only from its CA's state.
func IsCAKind(kind string) bool {
	switch kind {
	case KindCAKeyTPM, KindCAKeyAccount, KindCAStart:
		return true
	}
	return false
}

// CAKeys is the routine CA key pair that a server holds, carried in ca_pub, ca_relay_pub and ca_custody. The zero CAKeys
// holds no pair; otherwise Custody is [CustodyTPM] with an ecdsa-sha2-nistp256 Pub or [CustodyFile] with an ssh-ed25519 Pub,
// and RelayPub is ssh-ed25519.
type CAKeys struct {
	Custody       string
	Pub, RelayPub ssh.PublicKey
}

func (k CAKeys) Held() bool { return k.Pub != nil }

// Lines is k as its 3 fields are written, each "" for a server that holds no pair.
func (k CAKeys) Lines() (custody, pub, relayPub string) {
	if !k.Held() {
		return "", "", ""
	}
	return k.Custody, BareLine(k.Pub), BareLine(k.RelayPub)
}

// caKeyType is the type of the routine CA key under custody: P-256 for a TPM, Ed25519 for a file key, and "" for a value that
// is no custody.
func caKeyType(custody string) string {
	switch custody {
	case CustodyTPM:
		return ssh.KeyAlgoECDSA256
	case CustodyFile:
		return ssh.KeyAlgoED25519
	}
	return ""
}

// ParseCAKeys holds the 3 fields of a routine CA pair to their rules, and all 3 absent is the zero CAKeys. A custody outside
// its 2 values, or a field without the other 2, is [bundle.ErrInvalid]. A pub or relayPub that is not exactly 1 key of its
// type in its one spelling, has a comment, or is the other or any of others is [bundle.ErrKey].
func ParseCAKeys(custody, pub, relayPub string, others ...ssh.PublicKey) (CAKeys, error) {
	switch present := btoi(custody != "") + btoi(pub != "") + btoi(relayPub != ""); {
	case present == 0:
		return CAKeys{}, nil
	case present != 3:
		return CAKeys{}, invalid("ca_custody, ca_pub and ca_relay_pub are given together or not at all")
	case caKeyType(custody) == "":
		return CAKeys{}, invalid("ca_custody %s is not %s or %s", quote(custody), CustodyTPM, CustodyFile)
	}
	k := CAKeys{Custody: custody}
	var err error
	if k.Pub, err = BareKey("ca_pub", pub, caKeyType(custody)); err != nil {
		return CAKeys{}, err
	}
	if k.RelayPub, err = BareKey("ca_relay_pub", relayPub, ssh.KeyAlgoED25519); err != nil {
		return CAKeys{}, err
	}
	if sameKey(k.Pub, k.RelayPub) {
		return CAKeys{}, refuse(bundle.ErrKey, "ca_pub is the ca_relay_pub")
	}
	for _, o := range others {
		if o != nil && (sameKey(o, k.Pub) || sameKey(o, k.RelayPub)) {
			return CAKeys{}, refuse(bundle.ErrKey, "ca_pub or ca_relay_pub is another key of the document")
		}
	}
	return k, nil
}

func sameKey(a, b ssh.PublicKey) bool { return bytes.Equal(a.Marshal(), b.Marshal()) }

// BareKey is the 1 key of the type algo that field holds, as a key line with no comment. A refusal wraps [bundle.ErrKey].
func BareKey(field, line, algo string) (ssh.PublicKey, error) {
	k, err := names.KeyLine(line)
	switch {
	case err != nil:
		return nil, fmt.Errorf("%s: %w", field, err)
	case k.Type() != algo:
		return nil, refuse(bundle.ErrKey, "%s is a %s key, and it must be %s", field, quote(k.Type()), algo)
	case BareLine(k) != line:
		return nil, refuse(bundle.ErrKey, "%s has a comment", field)
	}
	return k, nil
}

// BareLine is k as 1 key line with no comment and no line end, which [BareKey] reads back.
func BareLine(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}
