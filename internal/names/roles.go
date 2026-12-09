package names

import (
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"
)

// A KeyRole is a job that a key does in Tilism Access, with the key types that it may have in that job. It says nothing
// of a key line's grammar, which [KeyLine] and [KeyType] hold every key to first.
type KeyRole struct {
	types []string
}

// The roles. A role whose types a spec lists in an order keeps that order, so [KeyRole.Wanted] reads as the spec does,
// and the owner's software trust keys are P-384, for a 192-bit strength where Ed25519 has 128.
var (
	HostKey     = KeyRole{[]string{ssh.KeyAlgoED25519}}
	ReportKey   = KeyRole{[]string{ssh.KeyAlgoECDSA384}}
	FetcherKey  = KeyRole{[]string{ssh.KeyAlgoECDSA384}}
	DelegateKey = KeyRole{[]string{ssh.KeyAlgoECDSA256}}
	FileCAKey   = KeyRole{[]string{ssh.KeyAlgoECDSA384}}
	TPMCAKey    = KeyRole{[]string{ssh.KeyAlgoECDSA256}}
	RelayKey    = KeyRole{[]string{ssh.KeyAlgoECDSA384}}
	LoginKey    = KeyRole{[]string{ssh.KeyAlgoED25519}}
	ReadKey     = KeyRole{[]string{ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA256}}
	// ReadKeyFile is a read key that the CLI makes in a sealed file. The seal key is P-256 and this role holds none of
	// its types, so a sealed file's type tells the 2 apart.
	ReadKeyFile      = KeyRole{[]string{ssh.KeyAlgoECDSA384}}
	AgentKey         = KeyRole{[]string{ssh.KeyAlgoED25519}}
	SyncKey          = KeyRole{[]string{ssh.KeyAlgoECDSA384}}
	OwnerKeyFile     = KeyRole{[]string{ssh.KeyAlgoECDSA384}}
	OwnerSecurityKey = KeyRole{[]string{ssh.KeyAlgoSKECDSA256}}
	RecoveryKeyFile  = KeyRole{[]string{ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA256}}
	AppKey           = KeyRole{[]string{ssh.KeyAlgoECDSA256}}
	// DeviceKey is the key of another owner device that `--pub` stages as an admin key: an app's or a security key's.
	// Software key types are left out, though a software P-256 key cannot be told from an enclave key, so the role
	// narrows what a file can stage and does not close it.
	DeviceKey = KeyRole{[]string{ssh.KeyAlgoECDSA256, ssh.KeyAlgoSKECDSA256}}
	// SealKeyHolder is a key whose point a seal key may not share: the P-256 keys.
	SealKeyHolder = KeyRole{[]string{ssh.KeyAlgoECDSA256, ssh.KeyAlgoSKECDSA256}}
	HandleKey     = KeyRole{[]string{ssh.KeyAlgoSKECDSA256}}
	InviteKey     = KeyRole{[]string{ssh.KeyAlgoED25519}}
	// FIDOKey is any FIDO key, which signs only with a touch, so a role that signs unattended refuses it.
	FIDOKey    = KeyRole{[]string{ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256}}
	ReleaseKey = KeyRole{[]string{ssh.KeyAlgoECDSA384}}
)

var certTypes = map[string]string{
	ssh.KeyAlgoED25519:    ssh.CertAlgoED25519v01,
	ssh.KeyAlgoSKED25519:  ssh.CertAlgoSKED25519v01,
	ssh.KeyAlgoECDSA256:   ssh.CertAlgoECDSA256v01,
	ssh.KeyAlgoECDSA384:   ssh.CertAlgoECDSA384v01,
	ssh.KeyAlgoECDSA521:   ssh.CertAlgoECDSA521v01,
	ssh.KeyAlgoSKECDSA256: ssh.CertAlgoSKECDSA256v01,
	ssh.KeyAlgoRSA:        ssh.CertAlgoRSAv01,
}

// Types are the key types of the role. The slice is a copy.
func (r KeyRole) Types() []string { return slices.Clone(r.types) }

// Allows reports whether k is a key of one of the role's types. A nil key is of none.
func (r KeyRole) Allows(k ssh.PublicKey) bool { return k != nil && r.AllowsType(k.Type()) }

func (r KeyRole) AllowsType(t string) bool { return slices.Contains(r.types, t) }

// Wanted is the role's types for a message, such as "ssh-ed25519 or ecdsa-sha2-nistp256".
func (r KeyRole) Wanted() string { return strings.Join(r.types, " or ") }

// CertTypes are the certificate algorithms of the role's types, in the same order, for a HostKeyAlgorithms line or a
// check of what sshd offers.
func (r KeyRole) CertTypes() []string {
	out := make([]string, len(r.types))
	for i, t := range r.types {
		out[i] = certTypes[t]
	}
	return out
}
