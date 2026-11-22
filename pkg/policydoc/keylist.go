package policydoc

import (
	"context"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
)

// KeyListNamespace is the SSHSIG namespace of a key list. A list is signed in a namespace of its own so that a policy
// signature cannot be presented as one.
const KeyListNamespace = "tlmaccess-keylist"

// MaxKeyList is the largest key list, in bytes: 16 admin keys and 16 read keys at the longest key line, each read key
// with a seal key. Any wire cap of a call that carries a list is made from this.
const MaxKeyList = 72 << 10

// keyListLimits are the caps on reading a key list, set just over the largest legal one. The 134 values are the list's
// object, its 3 fields and 2 arrays, and 4 for each of the 16 admin keys and of the 16 read keys.
var keyListLimits = canon.Limits{MaxBytes: MaxKeyList, MaxDepth: 3, MaxKey: 16, MaxString: 2 * names.MaxKeyLine, MaxEntries: 16, MaxValues: 134, MaxHeld: 128 << 10}

// KeyList is the owner's signed statement of which keys the owner holds at 1 version of the policy, so that a device
// that joins later or recovers learns the keys from a signed source and not from the coordinator's word. Nothing in it
// is trusted until [VerifyKeyList] has checked its signature.
type KeyList struct {
	AdminKeys List[AdminKey] `bundle:"admin_keys,max=16"`
	Policy    string         `bundle:"policy"`
	ReadKeys  List[ReadKey]  `bundle:"read_keys,omitempty,max=16"`
	// Tenant is the tenant of the policy. Without it, a coordinator serving 2 tenants with 1 owner could give the list of
	// one to the other.
	Tenant string `bundle:"tenant"`
	// Version is the version of the policy that Policy names. A key's held list is replaced only by a higher one.
	Version uint64 `bundle:"version"`
}

// NewKeyList is the key list of the policy d, whose canonical bytes hash to policy. It is the 1 owner of what a list
// says, so a signer checks a shown list by building this one and comparing the encodings.
func NewKeyList(d Doc, policy string) KeyList {
	return KeyList{AdminKeys: d.AdminKeys, Policy: policy, ReadKeys: d.ReadKeys, Tenant: d.Tenant, Version: d.Version}
}

// EncodeKeyList returns the canonical bytes of kl, after reading them back as [DecodeKeyList] does, so the CLI cannot
// sign a list that a reader would refuse.
func EncodeKeyList(kl KeyList) ([]byte, error) {
	raw, err := canon.Encode(&kl)
	if err != nil {
		return nil, err
	}
	if _, err := DecodeKeyList(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// DecodeKeyList decodes raw as a key list and holds it to the rules of the format. It reads unchecked bytes, so a
// verifier calls [VerifyKeyList].
func DecodeKeyList(raw []byte) (KeyList, error) {
	return canon.DecodeChecked(raw, keyListLimits, KeyList.validate)
}

func (kl KeyList) validate() error {
	if err := tenantAndVersion(kl.Tenant, kl.Version); err != nil {
		return err
	}
	switch {
	case !names.ValidPreviousHash(kl.Policy):
		return refuseAt("policy", ErrInvalid, "%s is not sha256: and 64 hex digits", quote(kl.Policy))
	case kl.AdminKeys.Len() == 0:
		return refuseAt("admin_keys", ErrInvalid, "has no keys, and a policy has at least 1")
	}
	c := &checker{d: &Doc{AdminKeys: kl.AdminKeys, ReadKeys: kl.ReadKeys}}
	if err := c.keys(); err != nil {
		return err
	}
	return c.adminKeys()
}

// VerifyKeyList checks that sig is a signature over payload in [KeyListNamespace] by 1 of keys, the admin keys of the
// policy that the list names, decodes payload and returns the key that signed. A payload over [MaxKeyList] is refused
// with [ErrLimit] before the verifier is asked. That the list is the one of the policy the caller holds is the caller's
// to check.
func VerifyKeyList(ctx context.Context, v sigdoc.Verifier, keys []ssh.PublicKey, payload, sig []byte) (KeyList, ssh.PublicKey, error) {
	kl, out, err := sigdoc.Verify(ctx, v, keys, 1, sigdoc.Kind{Package: "policydoc", Namespace: KeyListNamespace, MaxBytes: MaxKeyList}, payload, [][]byte{sig}, DecodeKeyList)
	if err != nil {
		return KeyList{}, nil, err
	}
	return kl, out.Key(), nil
}

// CheckKeyListReplaces says whether next, a verified list, may stand in for held, the list the same key signed before, and
// reports duplicate with no error when next is held itself. Otherwise it refuses with [ErrNotNewer] unless next's version
// is above held's, so an old list cannot put back removed keys. With held nil any list passes, so the caller must first
// check that the list names the head policy.
func CheckKeyListReplaces(held *KeyList, next KeyList) (duplicate bool, err error) {
	switch {
	case held == nil:
		return false, nil
	case held.Tenant == next.Tenant && held.Version == next.Version && held.Policy == next.Policy &&
		canon.ListEqual(held.AdminKeys, next.AdminKeys) && canon.ListEqual(held.ReadKeys, next.ReadKeys):
		return true, nil
	case next.Version <= held.Version:
		return false, refuseAt("version", ErrNotNewer, "%d is not above the held %d", next.Version, held.Version)
	}
	return false, nil
}
