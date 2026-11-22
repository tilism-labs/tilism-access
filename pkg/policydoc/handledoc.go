package policydoc

import (
	"bytes"
	"context"
	"encoding/base64"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

// HandleNamespace is the SSHSIG namespace of a key handle document. A handle is signed in a namespace of its own so that
// no other admin signature can be presented as one.
const HandleNamespace = "tlmaccess-key-handle"

// MaxHandleDoc is the largest key handle document, in bytes. Any wire cap of a call that carries a document is made
// from this.
const MaxHandleDoc = 12 << 10

// maxHandleText is the most bytes the handle's text may have as written, escapes included. A key line of
// [names.MaxKeyLine] bytes with every character escaped fits in it.
const maxHandleText = 8 << 10

// handleDocLimits are the caps on reading a key handle document, set just over the largest legal one. Depth 1 is the
// object, 8 bytes holds its longest key, and the 6 values are the object and its 5 fields.
var handleDocLimits = canon.Limits{MaxBytes: MaxHandleDoc, MaxDepth: 1, MaxKey: 8, MaxString: maxHandleText, MaxEntries: 5, MaxValues: 6, MaxHeld: 64 << 10}

const (
	handleBegin = "-----BEGIN OPENSSH PRIVATE KEY-----\n"
	handleEnd   = "-----END OPENSSH PRIVATE KEY-----\n"
	handleWidth = 70
)

// The cipher and the key derivation of a handle are those of tilism's key generation, `-t ecdsa-sk -a 100` with no
// `-Z`, and nothing else is a handle, because a file that is not encrypted holds its key in the clear.
const (
	handleMagic  = "openssh-key-v1\x00"
	handleCipher = "aes256-ctr"
	handleKDF    = "bcrypt"
	// handleSaltLen is the salt of the bcrypt key derivation, and handleBlock the aes256-ctr block that the encrypted
	// section is a multiple of.
	handleSaltLen = 16
	handleBlock   = 16
	// handleMinRounds is the fewest bcrypt rounds a handle's derivation may have. The coordinator hands the file to
	// anyone who knows the key's fingerprint, so the rounds are the work of every guess at the passphrase.
	handleMinRounds = 16
)

// HandleDoc is the owner's signed statement that a key handle file is the handle of 1 of its admin keys, the file that
// the owner's FIDO backup key needs, with the authenticator, to sign. Nothing in it is trusted until [VerifyHandleDoc]
// has checked its signature.
type HandleDoc struct {
	// Handle is the text of the key file, exactly as ssh-keygen writes it. [DecodeHandleDoc] refuses a file that does
	// not ask for a passphrase.
	Handle string `bundle:"handle"`
	Key    string `bundle:"key"`
	Label  string `bundle:"label"`
	// Tenant is the tenant that the owner signs for. Without it, a coordinator serving 2 tenants with 1 owner could
	// give the handle of one to the other.
	Tenant string `bundle:"tenant"`
	// TS is the Unix time in seconds of the owner's signature. A document replaces a held one only if its TS is
	// greater, so a coordinator cannot put an older handle back.
	TS uint64 `bundle:"ts"`
}

// EncodeHandleDoc returns the canonical bytes of d, after reading them back as [DecodeHandleDoc] does, so the CLI
// cannot sign a document that a reader would refuse.
func EncodeHandleDoc(d HandleDoc) ([]byte, error) {
	raw, err := canon.Encode(&d)
	if err != nil {
		return nil, err
	}
	if _, err := DecodeHandleDoc(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// DecodeHandleDoc decodes raw as a key handle document and holds it to the rules of the format. It reads bytes that
// nobody has checked, so a verifier calls [VerifyHandleDoc].
func DecodeHandleDoc(raw []byte) (HandleDoc, error) {
	return canon.DecodeChecked(raw, handleDocLimits, HandleDoc.validate)
}

// validate runs the cheap field checks before the base64 of the handle.
func (d HandleDoc) validate() error {
	switch {
	case !names.ValidTenant(d.Tenant):
		return refuseAt("tenant", ErrName, "%s is not a tenant ID", quote(d.Tenant))
	case !names.ValidAccount(d.Label):
		return refuseAt("label", ErrName, "%s is not an account name", quote(d.Label))
	}
	key, err := names.KeyLine(d.Key)
	if err != nil {
		return canon.At("key", err)
	}
	if key.Type() != ssh.KeyAlgoSKECDSA256 {
		return refuseAt("key", ErrKey, "is a %s key, and a handle is for a %s key", quote(key.Type()), ssh.KeyAlgoSKECDSA256)
	}
	if err := checkHandle(d.Handle, key); err != nil {
		return canon.At("handle", err)
	}
	return nil
}

func handleText(file []byte) string {
	b64 := base64.StdEncoding.EncodeToString(file)
	var text strings.Builder
	text.WriteString(handleBegin)
	for ; len(b64) > handleWidth; b64 = b64[handleWidth:] {
		text.WriteString(b64[:handleWidth] + "\n")
	}
	if b64 != "" {
		text.WriteString(b64 + "\n")
	}
	text.WriteString(handleEnd)
	return text.String()
}

func checkHandle(text string, key ssh.PublicKey) error {
	file, err := handleFileBytes(text)
	if err != nil {
		return err
	}
	return checkHandleFile(file, key)
}

// handleFileBytes returns the bytes of the key file that text holds, and refuses with [ErrInvalid] a text that is not
// exactly what [handleText] writes for them. It decodes leniently and then compares the text with the 1 spelling of
// those bytes, so any other spelling is refused by 1 comparison.
func handleFileBytes(text string) ([]byte, error) {
	body, ok := strings.CutPrefix(text, handleBegin)
	if !ok {
		return nil, refuse(ErrInvalid, "does not start with the line %s", quote(strings.TrimSuffix(handleBegin, "\n")))
	}
	body, ok = strings.CutSuffix(body, handleEnd)
	if !ok {
		return nil, refuse(ErrInvalid, "does not end with the line %s", quote(strings.TrimSuffix(handleEnd, "\n")))
	}
	file, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(body, "\n", ""))
	if err != nil || handleText(file) != text {
		return nil, refuse(ErrInvalid, "is not the text that ssh-keygen writes: base64 in lines of %d characters", handleWidth)
	}
	return file, nil
}

// handleFile is the head of an OpenSSH private key file up to the encrypted section. A field after the section is a
// trailing byte, which ssh.Unmarshal refuses because the struct has no field for the rest.
type handleFile struct {
	Cipher    string
	KDF       string
	KDFOpts   string
	NumKeys   uint32
	PublicKey []byte
	Encrypted []byte
}

type bcryptOpts struct {
	Salt   []byte
	Rounds uint32
}

// checkHandleFile holds a key file to the rules of the format: 1 key, encrypted with [handleCipher] and [handleKDF],
// and the embedded public key equal to key. It reads the header itself because x/crypto's ParseRawPrivateKey reports a
// file with the cipher `none` and the derivation bcrypt as asking for a passphrase, though it holds its key in the
// clear.
func checkHandleFile(file []byte, key ssh.PublicKey) error {
	rest, ok := bytes.CutPrefix(file, []byte(handleMagic))
	if !ok {
		return refuse(ErrInvalid, "is not an OpenSSH private key file")
	}
	var f handleFile
	if err := ssh.Unmarshal(rest, &f); err != nil {
		return refuse(ErrInvalid, "is not an OpenSSH private key file: %v", err)
	}
	var opts bcryptOpts
	switch {
	case f.Cipher != handleCipher || f.KDF != handleKDF:
		return refuse(ErrInvalid, "is encrypted with %s and %s, and a handle is encrypted with %s and %s", quote(f.Cipher), quote(f.KDF), handleCipher, handleKDF)
	case ssh.Unmarshal([]byte(f.KDFOpts), &opts) != nil || len(opts.Salt) != handleSaltLen || opts.Rounds < handleMinRounds:
		return refuse(ErrInvalid, "has key derivation options that are not a %d-byte salt and at least %d rounds", handleSaltLen, handleMinRounds)
	case f.NumKeys != 1:
		return refuse(ErrInvalid, "holds %d keys, and a handle holds 1", f.NumKeys)
	case len(f.Encrypted) == 0 || len(f.Encrypted)%handleBlock != 0:
		return refuse(ErrInvalid, "has an encrypted section of %d bytes, which is not a positive multiple of %d", len(f.Encrypted), handleBlock)
	case !bytes.Equal(f.PublicKey, key.Marshal()):
		return refuse(ErrKey, "holds another public key than the key of the document")
	}
	return nil
}

// VerifyHandleDoc checks that sig is a signature over payload in [HandleNamespace] by 1 of admins, the admin keys of
// the owner's policy head, and then decodes payload. A payload over [MaxHandleDoc] is refused with [ErrLimit] before
// the verifier is asked. Whether the document is for the head and may replace the held one is for [CheckHandleFor] and
// [CheckHandleReplaces].
func VerifyHandleDoc(ctx context.Context, v sigdoc.Verifier, admins []ssh.PublicKey, payload, sig []byte) (HandleDoc, error) {
	d, _, err := sigdoc.Verify(ctx, v, admins, 1, sigdoc.Kind{Package: "policydoc", Namespace: HandleNamespace, MaxBytes: MaxHandleDoc}, payload, [][]byte{sig}, DecodeHandleDoc)
	return d, err
}

// CheckHandleFor refuses with [ErrScope] a verified d unless its tenant is head's and head has an admin key with d's
// label and the same wire encoding. It compares key bytes and not [sshsig.SecretID], because the plain ECDSA twin of a
// FIDO key has the secret but cannot load the handle.
func CheckHandleFor(head Doc, d HandleDoc) error {
	if d.Tenant != head.Tenant {
		return refuse(ErrScope, "the document is for tenant %s, and the head is for another", quote(d.Tenant))
	}
	key, err := names.KeyLine(d.Key)
	if err != nil {
		return err
	}
	for _, admin := range head.AdminKeys.All() {
		if k, err := names.KeyLine(admin.Key); admin.Label == d.Label && err == nil && bytes.Equal(k.Marshal(), key.Marshal()) {
			return nil
		}
	}
	return refuse(ErrScope, "the head has no admin key %s with the key of the document", quote(d.Label))
}

// CheckHandleReplaces says whether next, a verified document, may replace the one held for the same tenant and label. It
// reports duplicate, with no error, when next is held itself, so a retried upload changes nothing. Otherwise it refuses
// a ts past now by more than [hostreport.ClockWindow] with [ErrInvalid], and a ts not above floor, nil when none was
// held, with [ErrNotNewer].
func CheckHandleReplaces(floor *uint64, held *HandleDoc, next HandleDoc, now time.Time) (duplicate bool, err error) {
	if held != nil && *held == next {
		return true, nil
	}
	var heldTS *uint64
	if held != nil {
		heldTS = &held.TS
	}
	return false, sigdoc.TSRules{Window: hostreport.ClockWindow, Ahead: ErrInvalid, NotNewer: ErrNotNewer}.Check(next.TS, floor, heldTS, now)
}
