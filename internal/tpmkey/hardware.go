package tpmkey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"math/big"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
)

// Device is the kernel's resource-managed TPM node, which the CA's user reaches through the group `tss`.
const Device = "/dev/tpmrm0"

// Hardware is the machine's TPM at [Device]. No test may touch a real TPM, so the rest of the package runs against the
// fake.
type Hardware struct{}

// signTemplate is a key that never leaves the TPM (fixedTPM, fixedParent) and whose private half the TPM makes itself
// (sensitiveDataOrigin). noDA keeps a run of wrong guesses from locking it, and it has no auth value to guess.
var signTemplate = tpm2.TPMTPublic{
	Type:    tpm2.TPMAlgECC,
	NameAlg: tpm2.TPMAlgSHA256,
	ObjectAttributes: tpm2.TPMAObject{
		FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true, UserWithAuth: true, NoDA: true, SignEncrypt: true,
	},
	Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
		Scheme: tpm2.TPMTECCScheme{
			Scheme:  tpm2.TPMAlgECDSA,
			Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256}),
		},
		CurveID: tpm2.TPMECCNistP256,
	}),
}

func open() (transport.TPMCloser, error) {
	t, err := linuxtpm.Open(Device)
	if err != nil {
		return nil, openError(err)
	}
	return t, nil
}

// openError is [ErrNoTPM] for a missing device, and the open's own error for anything else: a device that is there and
// refuses the caller (a user outside the group tss) is a fault to fix, and must not read as a machine without a TPM.
func openError(err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return ErrNoTPM
	}
	return fmt.Errorf("open TPM: %w", err)
}

func withStorageKey(t transport.TPM, fn func(parent tpm2.AuthHandle) error) error {
	p, err := tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(tpm2.ECCSRKTemplate)}.Execute(t)
	if err != nil {
		return fmt.Errorf("storage key: %w", err)
	}
	defer func() { _, _ = tpm2.FlushContext{FlushHandle: p.ObjectHandle}.Execute(t) }()
	return fn(tpm2.AuthHandle{Handle: p.ObjectHandle, Name: p.Name, Auth: tpm2.PasswordAuth(nil)})
}

func (Hardware) Create() (Blob, error) {
	t, err := open()
	if err != nil {
		return Blob{}, err
	}
	defer func() { _ = t.Close() }()
	var b Blob
	err = withStorageKey(t, func(parent tpm2.AuthHandle) error {
		c, err := tpm2.Create{ParentHandle: parent, InPublic: tpm2.New2B(signTemplate)}.Execute(t)
		if err != nil {
			return fmt.Errorf("create signing key: %w", err)
		}
		b = Blob{Public: tpm2.Marshal(c.OutPublic), Private: tpm2.Marshal(c.OutPrivate)}
		return nil
	})
	return b, err
}

// The parameters of TPM2_Load by the number that a format-1 response code names them with: the blob's private half
// first and its public half second, the order that [tpm2.Load] sends them in.
const (
	loadParamInPrivate = 1
	loadParamInPublic  = 2
)

// LoadError wraps err in [ErrLoad] when it holds a response code by which the TPM refuses the blob for good, and returns
// err as it is otherwise, since a later try can load the blob.
func LoadError(err error) error {
	if refused(err) {
		return fmt.Errorf("%w: %w", ErrLoad, err)
	}
	return err
}

// refused reports whether err holds a response code by which the TPM will never load the blob: TPM_RC_INTEGRITY,
// TPM_RC_BINDING, TPM_RC_SENSITIVE, or a format-1 code on inPrivate or inPublic. Every other code is the chip's state or
// the command's, and a caller that took one for a lost key would replace a key that a later load succeeds with.
func refused(err error) bool {
	if errors.Is(err, tpm2.TPMRCIntegrity) || errors.Is(err, tpm2.TPMRCBinding) || errors.Is(err, tpm2.TPMRCSensitive) {
		return true
	}
	var fmt1 tpm2.TPMFmt1Error
	if !errors.As(err, &fmt1) {
		return false
	}
	isParam, n := fmt1.Parameter()
	return isParam && (n == loadParamInPrivate || n == loadParamInPublic)
}

// Load loads b under the storage key, and fails with [ErrLoad] for a blob that the TPM did not make, that was changed,
// or whose public area is not [signTemplate]'s, since an imported key loads too and its private half is known outside.
// Any other failure is a plain error, since a caller that takes [ErrLoad] for a lost key would drop one that a retry
// loads.
func (Hardware) Load(b Blob) (Handle, error) {
	pub, err := tpm2.Unmarshal[tpm2.TPM2BPublic](b.Public)
	if err != nil {
		return nil, fmt.Errorf("%w: public half: %w", ErrLoad, err)
	}
	priv, err := tpm2.Unmarshal[tpm2.TPM2BPrivate](b.Private)
	if err != nil {
		return nil, fmt.Errorf("%w: private half: %w", ErrLoad, err)
	}
	ecpub, err := publicOf(*pub)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLoad, err)
	}
	t, err := open()
	if err != nil {
		return nil, err
	}
	var h *hardwareHandle
	err = withStorageKey(t, func(parent tpm2.AuthHandle) error {
		l, err := tpm2.Load{ParentHandle: parent, InPrivate: *priv, InPublic: *pub}.Execute(t)
		if err != nil {
			return LoadError(fmt.Errorf("load signing key: %w", err))
		}
		h = &hardwareHandle{t: t, key: tpm2.AuthHandle{Handle: l.ObjectHandle, Name: l.Name, Auth: tpm2.PasswordAuth(nil)}, pub: ecpub}
		return nil
	})
	if err != nil {
		_ = t.Close()
		return nil, err
	}
	return h, nil
}

// The NV indices where the TCG EK credential profile puts a TPM's endorsement key certificate. They are fixed here, so
// nothing a caller or the environment says picks what is read.
const (
	ekIndexECC tpm2.TPMHandle = 0x01C0000A
	ekIndexRSA tpm2.TPMHandle = 0x01C00002
	ekChunkCap                = 1024
)

// EKCertificate reads the certificate at the ECC index if it exists, and otherwise at the RSA one. Only an index that NV_ReadPublic reports
// as not there (TPM_RC_HANDLE) is skipped: a TPM that refuses the read is not a TPM with no certificate.
func (Hardware) EKCertificate() ([]byte, error) {
	t, err := open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = t.Close() }()
	for _, index := range [...]tpm2.TPMHandle{ekIndexECC, ekIndexRSA} {
		pub, err := tpm2.NVReadPublic{NVIndex: index}.Execute(t)
		if errors.Is(err, tpm2.TPMRCHandle) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read EK certificate index %#x: %w", uint32(index), err)
		}
		return readIndex(t, index, pub)
	}
	return nil, ErrNoEKCertificate
}

// readIndex reads the index that pub describes. The index authorizes its own read with an empty password, as the EK
// credential profile sets it up.
func readIndex(t transport.TPM, index tpm2.TPMHandle, pub *tpm2.NVReadPublicResponse) ([]byte, error) {
	contents, err := pub.NVPublic.Contents()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEKCertificate, err)
	}
	chunk, err := nvChunk(t)
	if err != nil {
		return nil, err
	}
	raw, err := readChunks(contents.DataSize, chunk, func(offset, n uint16) ([]byte, error) {
		r, err := tpm2.NVRead{
			AuthHandle: tpm2.AuthHandle{Handle: index, Name: pub.NVName, Auth: tpm2.PasswordAuth(nil)},
			NVIndex:    tpm2.NamedHandle{Handle: index, Name: pub.NVName},
			Size:       n,
			Offset:     offset,
		}.Execute(t)
		if err != nil {
			return nil, fmt.Errorf("read EK certificate index %#x: %w", uint32(index), err)
		}
		return r.Data.Buffer, nil
	})
	if err != nil {
		return nil, err
	}
	return certificateOf(raw)
}

// nvChunk is the size of 1 NV_Read: the TPM's TPM_PT_NV_BUFFER_MAX, or [ekChunkCap] if that is lower. It is 0 when the
// TPM says so, and [readChunks] refuses that.
func nvChunk(t transport.TPM) (uint16, error) {
	r, err := tpm2.GetCapability{Capability: tpm2.TPMCapTPMProperties, Property: uint32(tpm2.TPMPTNVBufferMax), PropertyCount: 1}.Execute(t)
	if err != nil {
		return 0, fmt.Errorf("read NV buffer size: %w", err)
	}
	props, err := r.CapabilityData.Data.TPMProperties()
	// A TPM answers a property it lacks with the next one it has, so the tag is checked.
	if err != nil || len(props.TPMProperty) == 0 || props.TPMProperty[0].Property != tpm2.TPMPTNVBufferMax {
		return 0, errors.New("read NV buffer size: the TPM did not report it")
	}
	return uint16(min(props.TPMProperty[0].Value, ekChunkCap)), nil
}

// checkPublic refuses a public area that is not what [signTemplate] makes, in the parts where a key imported from
// outside the chip differs. The TPM binds a public area to its private half through the key's name, so judging the
// public area is judging the key.
func checkPublic(p tpm2.TPMTPublic) error {
	ecc, err := p.Parameters.ECCDetail()
	if err != nil {
		return err
	}
	a := p.ObjectAttributes
	switch {
	case p.NameAlg != tpm2.TPMAlgSHA256:
		return errors.New("the key is not named by SHA-256")
	case ecc.CurveID != tpm2.TPMECCNistP256:
		return errors.New("the key is not on P-256")
	case !a.FixedTPM || !a.FixedParent || !a.SensitiveDataOrigin:
		return errors.New("the chip did not make the key, or can move it out")
	case !a.SignEncrypt || a.Decrypt:
		return errors.New("the key is not for signing alone")
	}
	// Details.ECDSA fails for any scheme but ECDSA, so this is also the check of the scheme itself.
	scheme, err := ecc.Scheme.Details.ECDSA()
	if err != nil {
		return err
	}
	if scheme.HashAlg != tpm2.TPMAlgSHA256 {
		return errors.New("the key does not sign over SHA-256")
	}
	return nil
}

// publicOf is the P-256 point in a public area that [checkPublic] accepts, refused unless it is on the curve.
func publicOf(p tpm2.TPM2BPublic) (*ecdsa.PublicKey, error) {
	c, err := p.Contents()
	if err != nil {
		return nil, err
	}
	if err := checkPublic(*c); err != nil {
		return nil, err
	}
	pt, err := c.Unique.ECC()
	if err != nil {
		return nil, err
	}
	var x, y [32]byte
	if len(pt.X.Buffer) > len(x) || len(pt.Y.Buffer) > len(y) {
		return nil, errors.New("the public point is not on P-256")
	}
	copy(x[len(x)-len(pt.X.Buffer):], pt.X.Buffer)
	copy(y[len(y)-len(pt.Y.Buffer):], pt.Y.Buffer)
	return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x[:]...), y[:]...))
}

type hardwareHandle struct {
	t   transport.TPMCloser
	key tpm2.AuthHandle
	pub *ecdsa.PublicKey
}

func (h *hardwareHandle) Public() *ecdsa.PublicKey { return h.pub }

func (h *hardwareHandle) Sign(digest [sha256.Size]byte) (r, s *big.Int, err error) {
	rsp, err := tpm2.Sign{
		KeyHandle:  h.key,
		Digest:     tpm2.TPM2BDigest{Buffer: digest[:]},
		InScheme:   tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
		Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck, Hierarchy: tpm2.TPMRHNull},
	}.Execute(h.t)
	if err != nil {
		return nil, nil, err
	}
	sig, err := rsp.Signature.Signature.ECDSA()
	if err != nil {
		return nil, nil, err
	}
	return new(big.Int).SetBytes(sig.SignatureR.Buffer), new(big.Int).SetBytes(sig.SignatureS.Buffer), nil
}

func (h *hardwareHandle) Close() error {
	_, flushErr := tpm2.FlushContext{FlushHandle: h.key.Handle}.Execute(h.t)
	return errors.Join(flushErr, h.t.Close())
}
