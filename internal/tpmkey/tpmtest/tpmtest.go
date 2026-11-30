// Package tpmtest is a TPM in memory, for tests that need a [tpmkey.Chip], and not for production use. Each [Chip] has a
// random identity that its blobs carry, so a blob loads only on the chip that made it, and a changed blob is refused
// with [tpmkey.ErrLoad].
package tpmtest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"fmt"
	"math/big"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"

	"github.com/tilism-labs/tilism-access/internal/tpmkey"
)

const idLen = 8

// Chip is a fake TPM. Its zero value is not usable: make one with [New].
type Chip struct {
	id [idLen]byte
	// OnSign, when set, runs inside every Sign, so that a test can see whether the key is used 1 call at a time.
	OnSign func()
	// EK is the DER of the chip's endorsement key certificate. Nil is a chip with none.
	EK []byte
	// LoadErr, when set, is the chip's answer to the next Load, once, read as [tpmkey.LoadError] reads it: a blob code
	// such as tpm2.TPMRCIntegrity refuses the blob with [tpmkey.ErrLoad], and any other error is a transient fault. It is
	// not safe to set while another goroutine loads.
	LoadErr error
}

func New() *Chip {
	c := &Chip{}
	if _, err := rand.Read(c.id[:]); err != nil {
		panic(fmt.Sprintf("tpmtest: no randomness: %v", err))
	}
	return c
}

func (c *Chip) Create() (tpmkey.Blob, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tpmkey.Blob{}, err
	}
	point, err := k.PublicKey.Bytes()
	if err != nil {
		return tpmkey.Blob{}, err
	}
	scalar, err := k.Bytes()
	if err != nil {
		return tpmkey.Blob{}, err
	}
	return tpmkey.Blob{Public: bytes.Join([][]byte{c.id[:], point}, nil), Private: bytes.Join([][]byte{c.id[:], scalar}, nil)}, nil
}

// Load fails with LoadErr when it is set, and then clears it. Otherwise it refuses a blob of another chip and one whose
// private half is not the key of its public half.
func (c *Chip) Load(b tpmkey.Blob) (tpmkey.Handle, error) {
	if err := c.LoadErr; err != nil {
		c.LoadErr = nil
		return nil, tpmkey.LoadError(err)
	}
	if len(b.Public) < idLen || len(b.Private) < idLen ||
		!bytes.Equal(b.Public[:idLen], c.id[:]) || !bytes.Equal(b.Private[:idLen], c.id[:]) {
		return nil, tpmkey.ErrLoad
	}
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), b.Private[idLen:])
	if err != nil {
		return nil, fmt.Errorf("%w: %w", tpmkey.ErrLoad, err)
	}
	if point, err := priv.PublicKey.Bytes(); err != nil || !bytes.Equal(point, b.Public[idLen:]) {
		return nil, tpmkey.ErrLoad
	}
	return &handle{chip: c, key: priv}, nil
}

// EKCertificate returns a copy of the outer DER SEQUENCE that EK begins with, or [tpmkey.ErrNoEKCertificate] when EK is
// nil. An EK that is empty, over [tpmkey.MaxEKCertificate], or does not begin with a whole SEQUENCE is
// [tpmkey.ErrEKCertificate], as [tpmkey.Hardware] refuses it.
func (c *Chip) EKCertificate() ([]byte, error) {
	if c.EK == nil {
		return nil, tpmkey.ErrNoEKCertificate
	}
	var cert cryptobyte.String
	index := cryptobyte.String(c.EK)
	if len(c.EK) == 0 || len(c.EK) > tpmkey.MaxEKCertificate || !index.ReadASN1Element(&cert, cbasn1.SEQUENCE) {
		return nil, fmt.Errorf("%w: the fake holds %d bytes", tpmkey.ErrEKCertificate, len(c.EK))
	}
	return bytes.Clone(cert), nil
}

type handle struct {
	chip *Chip
	key  *ecdsa.PrivateKey
}

func (h *handle) Public() *ecdsa.PublicKey { return &h.key.PublicKey }

func (h *handle) Sign(digest [sha256.Size]byte) (r, s *big.Int, err error) {
	if h.chip.OnSign != nil {
		h.chip.OnSign()
	}
	der, err := ecdsa.SignASN1(rand.Reader, h.key, digest[:])
	if err != nil {
		return nil, nil, err
	}
	var sig struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &sig); err != nil {
		return nil, nil, err
	}
	return sig.R, sig.S, nil
}

func (h *handle) Close() error { return nil }
