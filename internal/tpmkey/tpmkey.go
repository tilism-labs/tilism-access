// Package tpmkey is the routine CA's signing key held in a TPM 2.0: an ECDSA P-256 key made under the chip's storage
// key, of which only the wrapped halves ([Blob]) leave the chip. A blob loads only on the chip that made it, but root on
// the CA machine can still ask the chip to sign, and there is no PCR policy.
package tpmkey

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"sync"

	"golang.org/x/crypto/ssh"
)

// Errors that a caller tells apart with [errors.Is]. None of their messages holds key material.
var (
	ErrBlob = errors.New("tpmkey: not a TPM key blob")
	// ErrLoad is a blob that its chip refuses to load: it was made by another TPM or storage hierarchy (a TPM clear is
	// the same), or its bytes were changed.
	ErrLoad = errors.New("tpmkey: this TPM cannot load the key, which was made by another TPM or has been damaged")
	// ErrNoTPM is a machine with no TPM device at [Device]. A device that is there and cannot be opened is not this.
	ErrNoTPM           = errors.New("tpmkey: this machine has no TPM at " + Device)
	ErrNoEKCertificate = errors.New("tpmkey: this TPM holds no endorsement key certificate")
	// ErrEKCertificate is an index that exists and does not hold a readable certificate: it is empty or over
	// [MaxEKCertificate], the TPM answers with other than the bytes asked for, or the bytes name no issuer.
	ErrEKCertificate = errors.New("tpmkey: the TPM's endorsement key certificate cannot be read")
)

// MaxEKCertificate is the most bytes of an endorsement key certificate that is read from the TPM. The cap keeps a
// hostile or broken index from making the read long.
const MaxEKCertificate = 4096

type Blob struct {
	Public, Private []byte
}

// Chip is a TPM. [Hardware] is the real one, and tpmkey/tpmtest the fake.
type Chip interface {
	Create() (Blob, error)
	// Load loads b and returns a handle that signs with it. It returns [ErrLoad] when the chip refuses b for good, which
	// [LoadError] decides, and any other failure as itself.
	Load(b Blob) (Handle, error)
	// EKCertificate returns the DER of the chip's endorsement key certificate, at most [MaxEKCertificate] bytes and
	// with none of the padding that an NV index may hold after it, and [ErrNoEKCertificate] when the chip holds none.
	EKCertificate() ([]byte, error)
}

// Handle is a key loaded in a chip. The caller serializes calls to it, and closes it once.
type Handle interface {
	Public() *ecdsa.PublicKey
	Sign(digest [sha256.Size]byte) (r, s *big.Int, err error)
	Close() error
}

const (
	blobVersion = 1
	// halfCap is the most 1 half of a blob may hold, which is what the 2 bytes of its length can say.
	halfCap = 1<<16 - 1
)

// Marshal is the blob as the CA keeps it on disk: a version byte, then each half as its length (2 bytes, big-endian)
// and its bytes. A half over 64 KiB is refused.
func (b Blob) Marshal() ([]byte, error) {
	if len(b.Public) > halfCap || len(b.Private) > halfCap {
		return nil, fmt.Errorf("%w: a half is over %d bytes", ErrBlob, halfCap)
	}
	out := []byte{blobVersion}
	for _, half := range [][]byte{b.Public, b.Private} {
		out = binary.BigEndian.AppendUint16(out, uint16(len(half))) //nolint:gosec // G115: len(half) <= halfCap, checked above
		out = append(out, half...)
	}
	return out, nil
}

// ParseBlob reads what [Blob.Marshal] wrote, and refuses anything else with [ErrBlob], bytes after the private half
// included. It does not ask a chip whether the halves are a key: [Load] does.
func ParseBlob(raw []byte) (Blob, error) {
	if len(raw) == 0 || raw[0] != blobVersion {
		return Blob{}, fmt.Errorf("%w: unknown version", ErrBlob)
	}
	rest := raw[1:]
	var halves [2][]byte
	for i := range halves {
		if len(rest) < 2 {
			return Blob{}, fmt.Errorf("%w: cut short", ErrBlob)
		}
		n := int(binary.BigEndian.Uint16(rest))
		if len(rest)-2 < n {
			return Blob{}, fmt.Errorf("%w: cut short", ErrBlob)
		}
		halves[i], rest = rest[2:2+n], rest[2+n:]
	}
	if len(rest) != 0 {
		return Blob{}, fmt.Errorf("%w: %d bytes after the private half", ErrBlob, len(rest))
	}
	return Blob{Public: halves[0], Private: halves[1]}, nil
}

// Key is a key loaded in a chip. It is an [ssh.Signer] for certificates, and safe for concurrent use: the chip handles
// 1 command at a time, so signs run 1 at a time.
type Key struct {
	pub ssh.PublicKey

	mu sync.Mutex
	h  Handle
}

// Create makes a new key on chip and loads it, so that the chip is known to load what it made. It returns the key
// and the blob to keep: nothing is saved here. The caller closes the key.
func Create(ctx context.Context, chip Chip) (*Key, Blob, error) {
	if err := ctx.Err(); err != nil {
		return nil, Blob{}, err
	}
	b, err := chip.Create()
	if err != nil {
		return nil, Blob{}, fmt.Errorf("tpmkey: create: %w", err)
	}
	k, err := Load(ctx, chip, b)
	if err != nil {
		return nil, Blob{}, err
	}
	return k, b, nil
}

// Load loads b on chip. It fails with [ErrLoad] when the chip refuses b. The caller closes the key.
func Load(ctx context.Context, chip Chip, b Blob) (*Key, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	h, err := chip.Load(b)
	if err != nil {
		return nil, fmt.Errorf("tpmkey: load: %w", err)
	}
	pub, err := ssh.NewPublicKey(h.Public())
	if err != nil {
		_ = h.Close()
		return nil, fmt.Errorf("tpmkey: load: %w", err)
	}
	return &Key{pub: pub, h: h}, nil
}

func (k *Key) PublicKey() ssh.PublicKey { return k.pub }

func (k *Key) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	k.mu.Lock()
	r, s, err := k.h.Sign(sha256.Sum256(data))
	k.mu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("tpmkey: sign: %w", err)
	}
	return &ssh.Signature{Format: k.pub.Type(), Blob: ssh.Marshal(struct{ R, S *big.Int }{r, s})}, nil
}

// Close releases the key from the chip. The key must not be used after it.
func (k *Key) Close() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.h.Close()
}
