package tpmkey

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io/fs"
	"os"
	"testing"
)

// The cap and the chunk are checked before the first read, and a chunk that is not the length asked for is refused, so
// that a TPM which lies about its own index cannot hand back a certificate of the wrong size.
func TestReadChunksRefusesAnIndexOverTheCapAndAChunkOfAnotherLength(t *testing.T) {
	tests := []struct {
		name        string
		size, chunk uint16
		delta       int
		wantErr     bool
		wantCalls   int
	}{
		{name: "an index over the cap is refused before any read", size: MaxEKCertificate + 1, chunk: 1024, wantErr: true},
		{name: "an empty index is refused before any read", size: 0, chunk: 1024, wantErr: true},
		{name: "a chunk of 0 is refused before any read", size: 10, chunk: 0, wantErr: true},
		{name: "a short chunk is refused", size: 10, chunk: 4, delta: -1, wantErr: true, wantCalls: 1},
		{name: "a long chunk is refused", size: 10, chunk: 4, delta: 1, wantErr: true, wantCalls: 1},
		{name: "an index at the cap is read whole across chunks", size: MaxEKCertificate, chunk: 1000, wantCalls: 5},
	}
	index := make([]byte, 2*MaxEKCertificate)
	if _, err := rand.Read(index); err != nil {
		t.Fatal(err)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			got, err := readChunks(tt.size, tt.chunk, func(offset, n uint16) ([]byte, error) {
				calls++
				return index[offset : int(offset)+int(n)+tt.delta], nil
			})
			if calls != tt.wantCalls {
				t.Fatalf("read called %d times, want %d", calls, tt.wantCalls)
			}
			if tt.wantErr {
				if !errors.Is(err, ErrEKCertificate) {
					t.Fatalf("error = %v, want ErrEKCertificate", err)
				}
				return
			}
			if want := index[:tt.size]; err != nil || !bytes.Equal(got, want) {
				t.Fatalf("read = %d bytes, %v; want the %d bytes of the index", len(got), err, tt.size)
			}
		})
	}
}

// The certificate is the outer element of the index and nothing after it, so that no padding reaches a hash or an issuer,
// and an index that does not begin with a whole element holds no certificate.
func TestCertificateOfEndsAtTheOuterElementAndRefusesWhatIsNoElement(t *testing.T) {
	cert := []byte{0x30, 0x03, 1, 2, 3}
	for _, c := range []struct {
		name  string
		index []byte
		want  []byte
	}{
		{"a certificate with padding after it", append(bytes.Clone(cert), 0xFF, 0xFF), cert},
		{"a certificate with nothing after it", cert, cert},
		{"an element cut short", cert[:4], nil},
		{"an element that is not a SEQUENCE", []byte{0x04, 0x01, 0}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := certificateOf(c.index)
			if (c.want == nil) != (err != nil) || !bytes.Equal(got, c.want) || (err != nil && !errors.Is(err, ErrEKCertificate)) {
				t.Fatalf("certificateOf = %x, %v; want %x", got, err, c.want)
			}
		})
	}
}

// Only an absent device is ErrNoTPM. A device that refuses the caller is an error to fix, and reading it as no TPM would
// send enrolment on as a host without one.
func TestOpenErrorIsNoTPMOnlyForAnAbsentDevice(t *testing.T) {
	if err := openError(&fs.PathError{Op: "stat", Path: Device, Err: os.ErrNotExist}); !errors.Is(err, ErrNoTPM) {
		t.Fatalf("an absent device = %v, want ErrNoTPM", err)
	}
	if err := openError(&fs.PathError{Op: "open", Path: Device, Err: fs.ErrPermission}); errors.Is(err, ErrNoTPM) || !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("a refused device = %v, want its own error and not ErrNoTPM", err)
	}
}
