package tpmkey

import (
	"fmt"
	"io"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

func TestRefusedIsOnlyAFormatOneOrZeroCodeThatIsNotFailureOrAWarning(t *testing.T) {
	for _, c := range []struct {
		name string
		err  error
		want bool
	}{
		{"TPM_RC_INTEGRITY after a clear", tpm2.TPMRCIntegrity, true},
		{"TPM_RC_BINDING for a blob of another chip", tpm2.TPMRCBinding, true},
		{"a code that execute wrapped", fmt.Errorf("cleanup: %w", tpm2.TPMRCIntegrity), true},
		{"a format-0 error, TPM_RC_PRIVATE", tpm2.TPMRCPrivate, true},
		{"TPM_RC_FAILURE", tpm2.TPMRCFailure, false},
		{"a warning, TPM_RC_OBJECT_MEMORY", tpm2.TPMRCObjectMemory, false},
		{"a warning, TPM_RC_RETRY", tpm2.TPMRCRetry, false},
		{"a transport error", fmt.Errorf("send: %w", io.ErrUnexpectedEOF), false},
		{"no error", nil, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := refused(c.err); got != c.want {
				t.Fatalf("refused(%v) = %v, want %v", c.err, got, c.want)
			}
		})
	}
}
