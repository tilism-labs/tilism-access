package tpmkey

import (
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

const (
	rcP          = 0x040
	rcS          = 0x800
	rcIndexShift = 8
)

func onParameter(t *testing.T, code tpm2.TPMRC, n uint8) tpm2.TPMRC {
	t.Helper()
	return decodedAs(t, code|rcP|tpm2.TPMRC(n)<<rcIndexShift, code, n, tpm2.TPMFmt1Error.Parameter)
}

func onSession(t *testing.T, code tpm2.TPMRC, n uint8) tpm2.TPMRC {
	t.Helper()
	return decodedAs(t, code|rcS|tpm2.TPMRC(n)<<rcIndexShift, code, n, tpm2.TPMFmt1Error.Session)
}

func decodedAs(t *testing.T, rc, code tpm2.TPMRC, n uint8, subject func(tpm2.TPMFmt1Error) (bool, int)) tpm2.TPMRC {
	t.Helper()
	var fmt1 tpm2.TPMFmt1Error
	if !errors.As(rc, &fmt1) || !errors.Is(rc, code) {
		t.Fatalf("go-tpm does not read %#x as the format-1 code %v", uint32(rc), code)
	}
	if ok, got := subject(fmt1); !ok || got != int(n) {
		t.Fatalf("go-tpm reads %#x as about number %d (%v), want %d", uint32(rc), got, ok, n)
	}
	return rc
}

func TestRefusedIsOnlyACodeAboutTheBlobAndEveryOtherCodeIsTransient(t *testing.T) {
	for _, c := range []struct {
		name string
		err  error
		want bool
	}{
		{"TPM_RC_INTEGRITY on inPrivate after a clear", onParameter(t, tpm2.TPMRCIntegrity, loadParamInPrivate), true},
		{"TPM_RC_BINDING for halves that are not 1 key", tpm2.TPMRCBinding, true},
		{"TPM_RC_SENSITIVE after a parent seed change", tpm2.TPMRCSensitive, true},
		{"a parameter code on inPrivate, TPM_RC_SIZE", onParameter(t, tpm2.TPMRCSize, loadParamInPrivate), true},
		{"a parameter code on inPublic, TPM_RC_ATTRIBUTES", onParameter(t, tpm2.TPMRCAttributes, loadParamInPublic), true},
		{"a blob code that execute wrapped", fmt.Errorf("cleanup: %w", tpm2.TPMRCIntegrity), true},
		{"TPM_RC_INITIALIZE", tpm2.TPMRCInitialize, false},
		{"TPM_RC_UPGRADE", tpm2.TPMRCUpgrade, false},
		{"TPM_RC_REBOOT", tpm2.TPMRCReboot, false},
		{"TPM_RC_NEEDS_TEST", tpm2.TPMRCNeedsTest, false},
		{"TPM_RC_FAILURE", tpm2.TPMRCFailure, false},
		{"TPM_RC_AUTH_FAIL on the parent's session", onSession(t, tpm2.TPMRCAuthFail, 1), false},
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
