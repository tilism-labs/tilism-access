package coordinator

import (
	"testing"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tilism-access/internal/client/machine"
)

func TestASignUpFailureThatTheServiceDidNotSendIsATransportFailure(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want machine.SignUpFailure
	}{
		{"a reset that this client reads as unavailable", connect.NewError(connect.CodeUnavailable, "reset"), machine.SignUpTransport},
		{"the service's unavailable", connect.NewError(connect.CodeUnavailable, "busy").WithRemote(), machine.SignUpUnavailable},
		{"the service's permission_denied", connect.NewError(connect.CodePermissionDenied, "no").WithRemote(), machine.SignUpRefused},
	}
	for _, tt := range tests {
		if got := signUpFailure(tt.err); got != tt.want {
			t.Errorf("%s: %d, want %d", tt.name, got, tt.want)
		}
	}
}
