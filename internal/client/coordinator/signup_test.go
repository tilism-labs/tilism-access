package coordinator

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tilism-access/internal/client/machine"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

func TestASignUpFailureThatTheServiceDidNotSendIsATransportFailure(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want machine.SignUpFailure
	}{
		{"a reset that this client reads as unavailable", connect.NewError(connect.CodeUnavailable, "reset"), machine.SignUpTransport},
		{"a timeout of this client's", connect.NewError(connect.CodeDeadlineExceeded, "timeout"), machine.SignUpTransport},
		{"the service's unavailable", connect.NewError(connect.CodeUnavailable, "busy").WithRemote(), machine.SignUpUnavailable},
		{"the service's permission_denied", connect.NewError(connect.CodePermissionDenied, "no").WithRemote(), machine.SignUpRefused},
	}
	for _, tt := range tests {
		if got := signUpFailure(tt.err); got != tt.want {
			t.Errorf("%s: %d, want %d", tt.name, got, tt.want)
		}
	}
}

func TestASignUpSendsNoTokenAndNoTenant(t *testing.T) {
	got := make(chan http.Header, 1)
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.Header.Clone()
		http.Error(w, "seen", http.StatusServiceUnavailable)
	}))
	ts.EnableHTTP2 = true
	ts.StartTLS()
	t.Cleanup(ts.Close)
	s, err := svc.New(ts.URL, svc.LeafPin(ts.Certificate().Raw).String(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SignUp(t.Context(), s, &ownerv1.SignUpRequest{}); err == nil {
		t.Fatal("SignUp to a service that answers 503 succeeded")
	}
	var h http.Header
	select {
	case h = <-got:
	default:
		t.Fatal("the sign-up never reached the service")
	}
	for _, name := range []string{TenantHeader, readauth.CallHeader, readauth.Header} {
		if v := h.Values(name); len(v) != 0 {
			t.Errorf("the sign-up carried %s", name)
		}
	}
}

func TestAClientThatMustCarryATokenIsRefusedWithNoWayToSignIt(t *testing.T) {
	s, err := svc.New("https://coordinator.example.com:8443", svc.LeafPin([]byte("a leaf")).String(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewClient(s, "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", readauth.CallHeader, nil); err == nil {
		t.Error("NewClient with a nil sign made a client")
	}
}
