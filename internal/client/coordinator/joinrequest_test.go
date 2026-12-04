package coordinator

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

type headerRecorder struct {
	mu   sync.Mutex
	seen []http.Header
}

func (h *headerRecorder) start(t *testing.T) *svc.Service {
	t.Helper()
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		h.seen = append(h.seen, r.Header.Clone())
		h.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"code":"unauthenticated"}`))
	}))
	ts.EnableHTTP2 = true
	ts.StartTLS()
	t.Cleanup(ts.Close)
	s, err := svc.New(ts.URL, svc.LeafPin(ts.Certificate().Raw).String(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestCreateJoinRequestCarriesTheHandleInItsHeaderAndNoToken(t *testing.T) {
	handle := strings.Repeat("A", 43)
	for _, row := range []struct {
		name   string
		handle string
		sent   bool
	}{
		{"a handle in the challenge grammar", handle, true},
		{"a handle outside the challenge grammar", "not+a/handle", false},
	} {
		t.Run(row.name, func(t *testing.T) {
			rec := &headerRecorder{}
			req := &ownerv1.CreateJoinRequestRequest{Request: &commonv1.Signed{Payload: []byte("{}"), Sig: []byte("sig")}}
			_, err := CreateJoinRequest(t.Context(), rec.start(t), row.handle, req)
			if err == nil {
				t.Fatal("CreateJoinRequest = nil, want the service's refusal or the handle's")
			}
			if sent := len(rec.seen) > 0; sent != row.sent {
				t.Fatalf("sent = %t, want %t", sent, row.sent)
			}
			for _, h := range rec.seen {
				if h.Get(HandleHeader) != handle || h.Get(readauth.Header) != "" || h.Get(readauth.CallHeader) != "" || h.Get(TenantHeader) != "" {
					t.Fatalf("headers = handle %q, read token %t, call token %t, tenant %q", h.Get(HandleHeader), h.Get(readauth.Header) != "", h.Get(readauth.CallHeader) != "", h.Get(TenantHeader))
				}
			}
		})
	}
}
