package coordinator

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const removedTestTenant = "11111111-2222-4333-8444-555555555555"

func removedTestSign(_, _ string, _ []byte) (string, error) { return "a read token", nil }

func startAnswering(t *testing.T, status int, contentType, body string) *svc.Service {
	t.Helper()
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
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

func TestRemovedIsOnlyAnErrorBodyWhoseOwnCodeIsPermissionDeniedAndNamesRemoved(t *testing.T) {
	const removal = `{"code":"permission_denied","message":"Removed"}`
	tests := []struct {
		name        string
		status      int
		contentType string
		body        string
		removed     bool
	}{
		{"the service's permission_denied that names Removed", http.StatusForbidden, "application/json", `{"code":"permission_denied","message":"Removed: the head holds no such key"}`, true},
		{"a permission_denied that names another reason", http.StatusForbidden, "application/json", `{"code":"permission_denied","message":"Cap"}`, false},
		{"an unauthenticated whose message says Removed", http.StatusUnauthorized, "application/json", `{"code":"unauthenticated","message":"Removed"}`, false},
		{"a gateway's JSON 403 with no code", http.StatusForbidden, "application/json", `{"message":"Removed"}`, false},
		{"a gateway's JSON 403 with a code that is not a Connect code", http.StatusForbidden, "application/json", `{"code":"403","message":"Removed"}`, false},
		{"a gateway's 403 page", http.StatusForbidden, "text/plain", "Removed", false},
		// The cut of this body at the cap is a removal, and the whole body is too, so only the cap refuses it.
		{"a removal followed by more than the cap in whitespace", http.StatusForbidden, "application/json", removal + strings.Repeat(" ", maxErrorBody), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ListRequests(t.Context(), startAnswering(t, tc.status, tc.contentType, tc.body), removedTestTenant, removedTestSign, nil)
			if err == nil || Removed(err) != tc.removed {
				t.Errorf("ListRequests = %v, which Removed reports as %t, want an error that it reports as %t", err, Removed(err), tc.removed)
			}
		})
	}
}

func TestRemovedWitnessLeavesAnErrorBodyOverTheCapWhole(t *testing.T) {
	body := `{"code":"failed_precondition","message":"` + strings.Repeat("a", maxErrorBody) + `"}`
	_, err := ListRequests(t.Context(), startAnswering(t, http.StatusBadRequest, "application/json", body), removedTestTenant, removedTestSign, nil)
	if got := connect.CodeOf(err); got != connect.CodeFailedPrecondition {
		t.Errorf("ListRequests code = %v (%v), want %v, the body's own", got, err, connect.CodeFailedPrecondition)
	}
}

func TestRemovedOnlyFromAnOwnerServiceAnswer(t *testing.T) {
	s := startAnswering(t, http.StatusForbidden, "application/json", `{"code":"permission_denied","message":"Removed"}`)
	if _, err := GetInvite(t.Context(), s, removedTestTenant, removedTestSign); err == nil || Removed(err) {
		t.Errorf("GetInvite = %v, which Removed reports as %t, want an error that is no removal", err, Removed(err))
	}
	if _, err := ListRequests(t.Context(), s, removedTestTenant, removedTestSign, nil); !Removed(err) {
		t.Errorf("ListRequests = %v, want a removal from the same answer", err)
	}
}

type closeCounter struct {
	io.Reader
	closes int
}

func (c *closeCounter) Close() error { c.closes++; return nil }

func TestRemovedWitnessKeepsTheBodyWholeAndClosesItOnce(t *testing.T) {
	errStalled := errors.New("the body stalled")
	tests := []struct {
		name    string
		body    io.Reader
		want    string
		wantErr error
	}{
		{"a body within the cap", strings.NewReader("short"), "short", nil},
		{"a body over the cap", strings.NewReader(strings.Repeat("a", 3*maxErrorBody)), strings.Repeat("a", 3*maxErrorBody), nil},
		{"a body whose read fails", io.MultiReader(strings.NewReader("{"), failingReader{errStalled}), "{", errStalled},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			orig := &closeCounter{Reader: tc.body}
			resp := &http.Response{StatusCode: http.StatusForbidden, Body: orig}
			var w errorWitness
			w.watch(resp)
			got, err := io.ReadAll(resp.Body)
			if string(got) != tc.want || !errors.Is(err, tc.wantErr) {
				t.Errorf("read %d bytes with error %v, want %d bytes with error %v", len(got), err, len(tc.want), tc.wantErr)
			}
			_ = resp.Body.Close()
			if orig.closes != 1 {
				t.Errorf("original body closed %d times, want 1", orig.closes)
			}
		})
	}
}

func TestNotKnownIsOnlyAnErrorBodyWhoseOwnCodeIsUnauthenticated(t *testing.T) {
	tests := []struct {
		name        string
		contentType string
		body        string
		notKnown    bool
	}{
		{"the service's unauthenticated", "application/json", `{"code":"unauthenticated","message":"unknown tenant"}`, true},
		{"a proxy's 401 page", "text/plain", "401 Unauthorized", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ListRequests(t.Context(), startAnswering(t, http.StatusUnauthorized, tc.contentType, tc.body), removedTestTenant, removedTestSign, nil)
			if !Unauthenticated(err) || NotKnown(err) != tc.notKnown {
				t.Errorf("ListRequests = %v, which NotKnown reports as %t, want an unauthenticated that it reports as %t", err, NotKnown(err), tc.notKnown)
			}
		})
	}
}
