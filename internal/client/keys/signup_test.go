package keys

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/owner/v1/ownerv1connect"
	protowire "github.com/tilism-labs/tilism-access/pkg/proto/wire"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const (
	signUpConsole = "https://console.example.com"
	signUpTenant  = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77"
)

type signUpFake struct {
	service *svc.Service
	answer  func(n int, req *ownerv1.SignUpRequest) (*ownerv1.SignUpResponse, error)
	drop    func(n int) bool
	offer   func() (*ownerv1.GetSignUpResponse, error)

	mu      sync.Mutex
	reqs    []*ownerv1.SignUpRequest
	headers []http.Header
	signUps int
}

type signUpHandler struct {
	ownerv1connect.UnimplementedOwnerServiceHandler
	f *signUpFake
}

func (h signUpHandler) GetSignUp(context.Context, *ownerv1.GetSignUpRequest) (*ownerv1.GetSignUpResponse, error) {
	return h.f.offer()
}

func (h signUpHandler) SignUp(_ context.Context, req *ownerv1.SignUpRequest) (*ownerv1.SignUpResponse, error) {
	h.f.mu.Lock()
	h.f.reqs = append(h.f.reqs, req)
	n := len(h.f.reqs)
	h.f.mu.Unlock()
	return h.f.answer(n, req)
}

func offering(offer ownerv1.SignUpOffer) func() (*ownerv1.GetSignUpResponse, error) {
	return func() (*ownerv1.GetSignUpResponse, error) { return &ownerv1.GetSignUpResponse{Offer: offer}, nil }
}

func noOffer() (*ownerv1.GetSignUpResponse, error) {
	return nil, connect.NewError(connect.CodeUnimplemented, "no GetSignUp here")
}

func newSignUpFake(t *testing.T, answer func(n int, req *ownerv1.SignUpRequest) (*ownerv1.SignUpResponse, error)) *signUpFake {
	t.Helper()
	f := &signUpFake{answer: answer, drop: func(int) bool { return false }, offer: offering(ownerv1.SignUpOffer_SIGN_UP_OFFER_SIGN_IN)}
	server := protowire.NewServer()
	ownerv1connect.RegisterOwnerServiceHandler(server.Connect(), signUpHandler{f: f})
	next, err := protowire.Handler(server)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.headers = append(f.headers, r.Header.Clone())
		isSignUp := strings.HasSuffix(r.URL.Path, "/SignUp")
		if isSignUp {
			f.signUps++
		}
		n := f.signUps
		f.mu.Unlock()
		if isSignUp && f.drop(n) {
			next.ServeHTTP(httptest.NewRecorder(), r)
			if conn, _, err := http.NewResponseController(w).Hijack(); err == nil {
				_ = conn.Close()
			}
			return
		}
		next.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	if f.service, err = svc.New(ts.URL, svc.LeafPin(ts.Certificate().Raw).String(), "", ""); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *signUpFake) seen() ([]*ownerv1.SignUpRequest, []http.Header) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.reqs), slices.Clone(f.headers)
}

var handoffPage = regexp.MustCompile(`^` + regexp.QuoteMeta(signUpConsole) + `/signin/app\?client=cli&purpose=signup&code_challenge=[A-Za-z0-9_-]{43}&port=([0-9]+)&state=([A-Za-z0-9_-]{43})$`)

type browser struct {
	t        *testing.T
	provider string
	identity string

	mu     sync.Mutex
	opens  int
	codes  []string
	states []string
	pages  []string
	wg     sync.WaitGroup
}

func (b *browser) open(_ context.Context, u string) error {
	m := handoffPage.FindStringSubmatch(u)
	if m == nil {
		b.t.Errorf("opened %q, which is not the hand-off page of a sign-up", u)
		return errors.New("not the hand-off page")
	}
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	code := base64.RawURLEncoding.EncodeToString(raw)
	q := url.Values{"code": {code}, "provider": {b.provider}, "state": {m[2]}}
	if b.identity != "" {
		q.Set("identity", b.identity)
	}
	b.mu.Lock()
	b.opens++
	b.codes = append(b.codes, code)
	b.states = append(b.states, m[2])
	b.mu.Unlock()
	port, _ := strconv.Atoi(m[1])
	b.wg.Go(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(port)+"/callback?"+q.Encode(), nil)
		if err != nil {
			return
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			return
		}
		defer func() { _ = res.Body.Close() }()
		page, _ := io.ReadAll(res.Body)
		b.mu.Lock()
		b.pages = append(b.pages, string(page))
		b.mu.Unlock()
	})
	return nil
}

func (w *world) signUp(t *testing.T, f *signUpFake, b *browser) error {
	t.Helper()
	m := machine.New(w.admin.Getenv)
	m.Out, m.SignUpNet = w.out, coordinator.SignUpNet(b.open)
	m.Setups[machine.Owner] = w.admin.OwnerSetup
	err := m.Init(t.Context(), []string{"owner", "--service", f.service.URL(), "--pin", f.service.Pin().String(), "--console", signUpConsole})
	b.wg.Wait()
	return err
}

func tenantOf(t *testing.T) func(int, *ownerv1.SignUpRequest) (*ownerv1.SignUpResponse, error) {
	return func(_ int, req *ownerv1.SignUpRequest) (*ownerv1.SignUpResponse, error) {
		if err := req.Validate(); err != nil {
			t.Errorf("the sign-up request is refused: %v", err)
		}
		return &ownerv1.SignUpResponse{Tenant: signUpTenant}, nil
	}
}

func TestInitOwnerSignsUpInTheBrowserAndRecordsTheAccountItMade(t *testing.T) {
	created := time.Date(2026, 11, 1, 9, 30, 0, 0, time.UTC)
	tests := []struct {
		name     string
		answers  string
		keys     func(*world) []Key
		prepare  func(t *testing.T, w *world, service *svc.Service)
		identity string
		answer   func(t *testing.T) func(int, *ownerv1.SignUpRequest) (*ownerv1.SignUpResponse, error)
		drop     func(n int) bool
		offer    func() (*ownerv1.GetSignUpResponse, error)

		wantErr    error
		wantText   string
		wantOpens  int
		wantTenant bool
		wantMode   machine.State
	}{
		{name: "a security key signs up and the account is recorded", answers: "y", identity: "a@example.com", answer: tenantOf,
			wantText: "Your coordination service says that you signed in as a@example.com at Google.", wantOpens: 1, wantTenant: true, wantMode: machine.Done},
		{name: "a key file signs up and the provider alone is shown with no identity", answers: "y", keys: func(w *world) []Key {
			return append([]Key{softKeyOf(w)}, recoveryKeysOf(w)...)
		}, prepare: func(t *testing.T, w *world, _ *svc.Service) {
			handle, err := handleFile(false)
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, softKeyOf(w).Signer.Path, string(handle))
		}, answer: tenantOf, wantText: "Your coordination service says that you signed in with Google.", wantOpens: 1, wantTenant: true, wantMode: machine.Done},
		{name: "the owner's no makes nothing", answers: "n", keys: func(*world) []Key { return nil }, answer: tenantOf, wantErr: errSignUpNotConfirmed},
		{name: "a device of another service is refused before the browser", answers: "y", prepare: func(t *testing.T, w *world, _ *svc.Service) {
			w.setState(t, func(s *State) {
				s.Tenant, s.CoordinatorURL, s.CoordinatorPin = signUpTenant, "https://other.example.com", "sha256:"+strings.Repeat("00", 32)
			})
		}, answer: tenantOf, wantErr: errAccountSet, wantTenant: true, wantMode: machine.Started},
		{name: "a published device of this service is refused before the browser", answers: "y", prepare: func(t *testing.T, w *world, service *svc.Service) {
			w.setState(t, func(s *State) {
				s.Tenant, s.CoordinatorURL, s.CoordinatorPin, s.ConsoleURL = signUpTenant, service.URL(), service.Pin().String(), signUpConsole
				// The head is this device's own first publish, because any other is a recovery that stopped part way,
				// which OwnerSetup refuses first.
				s.Published, s.Head = true, &Head{Version: 1, Hash: "sha256:00", Threshold: 1}
			})
		}, answer: tenantOf, wantErr: errAccountSet, wantTenant: true, wantMode: machine.Started},
		{name: "a device of this service with another console is refused before the browser", answers: "y", prepare: func(t *testing.T, w *world, service *svc.Service) {
			w.setState(t, func(s *State) {
				s.Tenant, s.CoordinatorURL, s.CoordinatorPin, s.ConsoleURL = signUpTenant, service.URL(), service.Pin().String(), "https://other-console.example.com"
			})
		}, answer: tenantOf, wantErr: errConsoleSet, wantTenant: true, wantMode: machine.Started},
		{name: "a lost answer signs in again, never resends, and records the tenant once", answers: "y\ny", answer: tenantOf,
			drop: func(n int) bool { return n == 1 }, wantOpens: 2, wantTenant: true, wantMode: machine.Done},
		{name: "every answer lost stops after the last sign-in that a run starts", answers: "y\ny\ny\ny", answer: tenantOf,
			drop: func(int) bool { return true }, wantErr: errSignUpTries, wantOpens: maxSignIns, wantMode: machine.Started},
		{name: "a creation time records nothing", answers: "y", answer: func(*testing.T) func(int, *ownerv1.SignUpRequest) (*ownerv1.SignUpResponse, error) {
			return func(int, *ownerv1.SignUpRequest) (*ownerv1.SignUpResponse, error) {
				return &ownerv1.SignUpResponse{ExistingCreatedAt: uint64(created.Unix())}, nil //nolint:gosec // G115: a time in 2026
			}
		}, wantText: created.Local().Format("2 January 2006 at 15:04 MST") + ". If you didn't make that account, your sign-in with that account is compromised",
			wantOpens: 1, wantMode: machine.Started},
		{name: "a self-hosted coordination service gets the operator's flags", answers: "y", answer: func(*testing.T) func(int, *ownerv1.SignUpRequest) (*ownerv1.SignUpResponse, error) {
			return func(int, *ownerv1.SignUpRequest) (*ownerv1.SignUpResponse, error) {
				return nil, connect.NewError(connect.CodeUnimplemented, "no sign-up here")
			}
		}, wantErr: machine.ErrSetupWaiting, wantText: "--anchor-recovery-key", wantOpens: 1, wantMode: machine.Started},
		{name: "an operator's offer gives the operator's flags before the browser opens", answers: "y", answer: tenantOf, offer: offering(ownerv1.SignUpOffer_SIGN_UP_OFFER_OPERATOR),
			wantErr: machine.ErrSetupWaiting, wantText: "makes accounts through its operator", wantMode: machine.Started},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := newWorld(t, tt.answers, presence)
			keys := w.withSetupKeys
			if tt.keys != nil {
				keys = func(t *testing.T) []Key {
					k := tt.keys(w)
					if k != nil {
						w.withUnchecked(t, k)
					}
					return k
				}
			}
			made := keys(t)
			f := newSignUpFake(t, tt.answer(t))
			if tt.prepare != nil {
				tt.prepare(t, w, f.service)
			}
			if tt.drop != nil {
				f.drop = tt.drop
			}
			if tt.offer != nil {
				f.offer = tt.offer
			}
			b := &browser{t: t, provider: "google", identity: tt.identity}
			err := w.signUp(t, f, b)
			text := w.out.String() + w.prompt.String()
			if err != nil {
				text += err.Error()
			}
			switch {
			case tt.wantErr != nil && !errors.Is(err, tt.wantErr):
				t.Fatalf("init owner --service = %v, want %v", err, tt.wantErr)
			case tt.wantErr == nil && (err != nil) != (tt.wantMode != machine.Done):
				t.Fatalf("init owner --service = %v, want an error exactly when the setup is not done", err)
			case tt.wantErr == nil && tt.wantText != "" && err != nil && !strings.Contains(err.Error(), tt.wantText):
				t.Fatalf("init owner --service = %v, want it to say %q", err, tt.wantText)
			case !strings.Contains(text, tt.wantText):
				t.Errorf("the run said %q, want %q in it", text, tt.wantText)
			}
			if b.opens != tt.wantOpens {
				t.Errorf("the browser opened %d times, want %d", b.opens, tt.wantOpens)
			}
			reqs, headers := f.seen()
			for i, h := range headers {
				if h.Get(readauth.CallHeader) != "" || h.Get(readauth.Header) != "" || h.Get(coordinator.TenantHeader) != "" {
					t.Errorf("sign-up %d carried a token or a tenant: %v", i, h)
				}
			}
			for i, req := range reqs {
				if !slices.Contains(b.codes, req.GetCode()) || slices.Index(b.codes, req.GetCode()) != i {
					t.Errorf("sign-up %d carried a code that is not that sign-in's, so a request was sent again", i)
				}
			}
			if len(reqs) != tt.wantOpens {
				t.Errorf("the service saw %d sign-ups, want 1 for each of the %d sign-ins", len(reqs), tt.wantOpens)
			}
			for _, secret := range signUpSecretsOf(b, reqs) {
				if strings.Contains(text, secret) {
					t.Error("the run's output holds a code, a state, a verifier or a signature")
				}
			}
			if errors.Is(tt.wantErr, errSignUpNotConfirmed) {
				if _, err := os.Stat(filepath.Join(w.paths.Owner, localstate.StateFile)); !errors.Is(err, fs.ErrNotExist) || len(w.keygens) != 0 || modeOf(t, w) != "" {
					t.Errorf("a no wrote state or the mode, or made %d keys", len(w.keygens))
				}
				return
			}
			if i, j := strings.Index(w.prompt.String(), "Your coordination service says"), strings.Index(w.prompt.String(), "Signing your new account."); tt.wantMode == machine.Done && (i < 0 || j < i) {
				t.Errorf("the identity line is at %d and the touch's line at %d, want the identity first", i, j)
			}
			s := w.ownerState(t)
			if (s.Tenant != "") != tt.wantTenant || len(s.Keys) != len(made) {
				t.Errorf("tenant %q and %d keys, want a tenant %v and the %d keys kept", s.Tenant, len(s.Keys), tt.wantTenant, len(made))
			}
			if tt.wantMode == machine.Done && (!s.NewAccount || s.ConsoleURL != signUpConsole) {
				t.Errorf("the account is recorded with NewAccount %v and console %q, want the console that the owner confirmed", s.NewAccount, s.ConsoleURL)
			}
			if got := modeOf(t, w); got != tt.wantMode {
				t.Errorf("the owner mode is %q, want %q", got, tt.wantMode)
			}
		})
	}
}

func TestASignUpThatStoppedAfterItsRecordIsFinishedWithNoSecondSignUp(t *testing.T) {
	w := newWorld(t, "y\ny", presence)
	w.withSetupKeys(t)
	f := newSignUpFake(t, tenantOf(t))
	b := &browser{t: t, provider: "google"}
	if err := w.signUp(t, f, b); err != nil {
		t.Fatal(err)
	}
	if err := machine.SetState(w.paths.Mode, machine.Owner, machine.Started); err != nil {
		t.Fatal(err)
	}
	if err := w.signUp(t, f, b); err != nil {
		t.Fatal(err)
	}
	if reqs, _ := f.seen(); b.opens != 1 || len(reqs) != 1 || modeOf(t, w) != machine.Done {
		t.Errorf("%d opens and %d sign-ups, mode %q; want the 1 of the first run and done", b.opens, len(reqs), modeOf(t, w))
	}
}

// TestEveryAnchorKeyIsMadeBeforeTheBrowserOpens starts from a setup that stopped after its first recovery key, so only the
// order of the steps keeps the browser shut when the 2nd recovery key fails.
func TestEveryAnchorKeyIsMadeBeforeTheBrowserOpens(t *testing.T) {
	w := newWorld(t, "y"+pressEnter, presence)
	w.withUnchecked(t, []Key{skKey(w), recoveryKeyOf(w)})
	w.admin.Keygen = func(context.Context, string, string, string, string) error { return errors.New("the key was not made") }
	b := &browser{t: t, provider: "google"}
	if err := w.signUp(t, newSignUpFake(t, tenantOf(t)), b); err == nil || b.opens != 0 {
		t.Errorf("init owner --service = %v with %d opens, want an error and no browser", err, b.opens)
	}
}

func signUpSecretsOf(b *browser, reqs []*ownerv1.SignUpRequest) []string {
	out := append(slices.Clone(b.codes), b.states...)
	for _, r := range reqs {
		out = append(out, r.GetCodeVerifier())
		for _, sig := range r.GetSigs() {
			out = append(out, base64.StdEncoding.EncodeToString(sig))
		}
	}
	return out
}

func modeOf(t *testing.T, w *world) machine.State {
	t.Helper()
	stored, err := machine.Read(w.paths.Mode)
	if err != nil {
		t.Fatal(err)
	}
	return stored[machine.Owner]
}

func TestSignUpAnchorKeepsRecoveryKeysOutOfTheAdminKeys(t *testing.T) {
	w := newWorld(t, "", presence)
	keys := w.withSetupKeys(t)
	got, err := signUpAnchor(w.ownerState(t))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.admin, []string{keys[0].Pub}) || !slices.Equal(got.recovery, []string{keys[1].Pub, keys[2].Pub}) || got.threshold != 1 {
		t.Errorf("anchor %+v, want the device key alone among the admin keys and the 2 recovery keys", got)
	}
	w.withUnchecked(t, keys[:1])
	if _, err := signUpAnchor(w.ownerState(t)); !errors.Is(err, errAnchorNoRecoveryKey) {
		t.Errorf("a state with no recovery key: %v, want errAnchorNoRecoveryKey", err)
	}
}

func TestSignUpOfferEndReadsOnlyTheTwoOffers(t *testing.T) {
	tests := []struct {
		name string
		resp *ownerv1.GetSignUpResponse
		err  error
		want error
	}{
		{"a sign-in", &ownerv1.GetSignUpResponse{Offer: ownerv1.SignUpOffer_SIGN_UP_OFFER_SIGN_IN}, nil, nil},
		{"the operator", &ownerv1.GetSignUpResponse{Offer: ownerv1.SignUpOffer_SIGN_UP_OFFER_OPERATOR}, nil, errSignUpOperator},
		{"an unspecified offer", &ownerv1.GetSignUpResponse{}, nil, errSignUpNoOffer},
		{"an offer that no value names", &ownerv1.GetSignUpResponse{Offer: 99}, nil, errSignUpNoOffer},
		{"an error", nil, errors.New("x"), errSignUpNoOffer},
	}
	for _, tt := range tests {
		if got := signUpOfferEnd(tt.resp, tt.err); !errors.Is(got, tt.want) || (tt.want == nil && got != nil) {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestSignUpOutcomeMapsEachAnswer(t *testing.T) {
	tests := []struct {
		name    string
		resp    *ownerv1.SignUpResponse
		failure machine.SignUpFailure
		age     time.Duration
		want    signUpEnd
		stop    error
	}{
		{"a tenant", &ownerv1.SignUpResponse{Tenant: signUpTenant}, machine.SignUpAnswered, 0, signUpRecord, nil},
		{"a tenant that is no tenant", &ownerv1.SignUpResponse{Tenant: "ABC"}, machine.SignUpAnswered, 0, signUpStop, errSignUpBadAnswer},
		{"a transport failure", nil, machine.SignUpTransport, 0, signUpAgain, errSignUpAnswerLost},
		{"unauthenticated", nil, machine.SignUpUnauthenticated, 0, signUpAgain, errSignUpStartAgain},
		{"resource_exhausted 61 s after the code", nil, machine.SignUpExhausted, 61 * time.Second, signUpAgain, errSignUpStartAgain},
		{"resource_exhausted 60 s after the code", nil, machine.SignUpExhausted, codeLife, signUpStop, errSignUpLimited},
		{"unavailable", nil, machine.SignUpUnavailable, 0, signUpStop, errSignUpUnavailable},
		{"invalid_argument", nil, machine.SignUpInvalid, 0, signUpStop, errSignUpAnchorRefused},
		{"unimplemented", nil, machine.SignUpUnimplemented, 0, signUpOperator, errSignUpOperator},
	}
	for _, tt := range tests {
		got := signUpOutcome(tt.resp, tt.failure, errors.New("x"), tt.age)
		if got.end != tt.want || (tt.stop != nil && !errors.Is(got.err, tt.stop)) {
			t.Errorf("%s: %+v, want end %d and %v", tt.name, got, tt.want, tt.stop)
		}
	}
}
