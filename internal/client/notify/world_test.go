package notify

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/keys/keystest"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/owner/v1/ownerv1connect"
	"github.com/tilism-labs/tilism-access/pkg/proto/wire"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const (
	tenant = "123e4567-e89b-42d3-a456-426614174000"
	// token is the APNs token that every test registers, which no stream may hold.
	token          = "0a1b2c3d4e5f"
	headVersion    = 13
	registerProc   = ownerv1connect.OwnerServiceRegisterNotificationsProcedure
	unregisterProc = ownerv1connect.OwnerServiceUnregisterNotificationsProcedure
)

const epoch int64 = 1_800_000_000

type seen struct {
	proc   string
	header string
	read   string
	body   []byte
	record []byte
}

type fake struct {
	ownerv1connect.UnimplementedOwnerServiceHandler
	recordPath string

	mu       sync.Mutex
	answer   error
	hangUp   atomic.Bool
	badBody  atomic.Bool
	requests []seen
}

func (f *fake) RegisterNotifications(context.Context, *ownerv1.RegisterNotificationsRequest) (*ownerv1.RegisterNotificationsResponse, error) {
	return &ownerv1.RegisterNotificationsResponse{}, f.answered()
}

func (f *fake) UnregisterNotifications(context.Context, *ownerv1.UnregisterNotificationsRequest) (*ownerv1.UnregisterNotificationsResponse, error) {
	return &ownerv1.UnregisterNotificationsResponse{}, f.answered()
}

func (f *fake) answered() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.answer
}

func (f *fake) record(r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(body))
	disk, _ := os.ReadFile(f.recordPath)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, seen{proc: r.URL.Path, header: r.Header.Get(readauth.CallHeader), read: r.Header.Get(readauth.Header), body: body, record: disk})
}

func (f *fake) seen() []seen {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]seen(nil), f.requests...)
}

type world struct {
	t       *testing.T
	notify  Notifier
	paths   localstate.Paths
	fake    *fake
	out     *bytes.Buffer
	errOut  *bytes.Buffer
	readPub ssh.PublicKey
	ctx     context.Context
	asked   []string
	now     time.Time
}

func newWorld(t *testing.T, app bool, change func(*keys.State)) *world {
	t.Helper()
	dir := t.TempDir()
	getenv := func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return dir
		}
		return ""
	}
	w := &world{t: t, out: &bytes.Buffer{}, errOut: &bytes.Buffer{}, ctx: t.Context(), now: time.Unix(epoch, 0)}
	w.fake = &fake{}
	server := wire.NewServer()
	ownerv1connect.RegisterOwnerServiceHandler(server.Connect(), w.fake)
	next, err := wire.Handler(server)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w.fake.record(r)
		if w.fake.hangUp.Load() {
			panic(http.ErrAbortHandler)
		}
		if w.fake.badBody.Load() {
			rw.Header().Set("Content-Type", "application/json")
			_, _ = rw.Write([]byte(`{"unknown_field":1}`))
			return
		}
		next.ServeHTTP(rw, r)
	}))
	t.Cleanup(ts.Close)
	service, err := svc.New(ts.URL, svc.LeafPin(ts.Certificate().Raw).String(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	admin := keys.New(getenv)
	admin.Out, admin.Err, admin.In = w.out, w.errOut, strings.NewReader("")
	admin.Now = func() time.Time { return w.now }
	if w.paths, err = localstate.Resolve(getenv, "", ""); err != nil {
		t.Fatal(err)
	}
	w.fake.recordPath = filepath.Join(w.paths.Owner, localstate.NotificationsFile)
	state := keys.State{
		Keys: []keys.Key{{Label: "phone", Pub: keyLine(signertest.PublicKey()), Storage: signer.StorageSE, Kind: signer.StorageSE,
			Signer: signer.Config{Kind: signer.KindExec, Cmd: []string{"--key", "admin"}, Pub: signertest.Pub()}}},
		Tenant: tenant, CoordinatorURL: service.URL(), CoordinatorPin: service.Pin().String(),
		Published: true, Head: &keys.Head{Version: headVersion, Hash: "sha256:" + strings.Repeat("ab", 32), Threshold: 1},
	}
	if app {
		w.readPub = signertest.OtherPublicKey()
		state.ReadKey, state.ReadKeyStore = keyLine(w.readPub), "app"
		w.ctx = signer.WithCallbacks(t.Context(), w.callback, nil)
	} else {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if w.readPub, err = ssh.NewPublicKey(pub); err != nil {
			t.Fatal(err)
		}
		state.ReadKey, state.ReadKeyStore = keyLine(w.readPub), keystest.PlaceReadKey(t, &admin, w.paths.Owner, priv)
	}
	if change != nil {
		change(&state)
	}
	if err := keys.Save(w.paths.Owner, state); err != nil {
		t.Fatal(err)
	}
	w.notify = Notifier{Admin: admin, JSON: true}
	return w
}

func (w *world) callback(argv []string, stdin []byte) ([]byte, []byte, int, error) {
	if len(argv) < 3 || argv[0] != "--key" {
		w.t.Errorf("the app was asked %q, which names no key", argv)
		return nil, nil, 2, nil
	}
	w.asked = append(w.asked, argv[1]+" "+argv[2])
	serve := signertest.Serve
	if argv[1] == "read" {
		serve = signertest.ServeOther
	}
	var out, errOut bytes.Buffer
	status := serve(argv[2:], bytes.NewReader(stdin), &out, &errOut)
	return out.Bytes(), errOut.Bytes(), status, nil
}

func (w *world) answer(code connect.Code) {
	w.fake.mu.Lock()
	defer w.fake.mu.Unlock()
	w.fake.answer = nil
	if code != 0 {
		w.fake.answer = connect.NewError(code, "no")
	}
}

func (w *world) register(environment string) error {
	w.t.Helper()
	r, err := ParseRegistration(token, environment)
	if err != nil {
		w.t.Fatal(err)
	}
	return w.notify.Register(w.ctx, r)
}

func (w *world) unregister() error { return w.notify.Unregister(w.ctx) }

func (w *world) writeRecord(raw string) {
	w.t.Helper()
	if err := localstate.WriteFile(w.fake.recordPath, []byte(raw)); err != nil {
		w.t.Fatal(err)
	}
}

func keyLine(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }
