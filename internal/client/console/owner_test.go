package console

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

func TestTheTokenParsesAsTheCoordinatorReadsItAndVerifiesUnderTheAdminKey(t *testing.T) {
	admin, other := newSigner(t), newSigner(t)
	acct := keys.Account{Tenant: tenant, URL: coordinator, Pin: svc.LeafPin([]byte("leaf")).String()}
	head := policydoc.Doc{Tenant: tenant, AdminKeys: policydoc.NewList(policydoc.AdminKey{Key: keyLine(admin.PublicKey()), Label: "mac", Kind: signer.StorageSoftware})}
	now := time.Unix(1_800_000_000, 0)
	tests := []struct {
		name    string
		key     ssh.Signer
		chal    string
		wantErr error
	}{
		{"the admin key signs the token", admin, chal, nil},
		{"a key that is not an admin key of the head signs nothing", other, chal, errNotAdminKey},
		{"a challenge outside its grammar signs nothing", admin, badChal, readauth.ErrMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &countingSigner{Signer: tt.key}
			in := TokenInput{Head: head, Account: acct, Chal: tt.chal, Site: site, Path: "/servers"}
			token, err := signToken(gate.New(s), in, now)
			if !errors.Is(err, tt.wantErr) || (err == nil) != (tt.wantErr == nil) {
				t.Fatalf("signToken = %v, want %v", err, tt.wantErr)
			}
			if err != nil {
				if s.signs != 0 {
					t.Errorf("signed %d times for a token that was refused", s.signs)
				}
				return
			}
			parsed, err := readauth.ParseConsole(token)
			if err != nil {
				t.Fatalf("readauth refuses the token: %v", err)
			}
			service, err := acct.Service()
			if err != nil {
				t.Fatal(err)
			}
			aud, err := readauth.Audience(tenant, service)
			if err != nil {
				t.Fatal(err)
			}
			want := readauth.ConsoleClaims{Aud: aud, Chal: chal, Exp: now.Add(readauth.Life).Unix(), Iat: now.Unix(),
				Key: ssh.FingerprintSHA256(admin.PublicKey()), Path: "/servers", Site: site}
			if got := parsed.Claims(); got != want {
				t.Errorf("the claims are %+v, want %+v", got, want)
			}
			d, sig, _ := strings.Cut(token, ".")
			doc, errD := base64.RawURLEncoding.DecodeString(d)
			armored, errS := base64.RawURLEncoding.DecodeString(sig)
			if errD != nil || errS != nil {
				t.Fatalf("the token's parts are not base64: %v, %v", errD, errS)
			}
			if _, err := sshsig.Verify([]ssh.PublicKey{admin.PublicKey()}, readauth.ConsoleNamespace, doc, armored); err != nil {
				t.Errorf("the signature does not verify in %s under the admin key: %v", readauth.ConsoleNamespace, err)
			}
		})
	}
}

func TestTheHoldBeforeTheTouchWaitsForAnotherCommandsLockForItsBound(t *testing.T) {
	tests := []struct {
		name      string
		holdWait  time.Duration
		letGoAt   time.Duration
		wantErr   error
		wantCode  int
		wantSigns int
	}{
		{"a command that lets go within the bound has the run sign", patience, 300 * time.Millisecond, nil, http.StatusSeeOther, 1},
		{"a command that holds past the bound ends the run busy", 300 * time.Millisecond, 0, localstate.ErrBusy, http.StatusBadRequest, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			admin := ownerState(t)
			f, flow := lockedFlow(admin, tt.holdWait)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan outcome, 1)
			go func() {
				res, err := flow.Run(ctx, "")
				done <- outcome{res, err}
			}()
			var url string
			select {
			case url = <-f.urls:
			case o := <-done:
				t.Fatalf("Run ended before it opened the browser: %v", o.err)
			}
			other, err := admin.HoldState()
			if err != nil {
				t.Fatalf("another command could not take the owner lock while the run waited for the browser: %v", err)
			}
			if tt.letGoAt > 0 {
				time.AfterFunc(tt.letGoAt, func() { _ = other.Release() })
			} else {
				defer func() { _ = other.Release() }()
			}
			m := opened.FindStringSubmatch(url)
			if m == nil {
				t.Fatal("the run opened no address of the console")
			}
			port, _ := strconv.Atoi(m[1])
			if got := send(t, port, http.MethodGet, actChal, m[2]); got.status != tt.wantCode {
				t.Errorf("the browser got %d, want %d", got.status, tt.wantCode)
			}
			if tt.wantErr == nil {
				cancel()
			}
			if o := <-done; !errors.Is(o.err, tt.wantErr) || (o.err == nil) != (tt.wantErr == nil) {
				t.Errorf("Run = %v, want %v", o.err, tt.wantErr)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if len(f.signs) != tt.wantSigns || f.held {
				t.Errorf("signed %d times, held at the end: %v, want %d and false", len(f.signs), f.held, tt.wantSigns)
			}
		})
	}
}

func TestTheHoldOfStepOneWaitsForAnotherCommandsLockForItsBound(t *testing.T) {
	const firstWait = 400 * time.Millisecond
	for _, tt := range []struct {
		name    string
		letGoAt time.Duration
		wantErr error
	}{
		{name: "a lock let go within the bound", letGoAt: firstWait / 4},
		{name: "a lock held past the bound", wantErr: localstate.ErrBusy},
	} {
		t.Run(tt.name, func(t *testing.T) {
			admin := ownerState(t)
			other, err := admin.HoldState()
			if err != nil {
				t.Fatal(err)
			}
			if tt.letGoAt > 0 {
				time.AfterFunc(tt.letGoAt, func() { _ = other.Release() })
			} else {
				defer func() { _ = other.Release() }()
			}
			f, flow := lockedFlow(admin, patience)
			flow.FirstWait = firstWait
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			start := time.Now()
			go func() {
				_, err := flow.Run(ctx, "")
				done <- err
			}()
			select {
			case <-f.urls:
				if tt.wantErr != nil {
					t.Fatal("the browser was opened while another command held the lock")
				}
				cancel()
				if err := <-done; !errors.Is(err, ErrCancelled) {
					t.Errorf("Run = %v after the cancel, want %v", err, ErrCancelled)
				}
			case err := <-done:
				if !errors.Is(err, tt.wantErr) || tt.wantErr == nil {
					t.Fatalf("Run = %v before it opened the browser, want %v", err, tt.wantErr)
				}
				if took := time.Since(start); took < firstWait || took > patience/2 {
					t.Errorf("Run met a held lock at step 1 after %v, want after its bound of %v", took, firstWait)
				}
			}
		})
	}
}

func ownerState(t *testing.T) keys.Admin {
	t.Helper()
	dir := t.TempDir()
	admin := keys.New(func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return dir
		}
		return ""
	})
	paths, err := localstate.Resolve(admin.Getenv, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := keys.Save(paths.Owner, keys.State{Keys: []keys.Key{{Label: "mac", Pub: keyLine(newSigner(t).PublicKey())}}}); err != nil {
		t.Fatal(err)
	}
	return admin
}

func lockedFlow(admin keys.Admin, holdWait time.Duration) (*fakes, Flow) {
	f := &fakes{heads: []policydoc.Doc{doc(site)}, codes: []string{right}, pinned: site, token: token, urls: make(chan string, 1), asked: make(chan struct{}, 8)}
	flow := f.flow(waitLong)
	flow.HoldWait = holdWait
	flow.Hold = func(ctx context.Context, wait time.Duration) (Held, error) {
		locks, err := admin.HoldStateWithin(ctx, wait)
		if err != nil {
			return nil, err
		}
		h, _ := f.hold(ctx, wait)
		return lockedFakes{Held: h, locks: locks}, nil
	}
	return f, flow
}

type lockedFakes struct {
	Held
	locks *keys.HeldState
}

func (h lockedFakes) Release() {
	h.Held.Release()
	_ = h.locks.Release()
}

type countingSigner struct {
	ssh.Signer
	signs int
}

func (s *countingSigner) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	s.signs++
	return s.Signer.Sign(r, data)
}

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func keyLine(k ssh.PublicKey) string { return string(bytes.TrimSpace(ssh.MarshalAuthorizedKey(k))) }
