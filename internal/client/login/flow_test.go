package login

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
)

func oldCert(t *testing.T) []byte {
	t.Helper()
	cert := &ssh.Certificate{
		Key: edSigner(5).PublicKey(), CertType: ssh.UserCert, KeyId: "web1", ValidPrincipals: []string{"web1", "10.0.0.5", "root.web1"},
		ValidAfter: uint64(epoch.Unix()) - 60, ValidBefore: uint64(epoch.Unix()) + 3600, //nolint:gosec // G115: a test time
	}
	if err := cert.SignCert(bytes.NewReader(make([]byte, 64)), edSigner(6)); err != nil {
		t.Fatal(err)
	}
	return ssh.MarshalAuthorizedKey(cert)
}

func (w *world) keep(raw []byte) {
	w.t.Helper()
	if err := localstate.WriteFile(w.certPath(), raw); err != nil {
		w.t.Fatal(err)
	}
}

func keygenL(t *testing.T, path string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ssh-keygen", "-L", "-f", path) //nolint:gosec // G204: the test's own certificate file, as an absolute path
	cmd.Env = signer.OpenSSHEnv(os.Environ())
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	out, readErr := io.ReadAll(io.LimitReader(pipe, 64<<10))
	if err := errors.Join(readErr, cmd.Wait()); err != nil {
		t.Fatalf("ssh-keygen -L: %v", err)
	}
	return string(out)
}

func TestLoginSignsTheCertificateForExactlyTheOwnersLoginsAndReplacesTheOldOne(t *testing.T) {
	w := newWorld(t)
	old := oldCert(t)
	w.keep(old)
	if err := w.run(MaxLife); err != nil {
		t.Fatal(err)
	}
	cert := w.storedCert()
	if want := []string{"ops@s1", "ops@s2", "root@s1"}; !slices.Equal(cert.ValidPrincipals, want) {
		t.Errorf("principals %q, want %q", cert.ValidPrincipals, want)
	}
	loginKey, err := w.admin.LoginKey(t.Context(), w.paths.Owner, w.state, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := Check(w.head, loginKey, cert, epoch); err != nil {
		t.Errorf("Check refuses the certificate that login kept: %v", err)
	}
	oldParsed, _, _, _, err := ssh.ParseAuthorizedKey(old)
	if err != nil {
		t.Fatal(err)
	}
	if err := Check(w.head, loginKey, oldParsed.(*ssh.Certificate), epoch); !errors.Is(err, ErrInvalid) { //nolint:forcetypeassert // oldCert makes a certificate
		t.Errorf("Check of the previous binary's certificate = %v, want ErrInvalid", err)
	}
	until := time.Unix(w.head.Expires, 0).Local().Format("15:04")
	if got, want := w.out.String(), "Signed in to 2 servers until "+until+".\n"; !strings.HasPrefix(got, want) {
		t.Errorf("stdout %q, want it to start with %q", got, want)
	}
	if got, want := w.errOut.String(), "tilism: Signing your login to 2 servers until "+until+". Touch your key.\n"; got != want {
		t.Errorf("stderr %q, want %q", got, want)
	}
	if n := w.signs(); n != 1 {
		t.Errorf("the helper was asked to sign %d times, want 1", n)
	}
	if fi, err := os.Stat(w.certPath()); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("%s is %v, %v; want mode 0600", CertFile, fi, err)
	}
	if got, err := os.ReadFile(filepath.Join(w.paths.Owner, localstate.LoginHeadFile)); err != nil || !bytes.Equal(got, localstate.LoginHeadRecord(w.state.Head.Version, w.state.Head.Hash)) {
		t.Errorf("%s is %q, %v; want the version and hash of the head that was signed for", localstate.LoginHeadFile, got, err)
	}
	listing := keygenL(t, w.certPath())
	for _, want := range []string{policydoc.OwnerLoginKeyID, "ops@s1", "ops@s2", "root@s1", "permit-pty"} {
		if !strings.Contains(listing, want) {
			t.Errorf("ssh-keygen -L does not show %q:\n%s", want, listing)
		}
	}
	if strings.Contains(listing, "root@s2") || strings.Contains(listing, "force-command") {
		t.Errorf("ssh-keygen -L shows a principal or an option that the certificate does not have:\n%s", listing)
	}
}

func TestAFailureAfterTheSignatureLeavesTheOldCertificate(t *testing.T) {
	t.Run("a signature by another key is refused by Check and never kept", func(t *testing.T) {
		w := newWorld(t)
		old := oldCert(t)
		w.keep(old)
		t.Setenv(signertest.FaultEnv, signertest.FaultOtherKey)
		err := w.run(MaxLife)
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "was not kept") {
			t.Errorf("login = %v, want an ErrInvalid that says the certificate was not kept", err)
		}
		if n := w.signs(); n != 1 {
			t.Errorf("the helper was asked to sign %d times, want 1", n)
		}
		if got, err := os.ReadFile(w.certPath()); err != nil || !bytes.Equal(got, old) {
			t.Errorf("%s holds %q, %v; want the old certificate", CertFile, got, err)
		}
	})
	t.Run("a file that can't be replaced is an error", func(t *testing.T) {
		w := newWorld(t)
		if err := os.MkdirAll(w.certPath(), 0o700); err != nil {
			t.Fatal(err)
		}
		err := w.run(MaxLife)
		if err == nil || !strings.Contains(err.Error(), "could not be saved") {
			t.Errorf("login = %v, want an error that says the certificate could not be saved", err)
		}
		if fi, err := os.Lstat(w.certPath()); err != nil || !fi.IsDir() {
			t.Errorf("%s is %v, %v; want the directory that was there", CertFile, fi, err)
		}
		entries, err := os.ReadDir(filepath.Dir(w.certPath()))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if localstate.IsTemp(e.Name()) {
				t.Errorf("the failed write left %s", e.Name())
			}
		}
	})
	t.Run("a record of the head that can't be written is said and the certificate is kept", func(t *testing.T) {
		w := newWorld(t)
		record := filepath.Join(w.paths.Owner, localstate.LoginHeadFile)
		if err := os.MkdirAll(record, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := w.run(MaxLife); err != nil {
			t.Fatalf("login = %v, want it to end well", err)
		}
		w.storedCert()
		if got := w.errOut.String(); !strings.Contains(got, localstate.LoginHeadFile+" could not be written") {
			t.Errorf("the output is %q, want a line that says that the record could not be written", got)
		}
	})
}

func TestSignAndStoreRefusesBeforeItOpensOrSignsAnythingItShouldNot(t *testing.T) {
	tests := []struct {
		name      string
		head      func(w *world) policydoc.Doc
		life      time.Duration
		is        error
		helperRan bool
	}{
		{"the head of an owner whose admin keys don't hold this device's key", func(*world) policydoc.Doc {
			return docOf(t, webHosts(), owner("ops", "*"))
		}, MaxLife, ErrInvalid, true},
		{"13 hours", func(w *world) policydoc.Doc { return w.head }, 13 * time.Hour, ErrInvalid, false},
		{"a head of another version than the one that the owner state follows", func(w *world) policydoc.Doc {
			d := w.head
			d.Version++
			return d
		}, MaxLife, errStateOffTheHead, false},
		{"a head that gives the owner no login", func(w *world) policydoc.Doc {
			d := w.head
			d.Grants = policydoc.NewList[policydoc.Grant]()
			return d
		}, MaxLife, ErrNoLogins, false},
		{"a head that gives the owner more logins than a certificate holds", func(w *world) policydoc.Doc {
			d := w.head
			d.Hosts = entries(manyHosts(MaxPrincipals + 1)...)
			return d
		}, MaxLife, ErrTooManyLogins, false},
		{"a head that has ended", func(w *world) policydoc.Doc {
			w.later(3 * time.Hour)
			return w.head
		}, MaxLife, policydoc.ErrExpired, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			cert, err := SignAndStore(t.Context(), w.admin, w.paths.Owner, w.state, tc.head(w), tc.life)
			if !errors.Is(err, tc.is) || cert != nil {
				t.Errorf("SignAndStore = %v, %v; want an error that is %v and no certificate", cert, err, tc.is)
			}
			if w.signs() != 0 || (w.helperCalls() > 0) != tc.helperRan {
				t.Errorf("the helper signed %d times and ran %d, want 0 signatures and ran: %v", w.signs(), w.helperCalls(), tc.helperRan)
			}
			if _, err := os.Stat(filepath.Join(w.paths.Owner, "login")); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("a login key or certificate was made: %v", err)
			}
		})
	}
}

func TestLoginStopsBeforeSigningWhenTheHeadCannotBeFollowed(t *testing.T) {
	tests := []struct {
		name    string
		breakIt func(w *world)
		is      error
		says    string
	}{
		{"a head that has ended", func(w *world) { w.later(3 * time.Hour) }, policydoc.ErrExpired, "tilism publish"},
		{"a newer head whose signature fails the verifier", func(w *world) {
			next := w.head
			next.Version, next.Previous = 2, policydoc.Hash(w.co.policy.Object)
			raw, err := policydoc.Encode(&next)
			if err != nil {
				t.Fatal(err)
			}
			w.co.policy = &commonv1.Entry{Object: raw, Sigs: [][]byte{[]byte("not a signature")}}
		}, nil, "nothing was signed"},
		{"a coordination service that is down", func(w *world) { w.co.down.Store(true) }, nil, "nothing was signed"},
		{"a device that follows no policy", func(w *world) {
			w.state.Published, w.state.Head = false, nil
			if err := keys.Save(w.paths.Owner, w.state); err != nil {
				t.Fatal(err)
			}
		}, nil, "tilism publish"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			if err := w.run(MaxLife); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(w.certPath())
			if err != nil {
				t.Fatal(err)
			}
			calls := w.helperCalls()
			tc.breakIt(w)
			err = w.run(MaxLife)
			if err == nil || tc.is != nil && !errors.Is(err, tc.is) || !strings.Contains(err.Error(), tc.says) {
				t.Errorf("login = %v, want an error that is %v and says %q", err, tc.is, tc.says)
			}
			if got := w.helperCalls(); got != calls {
				t.Errorf("the helper ran %d more times, want 0", got-calls)
			}
			if after, err := os.ReadFile(w.certPath()); err != nil || !bytes.Equal(after, before) {
				t.Errorf("%s changed: %v", CertFile, err)
			}
		})
	}
}

func TestRenewSignsForTheStoredHeadAndOnlyForTheHeadThatTheStateFollows(t *testing.T) {
	tests := []struct {
		name    string
		prepare func(w *world, s *keys.State)
		skipRun bool
		is      error
	}{
		{name: "a stored head that the state follows"},
		{name: "a device that stored no head", skipRun: true, is: publish.ErrNoStoredHead},
		{name: "a state that follows a later version", prepare: func(_ *world, s *keys.State) { s.Head.Version++ }, is: publish.ErrStateOffTheStoredHead},
		{name: "a state that follows another document at the stored version", prepare: func(_ *world, s *keys.State) { s.Head.Hash = policydoc.Hash([]byte("another")) }, is: publish.ErrStateOffTheStoredHead},
		{name: "a stored head that has ended", prepare: func(w *world, _ *keys.State) { w.later(3 * time.Hour) }, is: policydoc.ErrExpired},
		{name: "a device that follows no policy", prepare: func(_ *world, s *keys.State) { s.Published, s.Head = false, nil }, is: errNoPolicy},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			if !tc.skipRun {
				if err := w.run(MaxLife); err != nil {
					t.Fatal(err)
				}
			}
			s, err := keys.Load(w.paths.Owner)
			if err != nil {
				t.Fatal(err)
			}
			if tc.prepare != nil {
				tc.prepare(w, &s)
			}
			if err := keys.Save(w.paths.Owner, s); err != nil {
				t.Fatal(err)
			}
			before, _ := os.ReadFile(w.certPath())
			calls, signs := w.helperCalls(), w.signs()
			until, err := Login{Admin: w.admin, Life: MaxLife, Verifier: w.verifier}.Renew(t.Context())
			after, _ := os.ReadFile(w.certPath())
			if tc.is != nil {
				if !errors.Is(err, tc.is) || !until.IsZero() {
					t.Errorf("Renew = %v, %v; want an error that is %v", until, err, tc.is)
				}
				if w.helperCalls() != calls || !bytes.Equal(after, before) {
					t.Errorf("the helper ran %d more times and the certificate changed: %v, want neither", w.helperCalls()-calls, !bytes.Equal(after, before))
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			cert := w.storedCert()
			loginKey, err := w.admin.LoginKey(t.Context(), w.paths.Owner, s, false)
			if err != nil {
				t.Fatal(err)
			}
			if checkErr := Check(w.head, loginKey, cert, epoch); checkErr != nil || !until.Equal(Until(cert)) || w.signs() != signs+1 || bytes.Equal(after, before) {
				t.Errorf("Renew returned %v for a certificate that ends %v, signed %d times and Check says %v, want 1 new certificate that Check accepts and that ends at the returned time",
					until, Until(cert), w.signs()-signs, checkErr)
			}
		})
	}
}

func TestLoginWhileEnsureIsSigningIsBusy(t *testing.T) {
	w := newWorld(t)
	f, err := os.OpenFile(filepath.Join(w.paths.Owner, localstate.EnsureLockFile), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if err := w.run(MaxLife); !errors.Is(err, localstate.ErrBusy) {
		t.Errorf("login = %v, want ErrBusy", err)
	}
	if w.helperCalls() != 0 {
		t.Errorf("the helper ran %d times, want 0", w.helperCalls())
	}
	ml, err := localstate.LockMode(w.paths)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ml.Release() }()
	ol, err := ml.LockOwner(w.paths)
	if err != nil {
		t.Fatalf("the owner lock is still held after login met the busy lock: %v", err)
	}
	_ = ol.Release()
}
