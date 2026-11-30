package keys

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func helperDevice(t *testing.T, a Admin, dir, cmd string) State {
	t.Helper()
	h, err := a.PinReadHelper(t.Context(), cmd)
	if err != nil {
		t.Fatal(err)
	}
	s := State{Published: true, Keys: []Key{{
		Label: "laptop", Pub: keyLine(signertest.PublicKey()), Storage: signer.StorageSoftware, Kind: signer.StorageSoftware,
		Signer: signer.Config{Kind: signer.KindExec, Cmd: strings.Fields(helper(t)), Pub: signertest.Pub()},
	}}}
	s.SetReadHelper(h)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Save(dir, s); err != nil {
		t.Fatal(err)
	}
	if s, err = Load(dir); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestOpenReadKeyOfAHelperState(t *testing.T) {
	aud := readAudience(t)
	readKey, adminKey := signertest.OtherPublicKey(), signertest.PublicKey()
	rows := []struct {
		name   string
		staged bool
		call   bool
		stale  bool
		policy bool
		signer ssh.PublicKey
		err    error
		calls  []string
	}{
		{name: "once a policy holds the read key", signer: readKey, calls: []string{"pub", "sign --message-stdin"}},
		{name: "while the read key is staged the admin key signs and the helper is not run", staged: true, signer: adminKey},
		{name: "a helper that answers another key than the pinned one", stale: true, err: signer.ErrPinMismatch, calls: []string{"pub"}},
		{name: "asked to sign a policy", policy: true, err: ErrReadNamespace, calls: []string{"pub"}},
		{name: "in a call into the app", call: true, err: errReadKeyInCall},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			cmd, calls := readHelper(t)
			a := New(func(string) string { return "" })
			s := helperDevice(t, a, t.TempDir(), cmd)
			s.ReadKeyStaged = r.staged
			if r.stale {
				s.ReadKey, s.ReadKeySigner.Pub = keyLine(adminKey), signertest.Pub()
			}
			pinned := len(calls())
			ctx := t.Context()
			var asked []string
			if r.call {
				ctx = signer.WithCallbacks(ctx, appCallback(t, nil, &asked), nil)
			}
			k, err := a.OpenReadKey(ctx, t.TempDir(), s)
			var header string
			switch {
			case err == nil && r.policy:
				_, err = sshsig.Sign(k.signer, policydoc.Namespace, []byte("a policy"))
			case err == nil:
				header, err = k.Read(aud, "/tilism.access.owner.v1.OwnerService/GetPolicy", nil)
			}
			if r.signer == nil {
				if !errors.Is(err, r.err) {
					t.Errorf("got %v, want %v", err, r.err)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				tok, err := readauth.Parse(header)
				if err != nil {
					t.Fatal(err)
				}
				if got, want := tok.Claims().Key, ssh.FingerprintSHA256(r.signer); got != want {
					t.Errorf("the read token names %s, want %s", got, want)
				}
			}
			if got := calls()[pinned:]; !slices.Equal(got, r.calls) {
				t.Errorf("the helper was asked %q, want %q", got, r.calls)
			}
			if len(asked) != 0 {
				t.Errorf("the app was asked %q, want nothing", asked)
			}
		})
	}
}

func TestEveryReadKeyDeciderTreatsAHelperStateAsStoreless(t *testing.T) {
	deciders := []struct {
		name  string
		check func(t *testing.T, w *world, s State)
	}{
		{"the store of the read key is the sentinel", func(t *testing.T, w *world, s State) {
			if store, err := w.admin.readKeyStore(t.Context(), w.paths.Owner, s); !errors.Is(err, errReadKeyHeldByHelper) || store != nil {
				t.Errorf("readKeyStore = %v, %v, want no store and %v", store, err, errReadKeyHeldByHelper)
			}
		}},
		{"key unlock says that there is nothing to unlock", func(t *testing.T, w *world, _ State) {
			if err := w.admin.UnlockReadKey(t.Context()); err != nil || !strings.Contains(w.out.String(), "needs no unlock") {
				t.Errorf("UnlockReadKey = %v with output %q, want success that says that it needs no unlock", err, w.out)
			}
		}},
		{"the seal key is the helper's", func(t *testing.T, _ *world, s State) {
			if got := s.sealKeyMaker(); got != sealBySigner || s.makesSealKey() {
				t.Errorf("sealKeyMaker = %d and makesSealKey = %v, want the signer's and not this CLI's", got, s.makesSealKey())
			}
		}},
	}
	for _, d := range deciders {
		t.Run(d.name, func(t *testing.T) {
			cmd, calls := readHelper(t)
			w := newWorld(t, "", presence)
			s := helperDevice(t, w.admin, w.paths.Owner, cmd)
			pinned := len(calls())
			d.check(t, w, s)
			if got := calls()[pinned:]; len(got) != 0 {
				t.Errorf("the helper was asked %q, want nothing", got)
			}
			if w.stores.Opens() != 0 {
				t.Errorf("a store opened %d files, want none", w.stores.Opens())
			}
		})
	}
}
