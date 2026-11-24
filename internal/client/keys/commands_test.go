package keys

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func TestKeyListAndShowDescribeTheSavedKey(t *testing.T) {
	w := newWorld(t, "", presence)
	k := w.withKey(t)
	k.Checked = checkTime.Unix()
	if err := Save(w.paths.Owner, State{Keys: []Key{k}}); err != nil {
		t.Fatal(err)
	}
	fp := ssh.FingerprintSHA256(w.sk.PublicKey())

	if err := w.admin.List(false); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(w.out.String()), "\n")
	if got, want := strings.Join(strings.Fields(lines[len(lines)-1]), " "), "laptop sk "+fp+" 2026-11-17 09:30 UTC unpublished"; len(lines) != 5 || got != want {
		t.Errorf("key list printed %q, want the account and read key lines, a blank line, a header and %q", w.out.String(), want)
	}

	w.out.Reset()
	if err := w.admin.Show("laptop"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"fingerprint  " + fp, "public key   " + k.Pub, "held as      sk"} {
		if !strings.Contains(w.out.String(), want) {
			t.Errorf("key show printed %q, missing %q", w.out.String(), want)
		}
	}
}

func TestKeyCheckPassesTheOfflineRecoveryKeyByUnlessNamed(t *testing.T) {
	const setupCheck = 100
	tests := []struct {
		name     string
		label    string
		wantText string
		laptopAt int64
	}{
		{"a check of all keys passes it by and checks the others", "", "", checkTime.Unix()},
		{"a check that names it opens the missing file", recoveryLabels[0], "can't be read", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, "", presence)
			recovery := recoveryKeyOf(w)
			recovery.Checked = setupCheck
			w.saveWithReadKey(t, []Key{uncheckedKey(skKey(w)), recovery})
			err := w.admin.Check(t.Context(), tc.label)
			if (tc.wantText == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.wantText)) {
				t.Fatalf("Check(%q) = %v, want an error saying %q or none when that is empty", tc.label, err, tc.wantText)
			}
			if s := w.ownerState(t); s.Keys[0].Checked != tc.laptopAt || s.Keys[1].Checked != setupCheck {
				t.Errorf("checked times %d and %d, want %d and %d", s.Keys[0].Checked, s.Keys[1].Checked, tc.laptopAt, setupCheck)
			}
		})
	}
}

type recorder struct {
	ssh.Signer
	namespaces []string
	messages   [][]byte
}

func (r *recorder) SignMessage(data, msg []byte) (*ssh.Signature, error) {
	ns, _ := sshsig.PreimageNamespace(data)
	r.namespaces = append(r.namespaces, ns)
	r.messages = append(r.messages, msg)
	return r.Sign(nil, data)
}

func TestKeyCheckMessageIsThePrefixAndFreshRandomBytes(t *testing.T) {
	w := newWorld(t, "", presence)
	k := w.withKey(t)
	rec := &recorder{Signer: w.sk}
	w.admin.load = func(context.Context, signer.Config, signer.Ask) (*gate.Gate, error) { return gate.New(rec), nil }
	for range 2 {
		if err := w.admin.check(t.Context(), k); err != nil {
			t.Fatal(err)
		}
	}
	if len(rec.messages) != 2 || rec.namespaces[0] != "tlmaccess-key-check" || rec.namespaces[1] != rec.namespaces[0] {
		t.Fatalf("signed %d messages in %q", len(rec.messages), rec.namespaces)
	}
	for _, m := range rec.messages {
		if len(m) != 52 || !strings.HasPrefix(string(m), "tlmaccess-key-check\n") {
			t.Errorf("check message %q is not 20 bytes of prefix and 32 more", m)
		}
	}
	if bytes.Equal(rec.messages[0], rec.messages[1]) {
		t.Error("2 checks signed the same message")
	}
}

func TestKeyCheckGoesOnPastAKeyThatFails(t *testing.T) {
	w := newWorld(t, "", presence)
	good := w.withKey(t)
	broken := Key{Label: "backup", Pub: good.Pub, Storage: signer.StorageSoftware, Kind: signer.StorageSoftware,
		Signer: signer.Config{Kind: signer.KindExec, Cmd: []string{"/nonexistent/signer"}}}
	if err := Save(w.paths.Owner, State{Keys: []Key{broken, good}}); err != nil {
		t.Fatal(err)
	}
	err := w.admin.Check(t.Context(), "")
	if err == nil || !strings.Contains(err.Error(), "backup did not pass") {
		t.Fatalf("Check = %v, want an error naming backup", err)
	}
	if s := w.ownerState(t); s.Keys[0].Checked != 0 || s.Keys[1].Checked != checkTime.Unix() {
		t.Errorf("checked times %d and %d, want 0 and %d", s.Keys[0].Checked, s.Keys[1].Checked, checkTime.Unix())
	}
}

func TestKeyCommandRefusals(t *testing.T) {
	other, err := sshsigtest.NewSK(ssh.KeyAlgoSKECDSA256, presence)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name     string
		keyed    bool
		run      func(a Admin) error
		other    ssh.Signer
		wantText string
	}{
		{"list on a machine with no keys", false, func(a Admin) error { return a.List(false) }, nil, errNoKeys.Error()},
		{"show of a label that no key has", true, func(a Admin) error { return a.Show("nope") }, nil, `no admin key is called "nope"`},
		{"check of a label that no key has", true, func(a Admin) error { return a.Check(context.Background(), "nope") }, nil, `no admin key is called "nope"`},
		{"check whose signer is another key than the recorded one", true, func(a Admin) error { return a.Check(context.Background(), "laptop") }, other,
			"not the key recorded for it"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, "", presence)
			if tc.keyed {
				w.withKey(t)
			}
			if tc.other != nil {
				w.admin.load = func(context.Context, signer.Config, signer.Ask) (*gate.Gate, error) { return gate.New(tc.other), nil }
			}
			if err := tc.run(w.admin); err == nil || !strings.Contains(err.Error(), tc.wantText) {
				t.Errorf("err = %v, want one saying %q", err, tc.wantText)
			}
			if tc.keyed && w.ownerState(t).Keys[0].Checked != 0 {
				t.Error("a refused command recorded a passing check")
			}
		})
	}
}
