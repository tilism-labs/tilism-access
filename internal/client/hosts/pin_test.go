package hosts

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func pub(t *testing.T, line string) ssh.PublicKey {
	t.Helper()
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func pinned(t *testing.T, name string, n byte, pin Pin) Hosts {
	t.Helper()
	return Hosts{name: {Key: ed25519Line(t, n), ReportKey: ed25519Line(t, n+100), Pin: pin}}
}

func answer(typed string, err error) Ask { return func() (string, error) { return typed, err } }

func TestDecideRefusesAKeyItMustNotTrust(t *testing.T) {
	keyA, keyB := pub(t, ed25519Line(t, 1)), pub(t, ed25519Line(t, 2))
	errAsk := errors.New("the terminal closed")
	rows := []struct {
		name  string
		store Hosts
		seen  Seen
		ask   Ask
		want  error
	}{
		{"an MD5 fingerprint, which is a usage error and not a key that differs", nil, Seen{Key: keyA, KnownHosts: KnownHostsAbsent, Fingerprint: "MD5:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff"}, answer("", nil), ErrFingerprintSpelling},
		{"a fingerprint of another key", nil, Seen{Key: keyA, KnownHosts: KnownHostsAbsent, Fingerprint: ssh.FingerprintSHA256(keyB)}, answer("", nil), ErrFingerprint},
		{"known_hosts that holds another key, with a skip ready", nil, Seen{Key: keyA, KnownHosts: KnownHostsDisagrees}, answer("", nil), ErrKnownHostsDisagree},
		{"a key that changed, though known_hosts authenticated it", pinned(t, "web", 1, PinKnownHosts), Seen{Key: keyB, KnownHosts: KnownHostsAuthenticated}, answer("", nil), ErrKeyChanged},
		{"a key that another host holds, though the fingerprint is right", pinned(t, "db", 1, PinKnownHosts), Seen{Key: keyA, KnownHosts: KnownHostsAuthenticated, Fingerprint: ssh.FingerprintSHA256(keyA)}, answer("", nil), ErrHeldByOther},
		{"a key that another host holds, though a join's code bound it", pinned(t, "db", 1, PinCode), Seen{Key: keyA, Code: true}, nil, ErrHeldByOther},
		{"a store whose duplicate key hides the host that holds this one", Hosts{
			"a": {Key: ed25519Line(t, 1), ReportKey: ed25519Line(t, 101), Pin: PinKnownHosts},
			"b": {Key: ed25519Line(t, 1), ReportKey: ed25519Line(t, 102), Pin: PinKnownHosts},
			"z": {Key: ed25519Line(t, 3), ReportKey: ed25519Line(t, 103), Pin: PinKnownHosts},
		}, Seen{Key: pub(t, ed25519Line(t, 3)), KnownHosts: KnownHostsAuthenticated}, answer("", nil), ErrInvalid},
		{"nothing vouches and nobody can be asked", nil, Seen{Key: keyA, KnownHosts: KnownHostsAbsent}, nil, ErrNoTerminal},
		{"a terminal that fails", nil, Seen{Key: keyA, KnownHosts: KnownHostsAbsent}, answer("", errAsk), errAsk},
		{"a probe that did not set known_hosts", nil, Seen{Key: keyA}, answer("", nil), ErrKnownHostsUnset},
		{"an ECDSA key", nil, Seen{Key: pub(t, ecdsaLine(t)), KnownHosts: KnownHostsAuthenticated}, answer("", nil), ErrNotEd25519},
		{"no key", nil, Seen{KnownHosts: KnownHostsAuthenticated}, answer("", nil), ErrNotEd25519},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			got, err := r.store.Decide("web", r.seen, r.ask)
			if !errors.Is(err, r.want) || got != "" {
				t.Fatalf("Decide = %q, %v, want no pin and %v", got, err, r.want)
			}
			if r.seen.Key != nil {
				if blob := strings.Fields(string(ssh.MarshalAuthorizedKey(r.seen.Key)))[1]; strings.Contains(err.Error(), blob) {
					t.Fatalf("the refusal holds the key itself: %v", err)
				}
			}
		})
	}
}

func TestDecideNamesBothFingerprintsOfAMismatch(t *testing.T) {
	presented, given := ssh.FingerprintSHA256(pub(t, ed25519Line(t, 1))), ssh.FingerprintSHA256(pub(t, ed25519Line(t, 2)))
	_, err := Hosts(nil).Decide("web", Seen{Key: pub(t, ed25519Line(t, 1)), KnownHosts: KnownHostsAbsent, Fingerprint: given}, nil)
	if !errors.Is(err, ErrFingerprint) {
		t.Fatalf("Decide = %v, want %v", err, ErrFingerprint)
	}
	for _, named := range []string{presented, given} {
		if !strings.Contains(err.Error(), named) {
			t.Errorf("the refusal %q does not name %s", err, named)
		}
	}
}

func TestOnlyThePinsThatAuthenticatedTheKeyVouch(t *testing.T) {
	for pin, want := range map[Pin]bool{PinKnownHosts: true, PinFingerprint: true, PinHostCert: true, PinCode: true, PinFirstUse: false, "": false} {
		if got := pin.Vouches(); got != want {
			t.Errorf("%q.Vouches() = %v, want %v", pin, got, want)
		}
	}
}

func TestDecidePinsByWhatVouchedForTheKey(t *testing.T) {
	keyA := pub(t, ed25519Line(t, 1))
	fingerprint := ssh.FingerprintSHA256(keyA)
	rows := []struct {
		name  string
		store Hosts
		seen  Seen
		ask   Ask
		want  Pin
	}{
		{"known_hosts authenticated it", nil, Seen{Key: keyA, KnownHosts: KnownHostsAuthenticated}, nil, PinKnownHosts},
		{"the fingerprint matched, over a known_hosts that disagrees", nil, Seen{Key: keyA, KnownHosts: KnownHostsDisagrees, Fingerprint: fingerprint}, nil, PinFingerprint},
		{"a key that changed, accepted by its fingerprint", pinned(t, "web", 2, PinKnownHosts), Seen{Key: keyA, KnownHosts: KnownHostsAbsent, Fingerprint: fingerprint}, nil, PinFingerprint},
		{"a first-use pin of the same key is raised by known_hosts", pinned(t, "web", 1, PinFirstUse), Seen{Key: keyA, KnownHosts: KnownHostsAuthenticated}, nil, PinKnownHosts},
		{"a fingerprint pin of the same key stays when nothing vouches again", pinned(t, "web", 1, PinFingerprint), Seen{Key: keyA, KnownHosts: KnownHostsAbsent}, nil, PinFingerprint},
		{"a join's code bound it, over a record of another key, known_hosts that disagrees and a fingerprint", pinned(t, "web", 2, PinKnownHosts), Seen{Key: keyA, KnownHosts: KnownHostsDisagrees, Fingerprint: fingerprint, Code: true}, nil, PinCode},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			if got, err := r.store.Decide("web", r.seen, r.ask); err != nil || got != r.want {
				t.Fatalf("Decide = %q, %v, want %q", got, err, r.want)
			}
		})
	}
}

func TestDecideTakesTheFingerprintTypedAtFirstUse(t *testing.T) {
	keyA, keyB := pub(t, ed25519Line(t, 1)), pub(t, ed25519Line(t, 2))
	unprefixed, _ := strings.CutPrefix(ssh.FingerprintSHA256(keyA), "SHA256:")
	rows := []struct {
		name  string
		typed string
		want  Pin
		err   error
	}{
		{"the fingerprint of the key that the host presented", ssh.FingerprintSHA256(keyA), PinFingerprint, nil},
		{"the fingerprint of another key", ssh.FingerprintSHA256(keyB), "", ErrFingerprint},
		{"a skip", "", PinFirstUse, nil},
		{"the key's fingerprint in base64 with no SHA256: prefix", unprefixed, "", ErrFingerprintSpelling},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			got, err := Hosts(nil).Decide("web", Seen{Key: keyA, KnownHosts: KnownHostsAbsent}, answer(r.typed, nil))
			if got != r.want || !errors.Is(err, r.err) {
				t.Fatalf("Decide = %q, %v, want %q and %v", got, err, r.want, r.err)
			}
		})
	}
}
