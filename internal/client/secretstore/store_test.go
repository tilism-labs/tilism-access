package secretstore

import (
	"errors"
	"testing"
)

func TestASealedKeyOpensToTheSameKey(t *testing.T) {
	f := newFakeAPI()
	installCredsStub(t, "systemd 259 (259.9)", echoBody)
	for _, s := range []Store{f.service(), newSystemdCreds(testMax)} {
		t.Run(s.Name(), func(t *testing.T) {
			key := newKey(t)
			opened, err := s.Open(t.Context(), mustSeal(t, s, key))
			if err != nil {
				t.Fatal(err)
			}
			if got, want := fingerprintOf(t, opened), fingerprintOf(t, key); got != want {
				t.Errorf("the key that came back is %s, want %s", got, want)
			}
		})
	}
}

func TestByNameRefusesANameItDoesNotKnow(t *testing.T) {
	finder := System(func(string) string { return "" }, testMax)
	for _, name := range []string{"", "plain", "Secret-Service"} {
		if s, err := finder.ByName(name); err == nil {
			t.Errorf("ByName(%q) returned the store %s", name, s.Name())
		}
	}
}

func TestDetectReturnsTheFailureOfAStoreThatIsThere(t *testing.T) {
	errCreate := errors.New("the keyring is locked and says so")
	f := newFakeAPI()
	f.createErr = errCreate
	installCredsStub(t, "systemd 259 (259.9)", echoBody)
	s, err := finder{[]candidate{f.service(), newSystemdCreds(testMax)}}.Detect(t.Context())
	if !errors.Is(err, errCreate) || errors.Is(err, ErrNoStore) || s != nil {
		t.Fatalf("Detect = %T, %v, want the keyring's own error and no store", s, err)
	}
}

// Only an absent store is passed over. A store that is there and fails, or a half-found bus, is an error, so neither
// falls through to a weaker choice.
func TestDetectPassesOverOnlyAnAbsentStore(t *testing.T) {
	for _, tc := range []struct {
		name        string
		version     string
		runtimeDir  func(t *testing.T) string
		wantNoStore bool
	}{
		{"no keyring bus and no systemd-creds", "", func(t *testing.T) string { return t.TempDir() }, true},
		{"no XDG_RUNTIME_DIR and systemd 255", "systemd 255 (255.4)", func(*testing.T) string { return "" }, true},
		{"a version line that does not parse", "creds 1", func(*testing.T) string { return "" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.version == "" {
				t.Setenv("PATH", t.TempDir())
			} else {
				installCredsStub(t, tc.version, echoBody)
			}
			dir := tc.runtimeDir(t)
			getenv := func(name string) string {
				if name == "XDG_RUNTIME_DIR" {
					return dir
				}
				return ""
			}
			s, err := System(getenv, testMax).Detect(t.Context())
			if errors.Is(err, ErrNoStore) != tc.wantNoStore || s != nil || err == nil {
				t.Fatalf("Detect = %T, %v, want ErrNoStore: %v and no store", s, err, tc.wantNoStore)
			}
		})
	}
}
