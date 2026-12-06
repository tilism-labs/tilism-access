package relaypin

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/hostedca"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const (
	coordURL = "https://coord.example.test"
	otherURL = "https://other.example.test"
)

func keyLine(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) + " relay"
}

func service(t *testing.T, url string, pinByte string) *svc.Service {
	t.Helper()
	s, err := svc.New(url, "sha256:"+strings.Repeat(pinByte, 64), "", "")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestLookupTakesTheKeyOfTheRowWhoseURLAndPinAreTheServicesAndNoOtherIsUnpinned(t *testing.T) {
	t.Parallel()
	line := keyLine(t)
	table, err := NewTable([]Row{{URL: coordURL, Pin: "sha256:" + strings.Repeat("a", 64), Key: line}})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		table   Table
		service *svc.Service
		want    error
	}{
		{"the row's URL and pin", table, service(t, coordURL, "a"), nil},
		{"the row's URL and another pin", table, service(t, coordURL, "b"), hostedca.ErrUnpinned},
		{"the row's pin and another URL", table, service(t, otherURL, "a"), hostedca.ErrUnpinned},
		{"the zero table", Table{}, service(t, coordURL, "a"), hostedca.ErrUnpinned},
		{"the release's table, which has no row yet", Release(), service(t, coordURL, "a"), hostedca.ErrUnpinned},
		{"no service", table, nil, hostedca.ErrUnpinned},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			key, err := tc.table.Lookup(tc.service)
			if !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
			if tc.want == nil && string(ssh.MarshalAuthorizedKey(key)) != strings.TrimSuffix(line, " relay")+"\n" {
				t.Errorf("key = %s, want the row's", ssh.MarshalAuthorizedKey(key))
			}
			if tc.want != nil && key != nil {
				t.Errorf("a refused lookup returned the key %s", ssh.FingerprintSHA256(key))
			}
		})
	}
}

func TestNewTableRefusesARowThatNamesNoKeyAndTwoRowsOfOnePair(t *testing.T) {
	t.Parallel()
	pin := "sha256:" + strings.Repeat("a", 64)
	tests := []struct {
		name string
		rows []Row
	}{
		{"a key that is no key line", []Row{{URL: coordURL, Pin: pin, Key: "not a key"}}},
		{"2 rows of 1 URL and pin", []Row{{URL: coordURL, Pin: pin, Key: keyLine(t)}, {URL: coordURL, Pin: pin, Key: keyLine(t)}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := NewTable(tc.rows); err == nil {
				t.Error("NewTable accepted the rows")
			}
		})
	}
}

func TestTheReleaseRowsBuildATable(t *testing.T) {
	t.Parallel()
	if _, err := NewTable(releaseRows); err != nil {
		t.Errorf("the release's rows: %v", err)
	}
}
