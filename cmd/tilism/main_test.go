package main

import (
	"bytes"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/machine"
)

func env(dir string) func(string) string {
	return func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return dir
		}
		return ""
	}
}

func TestOnlyADeviceTokenOfAnyVersionIsRoutedToTheDeviceJoin(t *testing.T) {
	tests := []struct {
		name string
		text string
		want bool
	}{
		{"a device token", "tlmaccess-device-v1 desktop T U P I H S 7 H", true},
		{"a device token after white space", "\n  tlmaccess-device-v1 desktop", true},
		{"a device token of another version", "tlmaccess-device-v9 desktop", true},
		{"an agent's token", "tlmaccess-join-v2 agent T U P I H S 7 H", false},
		{"an account token", "T U P", false},
		{"a device token's word inside another word", "x-tlmaccess-device-v1 desktop", false},
		{"no text", "", false},
	}
	for _, tc := range tests {
		if got := isDeviceToken(tc.text); got != tc.want {
			t.Errorf("%s: isDeviceToken = %t, want %t", tc.name, got, tc.want)
		}
	}
}

func TestNewAdminOffersTheIncludeLine(t *testing.T) {
	admin := newAdmin(env(t.TempDir()), false, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
	if admin.SSHHome == nil {
		t.Fatal("the Admin has no SSHHome, so the owner setup makes no Include offer")
	}
	if _, err := user.Current(); err != nil {
		t.Skipf("this uid has no password database entry, so SSHHome has no home to return: %v", err)
	}
	if home, err := admin.SSHHome(); err != nil || !filepath.IsAbs(home) {
		t.Errorf("SSHHome = %q, %v; want the absolute home of the password database", home, err)
	}
}

func TestTheRecoveryPublisherRemovesSignInMethodsWithSignin(t *testing.T) {
	admin := newAdmin(env(t.TempDir()), false, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
	if _, ok := recoveryPublisher(admin).Methods.(signinRemover); !ok {
		t.Errorf("the recovery Publisher removes sign-in methods with %T, want signinRemover", recoveryPublisher(admin).Methods)
	}
}

func TestHelpFollowsTheStoredModes(t *testing.T) {
	dir := t.TempDir()
	if err := machine.Write(filepath.Join(dir, "tilism", "mode"), machine.Stored{machine.Server: machine.Done}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if code := run(t.Context(), []string{"help"}, env(dir), strings.NewReader(""), &out, &bytes.Buffer{}); code != 0 {
		t.Fatalf("help exited %d", code)
	}
	first, other, _ := strings.Cut(out.String(), "Other commands:")
	if !strings.Contains(first, "  local status") || !strings.Contains(other, "  pending") {
		t.Errorf("help for a server machine:\n%s", out.String())
	}
}
