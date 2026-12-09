package hosts

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
)

func line(t *testing.T, pub any) string {
	t.Helper()
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

func ed25519Line(t *testing.T, n byte) string {
	t.Helper()
	return line(t, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, ed25519.SeedSize)).Public())
}

func p384Line(n byte) string {
	s := sshsigtest.P384(fmt.Sprint("tlmaccess hosts test key ", n))
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
}

func ecdsaLine(t *testing.T) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return line(t, priv.Public())
}

func store(t *testing.T, raw string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, File), []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func fileOf(entries ...string) string {
	return `{"hosts":{` + strings.Join(entries, ",") + `},"version":1}`
}

func entry(name, key, pin, reportKey, extra string) string {
	return fmt.Sprintf(`%q:{"enrolled_at":1,%s"key":%q,"pin":%q,"report_key":%q}`, name, extra, key, pin, reportKey)
}

func TestLoadRefuses(t *testing.T) {
	a, ra, b, rb := ed25519Line(t, 1), p384Line(11), ed25519Line(t, 2), p384Line(12)
	d := ecdsaLine(t)
	delegate := func(line string) string { return fmt.Sprintf(`"delegate_key":%q,`, line) }
	rows := []struct {
		name string
		raw  string
		want string
	}{
		{"a version this Tilism Access does not read", `{"hosts":{},"version":2}`, "version 2"},
		{"a field it does not know", fileOf(entry("web", a, "known-hosts", ra, `"extra":1,`)), "unknown field"},
		{"a pin that is not 1 of the 5", fileOf(entry("web", a, "trusted", ra, "")), "not known-hosts"},
		{"a host name with an upper-case letter", fileOf(entry("Web", a, "known-hosts", ra, "")), "host name"},
		{"a key that is not ssh-ed25519", fileOf(entry("web", ecdsaLine(t), "known-hosts", ra, "")), "key: it is a"},
		{"a report_key of another type than a report key's", fileOf(entry("web", a, "known-hosts", ecdsaLine(t), "")), "report_key: it is a"},
		{"a host_cert on a first-use pin", fileOf(entry("web", a, "first-use", ra, `"host_cert":"c",`)), "does not vouch"},
		// The clone's line differs by a comment, so a compare of the lines and not of the keys would let it through.
		{"a key that another host holds", fileOf(entry("db", a, "known-hosts", ra, ""), entry("web", a+" clone", "fingerprint", rb, "")), "same key"},
		{"a report_key that another host holds", fileOf(entry("db", a, "known-hosts", ra, ""), entry("web", b, "fingerprint", ra+" clone", "")), "same key"},
		{"a first-use record with no report_key", fileOf(entry("db", a, "first-use", "", "")), "no report_key"},
		{"a fingerprint record with no report_key and no key_doc to hold its floor", fileOf(entry("db", a, "fingerprint", "", "")), "no key_doc"},
		{"a delegate_key that is an ed25519 key", fileOf(entry("web", a, "known-hosts", ra, delegate(ed25519Line(t, 21)))), "delegate_key: it is a"},
		{"a delegate_key that is no key", fileOf(entry("web", a, "known-hosts", ra, delegate("junk"))), "delegate_key"},
		// The clone's line differs by a comment, so a compare of the lines and not of the keys would let it through.
		{"a delegate_key that another host holds", fileOf(entry("db", a, "known-hosts", ra, delegate(d)), entry("web", b, "known-hosts", rb, delegate(d+" clone"))), "same delegate_key"},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			_, err := Load(store(t, r.raw))
			if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), r.want) {
				t.Fatalf("Load = %v, want ErrInvalid containing %q", err, r.want)
			}
		})
	}
}

func TestLoadOfMissingFileHoldsNoHosts(t *testing.T) {
	h, err := Load(t.TempDir())
	if err != nil || h == nil || len(h) != 0 {
		t.Fatalf("Load = %v, %v, want an empty store", h, err)
	}
}

func TestSaveWritesCanonicalJSONAt0600ThatLoadReadsBack(t *testing.T) {
	a, ra, b, rb, c, rc := ed25519Line(t, 1), p384Line(11), ed25519Line(t, 2), p384Line(12), ed25519Line(t, 3), p384Line(13)
	d, e := ecdsaLine(t), ed25519Line(t, 4)
	h := Hosts{
		"web": {Key: a, ReportKey: ra, Pin: PinKnownHosts, EnrolledAt: 7, KeyDoc: &KeptKeyDoc{Doc: "doc", Sig: "sig", Floor: 9}, HostCert: "cert", DelegateKey: d},
		"db":  {Key: b, ReportKey: rb, Pin: PinFirstUse, EnrolledAt: 5, RolledBack: true},
		"app": {Key: c, ReportKey: rc, Pin: PinCode, EnrolledAt: 3, HostCert: "cert-app"},
		"ops": {Key: e, Pin: PinFingerprint, EnrolledAt: 2, KeyDoc: &KeptKeyDoc{Floor: 2}},
	}
	dir := t.TempDir()
	if err := Save(dir, h); err != nil {
		t.Fatal(err)
	}
	raw, err := localstate.ReadFile(filepath.Join(dir, File), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	want := fileOf(
		fmt.Sprintf(`"app":{"enrolled_at":3,"host_cert":"cert-app","key":%q,"pin":"code","report_key":%q}`, c, rc),
		fmt.Sprintf(`"db":{"enrolled_at":5,"key":%q,"pin":"first-use","report_key":%q,"rolled_back":true}`, b, rb),
		fmt.Sprintf(`"ops":{"enrolled_at":2,"key":%q,"key_doc":{"doc":"","floor":2,"sig":""},"pin":"fingerprint"}`, e),
		fmt.Sprintf(`"web":{"delegate_key":%q,"enrolled_at":7,"host_cert":"cert","key":%q,"key_doc":{"doc":"doc","floor":9,"sig":"sig"},"pin":"known-hosts","report_key":%q}`, d, a, ra),
	)
	if string(raw) != want {
		t.Fatalf("file = %s, want %s", raw, want)
	}
	if fi, err := os.Stat(filepath.Join(dir, File)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, %v, want 0600", fi.Mode(), err)
	}
	back, err := Load(dir)
	if err != nil || !reflect.DeepEqual(back, h) {
		t.Fatalf("Load = %v, %v, want %v", back, err, h)
	}
}

func TestSaveRefusesAStoreThatLoadWouldRefuse(t *testing.T) {
	rows := []struct {
		name string
		host Host
	}{
		{"a pin that is not known", Host{Pin: "trusted"}},
		{"a delegate_key that is an ed25519 key", Host{Pin: PinKnownHosts, DelegateKey: ed25519Line(t, 21)}},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			dir := t.TempDir()
			r.host.Key, r.host.ReportKey = ed25519Line(t, 1), ed25519Line(t, 11)
			if err := Save(dir, Hosts{"web": r.host}); !errors.Is(err, ErrInvalid) {
				t.Fatalf("Save = %v, want ErrInvalid", err)
			}
			if _, statErr := os.Stat(filepath.Join(dir, File)); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("a refused Save left a file: %v", statErr)
			}
		})
	}
}

func TestDelegateKeysHoldsOnlyTheRecordsThatHaveOne(t *testing.T) {
	d := ecdsaLine(t)
	h := Hosts{
		"web": {Key: ed25519Line(t, 1), ReportKey: ed25519Line(t, 11), Pin: PinKnownHosts, DelegateKey: d + " web-tpm"},
		"db":  {Key: ed25519Line(t, 2), ReportKey: ed25519Line(t, 12), Pin: PinKnownHosts},
	}
	want, _, _, _, err := ssh.ParseAuthorizedKey([]byte(d))
	if err != nil {
		t.Fatal(err)
	}
	got, err := h.DelegateKeys()
	if err != nil || len(got) != 1 || got["web"] == nil || !bytes.Equal(got["web"].Marshal(), want.Marshal()) {
		t.Fatalf("DelegateKeys = %v, %v, want web's key only", got, err)
	}
	h["db"] = Host{DelegateKey: "junk"}
	if _, err := h.DelegateKeys(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("DelegateKeys of a line that is no key = %v, want ErrInvalid", err)
	}
}

func TestEnrolledListsHostsByNameAndHostCertFindsOne(t *testing.T) {
	h := Hosts{
		"web": {Key: ed25519Line(t, 1), ReportKey: ed25519Line(t, 11), Pin: PinFingerprint, HostCert: "cert-web"},
		"api": {Key: ed25519Line(t, 2), ReportKey: ed25519Line(t, 12), Pin: PinFirstUse},
		"db":  {Key: ed25519Line(t, 3), ReportKey: ed25519Line(t, 13), Pin: PinHostCert},
	}
	var got []string
	for _, e := range h.Enrolled() {
		got = append(got, e.Name)
	}
	if strings.Join(got, " ") != "api db web" {
		t.Fatalf("Enrolled = %v, want api db web", got)
	}
	if h.HostCert("web") != "cert-web" || h.HostCert("api") != "" || h.HostCert("nope") != "" {
		t.Fatal("HostCert did not return web's certificate and nothing for a host with none or an unknown one")
	}
}
