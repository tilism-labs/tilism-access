package login

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const tenant = "123e4567-e89b-42d3-a456-426614174000"

var epoch = time.Unix(1_800_000_000, 0)

func edSigner(n int) ssh.Signer {
	seed := sha256.Sum256(binary.BigEndian.AppendUint32([]byte("tlmaccess login test key "), uint32(n))) //nolint:gosec // n is a small test number
	s, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed[:]))
	if err != nil {
		panic(err)
	}
	return s
}

func keyLine(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }

func entries[V any](pairs ...policydoc.Entry[V]) policydoc.Entries[V] {
	e, err := policydoc.NewEntries(pairs...)
	if err != nil {
		panic(err)
	}
	return e
}

func hostEntry(name string, h policydoc.Host) policydoc.Entry[policydoc.Host] {
	return policydoc.Entry[policydoc.Host]{Name: name, Value: h}
}

func owner(account, on string) policydoc.Grant {
	return policydoc.Grant{Who: policydoc.OwnerWho, As: account, On: on}
}

func docOf(t *testing.T, hosts []policydoc.Entry[policydoc.Host], grants ...policydoc.Grant) policydoc.Doc {
	t.Helper()
	d := policydoc.Doc{
		Tenant: tenant, Version: 1, Expires: epoch.Unix() + 7*24*3600,
		AdminKeys:      policydoc.NewList(policydoc.AdminKey{Key: keyLine(edSigner(1).PublicKey()), Label: "mac", Kind: signer.StorageSoftware}),
		AdminThreshold: 1,
		Hosts:          entries(hosts...),
		Agents:         entries(policydoc.Entry[policydoc.Agent]{Name: "agent-m", Value: policydoc.Agent{Key: keyLine(edSigner(9).PublicKey())}}),
		Grants:         policydoc.NewList(grants...),
	}
	return parsed(t, d)
}

func parsed(t *testing.T, d policydoc.Doc) policydoc.Doc {
	t.Helper()
	raw, err := policydoc.Encode(&d)
	if err != nil {
		t.Fatal(err)
	}
	draft, err := policydoc.ParseDraft(raw)
	if err != nil {
		t.Fatal(err)
	}
	return draft.DraftDoc()
}

func webHosts() []policydoc.Entry[policydoc.Host] {
	return []policydoc.Entry[policydoc.Host]{
		hostEntry("web1", policydoc.Host{Tags: policydoc.NewList("web")}),
		hostEntry("web2", policydoc.Host{Tags: policydoc.NewList("web")}),
		hostEntry("db1", policydoc.Host{Tags: policydoc.NewList("db"), RootAccount: "rescue", Target: "ops@db1.example.test"}),
	}
}

func manyHosts(n int) []policydoc.Entry[policydoc.Host] {
	hosts := make([]policydoc.Entry[policydoc.Host], n)
	for i := range hosts {
		hosts[i] = hostEntry(fmt.Sprintf("h%04d", i), policydoc.Host{})
	}
	return hosts
}

func logins(account string, servers ...string) []string {
	var out []string
	for _, s := range servers {
		out = append(out, account+"@"+s)
	}
	return out
}

func lifeOf(d time.Duration) *time.Duration { return &d }

func TestBuildMakesTheLoginCertificateOfSignerMD(t *testing.T) {
	const validAfter = 1_800_000_000 - 60
	admin, login := edSigner(1).PublicKey(), edSigner(3).PublicKey()
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecPub, err := ssh.NewPublicKey(&ecKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	endingAt := func(secondsAfterEpoch int64) policydoc.Doc {
		d := docOf(t, webHosts(), owner("ops", "*"))
		d.Expires = epoch.Unix() + secondsAfterEpoch
		return d
	}
	agentOnly := policydoc.Grant{Who: "agent-m", As: "ops", On: "*", Approval: "required", Max: 600}
	all := logins("ops", "db1", "web1", "web2")
	tests := []struct {
		name   string
		doc    *policydoc.Doc
		key    ssh.PublicKey
		noKey  bool
		now    time.Time
		life   *time.Duration
		want   []string
		before int64
		err    error
		says   string
	}{
		{name: "as ops on * over 3 servers", want: logins("ops", "db1", "web1", "web2")},
		{name: "a root account on db1 gives root on web1 and web2 and the account on db1, and no root on db1",
			doc:  ptr(docOf(t, webHosts(), owner("root", "*"), owner("rescue", "db1"))),
			want: []string{"rescue@db1", "root@web1", "root@web2"}},
		{name: "a tag and a name cover only those servers",
			doc:  ptr(docOf(t, append(webHosts(), hostEntry("db2", policydoc.Host{Tags: policydoc.NewList("db")})), owner("ops", "tag:web"), owner("ops", "db1"))),
			want: all},
		{name: "2 grants that give ops@web1 give it once", doc: ptr(docOf(t, webHosts(), owner("ops", "web1"), owner("ops", "tag:web"))),
			want: logins("ops", "web1", "web2")},
		{name: "only an agent's approval grant gives no login", doc: ptr(docOf(t, webHosts(), agentOnly)), err: ErrNoLogins},
		{name: "257 servers give 257 logins, which no certificate holds", doc: ptr(docOf(t, manyHosts(257), owner("ops", "*"))), err: ErrTooManyLogins, says: "257"},
		{name: "256 servers give the most that a certificate holds", doc: ptr(docOf(t, manyHosts(256), owner("ops", "*"))), want: logins("ops", func() []string {
			var servers []string
			for i := range 256 {
				servers = append(servers, fmt.Sprintf("h%04d", i))
			}
			return servers
		}()...)},
		{name: "0 hours is refused", life: lifeOf(0), err: ErrInvalid},
		{name: "13 hours is refused", life: lifeOf(13 * time.Hour), err: ErrInvalid},
		{name: "an hour and a half is not a whole number of hours", life: lifeOf(90 * time.Minute), err: ErrInvalid},
		{name: "12 hours end exactly 43,200 seconds after valid_after", life: lifeOf(12 * time.Hour), want: all, before: validAfter + 43_200},
		{name: "1 hour is the shortest", life: lifeOf(time.Hour), want: all, before: validAfter + 3_600},
		{name: "a head that ends in 1 hour ends the login with it", doc: ptr(endingAt(3600)), want: all, before: epoch.Unix() + 3600},
		{name: "now at the end of the head is refused", doc: ptr(endingAt(0)), err: policydoc.ErrExpired},
		{name: "now after the end of the head is refused", doc: ptr(endingAt(-1)), err: policydoc.ErrExpired},
		{name: "the login key is the key that signs", key: admin, err: ErrInvalid},
		{name: "an ecdsa login key is refused", key: ecPub, err: ErrInvalid},
		{name: "no login key is refused", noKey: true, err: ErrInvalid},
		{name: "a clock before 1970 is refused", now: time.Unix(30, 0), err: ErrInvalid},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			doc := docOf(t, webHosts(), owner("ops", "*"))
			if tc.doc != nil {
				doc = *tc.doc
			}
			key, now, life := cmpKey(tc.key, login), tc.now, 12*time.Hour
			if tc.noKey {
				key = nil
			}
			if now.IsZero() {
				now = epoch
			}
			if tc.life != nil {
				life = *tc.life
			}
			cert, err := Build(doc, key, admin, now, life)
			if tc.err != nil {
				if !errors.Is(err, tc.err) || cert != nil || !strings.Contains(err.Error(), tc.says) {
					t.Fatalf("Build = %v, %v; want an error that is %v and says %q", cert, err, tc.err, tc.says)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(cert.ValidPrincipals, tc.want) {
				t.Errorf("principals %q, want %q", cert.ValidPrincipals, tc.want)
			}
			if tc.before != 0 && (cert.ValidAfter != validAfter || cert.ValidBefore != uint64(tc.before)) { //nolint:gosec // G115: a test value
				t.Errorf("valid from %d to %d, want from %d to %d", cert.ValidAfter, cert.ValidBefore, validAfter, tc.before)
			}
			if cert.CertType != ssh.UserCert || cert.KeyId != policydoc.OwnerLoginKeyID || len(cert.CriticalOptions) != 0 ||
				!maps.Equal(cert.Extensions, map[string]string{"permit-pty": ""}) || cert.Serial == 0 || len(cert.Reserved) != 0 {
				t.Errorf("not the profile of signer.md: type %d, key ID %q, critical options %v, extensions %v, serial %d, reserved %v",
					cert.CertType, cert.KeyId, cert.CriticalOptions, cert.Extensions, cert.Serial, cert.Reserved)
			}
		})
	}
}

func ptr[T any](v T) *T { return &v }

func cmpKey(key, fallback ssh.PublicKey) ssh.PublicKey {
	if key == nil {
		return fallback
	}
	return key
}

type zerosThen struct {
	zeros int
	next  []byte
}

func (r *zerosThen) Read(p []byte) (int, error) {
	if r.zeros > 0 {
		r.zeros--
		clear(p)
		return len(p), nil
	}
	if len(r.next) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.next)
	r.next = r.next[n:]
	return n, nil
}

func TestNewSerialNeverGivesZeroAndDoesNotLoopOnASourceThatOnlyGivesIt(t *testing.T) {
	seven := []byte{0, 0, 0, 0, 0, 0, 0, 7}
	tests := []struct {
		name string
		r    io.Reader
		want uint64
		fail bool
	}{
		{"a serial that is not 0 is kept", &zerosThen{next: seven}, 7, false},
		{"8 zero bytes are drawn again", &zerosThen{zeros: 3, next: seven}, 7, false},
		{"a source that only gives zeros is refused", &zerosThen{zeros: 100, next: seven}, 0, true},
		{"a source that ends is refused", &zerosThen{}, 0, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := newSerial(tc.r)
			if (err != nil) != tc.fail || got != tc.want {
				t.Errorf("newSerial = %d, %v; want %d, failing %v", got, err, tc.want, tc.fail)
			}
		})
	}
}
