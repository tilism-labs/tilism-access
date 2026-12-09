package hostcert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

const (
	tenant = "123e4567-e89b-42d3-a456-426614174000"
	host   = "web1.example.test"
)

func reportKey(t testing.TB) keyPair {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return keyPair{signer, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))}
}

func TestNewKeyDocBuildsWhatTheReaderReadsBack(t *testing.T) {
	report := reportKey(t)
	raw, err := NewKeyDoc(tenant, host, report.pub(), now)
	if err != nil {
		t.Fatal(err)
	}
	got, err := hostreport.DecodeKeyDoc(raw)
	want := hostreport.KeyDoc{Host: host, Key: report.line, Tenant: tenant, TS: uint64(now.Unix())} //nolint:gosec // G115: now is positive
	if err != nil || got != want {
		t.Fatalf("DecodeKeyDoc = %+v, %v, want %+v", got, err, want)
	}
}

func TestNewKeyDocRefuses(t *testing.T) {
	other := newKey(t, "report").pub()
	report := reportKey(t).pub()
	for _, tc := range []struct {
		name   string
		tenant string
		host   string
		key    ssh.PublicKey
		now    time.Time
	}{
		{"a report key of another type than a report key's", tenant, host, other, now},
		{"no report key", tenant, host, nil, now},
		{"a tenant that is not a tenant ID", "bad tenant", host, report, now},
		{"a host outside the host name grammar", tenant, "web 1", report, now},
		{"a clock before 1970", tenant, host, report, time.Unix(-1, 0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := NewKeyDoc(tc.tenant, tc.host, tc.key, tc.now)
			if !errors.Is(err, ErrKeyDoc) || raw != nil {
				t.Fatalf("NewKeyDoc = %q, %v, want no bytes and ErrKeyDoc", raw, err)
			}
		})
	}
}
