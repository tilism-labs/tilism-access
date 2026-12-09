package hostanchor

import (
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

const workedOffer = `{"addrs":["10.0.0.12","2001:db8::12"],"arch":"amd64","build":"v0.2.0@3f2a9c1e3f2a9c1e3f2a9c1e3f2a9c1e3f2a9c1e","delegate_pub":"ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBO0U1qK4DR5AU8bKKflWrpMMsbbt/1IvS8+WewHWwJgShLeAn6pKcVr2193+D6jUpcV9GIKAgpMfaDeRmkKDils=","ek_issuer":"CN=Infineon OPTIGA(TM) RSA Manufacturing CA 003,OU=OPTIGA(TM) TPM2.0,O=Infineon Technologies AG,C=DE","host_pub":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBG3c9B02GKG5KwL91+XmbQZXmD7Oidj0C2I6UMoiCqV","hostname":"db2","install_user":"ops","krl_listing":true,"os":"linux","report_pub":"ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBIv2Fw8GulN7aoC4EC3wIkL+ijzbltzxZeMf4aqi795Clqe5f2hRYDpd8yCRtBihAjO8PXI2u8gvEdbdFLVul0qd1k67qp0HZNwKZxKbFu6L58AANXMhuYDrLKc9bDV8rA==","root_login":"account","v":1}`

func TestTheWorkedOfferReadsAndWritesBackToItsBytes(t *testing.T) {
	sum := sha256.Sum256([]byte(workedOffer))
	if got := hex.EncodeToString(sum[:]); got != "885cf455b4b53a8a1c411a36d45a49e280d666c073141c6e946c42d2ce3167f2" || len(workedOffer) != 817 {
		t.Fatalf("the worked offer is %d bytes with the SHA-256 %s, which is not the spec's", len(workedOffer), got)
	}
	o, err := DecodeOffer([]byte(workedOffer))
	if err != nil {
		t.Fatal(err)
	}
	if o.Hostname != "db2" || o.InstallUser != "ops" || o.RootLogin != RootAccount || !o.KRLListing || len(o.Addrs) != 2 || o.DelegatePub == nil {
		t.Errorf("DecodeOffer = %+v", o)
	}
	back, err := EncodeOffer(o)
	if err != nil || string(back) != workedOffer {
		t.Errorf("EncodeOffer = %s, %v, want the worked offer", back, err)
	}
}

func TestTheLargestLegalOfferReads(t *testing.T) {
	f := workedFile(t)
	f.Addrs = nil
	for i := range maxOfferAddrs {
		f.Addrs = append(f.Addrs, fmt.Sprintf("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ff%02x", i))
	}
	f.Hostname = strings.Repeat("a", 62) + ".a"
	f.Arch, f.OS = strings.Repeat("a", maxPlatformWord), strings.Repeat("a", maxPlatformWord)
	f.Build, f.EKIssuer = strings.Repeat(`\`, hostreport.MaxBuild), strings.Repeat(`\`, MaxIssuer)
	f.InstallUser, f.KRLListing = strings.Repeat("a", 32), false
	f.RootLogin, f.RootLoginWhy = string(RootBlocked), strings.Repeat(`\`, MaxRootLoginWhy)
	f.CACustody, f.CAPub, f.CARelayPub = hostreport.CustodyFile, keyLine(ecKey(t, elliptic.P384())), keyLine(ecKey(t, elliptic.P384()))
	raw, err := canon.Encode(&f)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 5266 {
		t.Errorf("the largest offer is %d bytes, and hostjoin.md says 5,266", len(raw))
	}
	o, err := DecodeOffer(raw)
	if err != nil {
		t.Fatalf("DecodeOffer of the largest legal offer: %v", err)
	}
	if back, err := EncodeOffer(o); err != nil || string(back) != string(raw) {
		t.Errorf("EncodeOffer = %v, want the bytes that DecodeOffer read", err)
	}
}

func workedFile(t *testing.T) offerFile {
	t.Helper()
	var f offerFile
	if _, err := canon.Decode([]byte(workedOffer), offerLimits, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestDecodeOfferRefusesEachRuleOfItsFieldsWithItsReason(t *testing.T) {
	ed := keyLine(key(t, "other"))
	p384 := keyLine(ecKey(t, elliptic.P384()))
	for _, row := range []struct {
		name   string
		change func(*offerFile)
		want   error
	}{
		{"v 2", func(f *offerFile) { f.V = 2 }, bundle.ErrInvalid},
		{"a host_pub that is not ed25519", func(f *offerFile) { f.HostPub = p384 }, bundle.ErrKey},
		{"a ca_pub in a file that is the report_pub", func(f *offerFile) {
			f.CACustody, f.CAPub, f.CARelayPub = hostreport.CustodyFile, f.ReportPub, p384
		}, bundle.ErrKey},
		{"a report_pub that is no key", func(f *offerFile) { f.ReportPub = "ssh-ed25519 AAAA" }, bundle.ErrKey},
		{"a delegate_pub that is not P-256", func(f *offerFile) { f.DelegatePub = ed }, bundle.ErrKey},
		{"a ca_pub that is the delegate_pub", func(f *offerFile) {
			f.CACustody, f.CAPub, f.CARelayPub = hostreport.CustodyTPM, f.DelegatePub, p384
		}, bundle.ErrKey},
		{"17 addrs", func(f *offerFile) {
			for i := range 15 {
				f.Addrs = append(f.Addrs, fmt.Sprintf("10.0.1.%d", i))
			}
		}, bundle.ErrLimit},
		{"an address in another spelling", func(f *offerFile) { f.Addrs[1] = "2001:DB8::12" }, bundle.ErrName},
		{"an address twice", func(f *offerFile) { f.Addrs[1] = f.Addrs[0] }, bundle.ErrName},
		{"a hostname that is no host name", func(f *offerFile) { f.Hostname = "db_2" }, bundle.ErrName},
		{"an install_user that is no account name", func(f *offerFile) { f.InstallUser = "Ops" }, bundle.ErrName},
		{"an arch in upper case", func(f *offerFile) { f.Arch = "AMD64" }, bundle.ErrInvalid},
		{"an os of 33 bytes", func(f *offerFile) { f.OS = strings.Repeat("a", 33) }, bundle.ErrInvalid},
		{"a build with a control character", func(f *offerFile) { f.Build = "v0.2.0\x1b" }, bundle.ErrInvalid},
		{"an ek_issuer with no delegate_pub", func(f *offerFile) { f.DelegatePub = "" }, bundle.ErrInvalid},
		{"an ek_issuer of 1,025 bytes", func(f *offerFile) { f.EKIssuer = strings.Repeat("a", MaxIssuer+1) }, bundle.ErrInvalid},
		{"a root_login of another value", func(f *offerFile) { f.RootLogin = "sudo" }, bundle.ErrInvalid},
		{"a blocked root_login with no why", func(f *offerFile) { f.RootLogin = string(RootBlocked) }, bundle.ErrInvalid},
		{"a why with root_login account", func(f *offerFile) { f.RootLoginWhy = "AllowUsers" }, bundle.ErrInvalid},
		{"a why of 513 bytes", func(f *offerFile) {
			f.RootLogin, f.RootLoginWhy = string(RootBlocked), strings.Repeat("a", MaxRootLoginWhy+1)
		}, bundle.ErrInvalid},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := workedFile(t)
			row.change(&f)
			raw, err := canon.Encode(&f)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := DecodeOffer(raw); !errors.Is(err, row.want) || !errors.Is(err, ErrOffer) {
				t.Errorf("DecodeOffer = %v, want %v", err, row.want)
			}
		})
	}
	over := strings.Repeat(" ", MaxOffer+1)
	if _, err := DecodeOffer([]byte(over)); !errors.Is(err, bundle.ErrLimit) {
		t.Errorf("DecodeOffer of %d bytes = %v, want ErrLimit", len(over), err)
	}
}
