package hostanchor

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

func ecKey(t *testing.T, curve elliptic.Curve) ssh.PublicKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func TestEncodeEnrolledWritesCanonicalBytesThatDecodeBack(t *testing.T) {
	host, report, delegate := key(t, "host"), key(t, "report"), ecKey(t, elliptic.P256())
	ca, relay := key(t, "ca"), key(t, "relay")
	for _, c := range []struct {
		name string
		e    Enrolled
		want string
	}{
		{"a host with no TPM whose sshd lets root in", Enrolled{HostPub: host, ReportPub: report, RootLogin: RootDirect, KRLListing: true},
			fmt.Sprintf(`{"host_pub":%q,"krl_listing":true,"report_pub":%q,"root_login":"direct","v":2}`, keyLine(host), keyLine(report))},
		{"a TPM with a certificate, on a host that only tlmaccess-root reaches, enrolled under sudo",
			Enrolled{HostPub: host, ReportPub: report, DelegatePub: delegate, EKIssuer: `CN=EK "CA"`, RootLogin: RootAccount, InstallUser: "aarajh", KRLListing: true},
			fmt.Sprintf(`{"delegate_pub":%q,"ek_issuer":"CN=EK \"CA\"","host_pub":%q,"install_user":"aarajh","krl_listing":true,"report_pub":%q,"root_login":"account","v":2}`,
				keyLine(delegate), keyLine(host), keyLine(report))},
		{"a host that blocks both, whose ssh-keygen lists no KRL", Enrolled{HostPub: host, ReportPub: report, RootLogin: RootBlocked, RootLoginWhy: "AllowUsers does not list it"},
			fmt.Sprintf(`{"host_pub":%q,"krl_listing":false,"report_pub":%q,"root_login":"blocked","root_login_why":"AllowUsers does not list it","v":2}`, keyLine(host), keyLine(report))},
		{"a host with no TPM that holds a routine CA pair in a file",
			Enrolled{HostPub: host, ReportPub: report, CA: hostreport.CAKeys{Custody: hostreport.CustodyFile, Pub: ca, RelayPub: relay}, RootLogin: RootDirect},
			fmt.Sprintf(`{"ca_custody":"file","ca_pub":%q,"ca_relay_pub":%q,"host_pub":%q,"krl_listing":false,"report_pub":%q,"root_login":"direct","v":2}`,
				keyLine(ca), keyLine(relay), keyLine(host), keyLine(report))},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := EncodeEnrolled(c.e)
			if err != nil || string(got) != c.want {
				t.Fatalf("EncodeEnrolled = %s, %v, want %s", got, err, c.want)
			}
			back, err := DecodeEnrolled(got)
			if err != nil || keyLine(back.HostPub) != keyLine(c.e.HostPub) || keyLine(back.ReportPub) != keyLine(c.e.ReportPub) ||
				(back.DelegatePub == nil) != (c.e.DelegatePub == nil) || back.EKIssuer != c.e.EKIssuer || back.RootLogin != c.e.RootLogin ||
				back.RootLoginWhy != c.e.RootLoginWhy || back.InstallUser != c.e.InstallUser || back.KRLListing != c.e.KRLListing ||
				back.CA.Custody != c.e.CA.Custody || back.CA.Held() != c.e.CA.Held() {
				t.Errorf("DecodeEnrolled = %+v, %v, want %+v back", back, err, c.e)
			}
		})
	}
}

func TestEncodeEnrolledRefusesAnAnswerThatAClientTurnsAway(t *testing.T) {
	host, report, delegate := key(t, "host"), key(t, "report"), ecKey(t, elliptic.P256())
	for _, c := range []struct {
		name string
		e    Enrolled
	}{
		{"no report key", Enrolled{HostPub: host, RootLogin: RootDirect}},
		{"1 key as both", Enrolled{HostPub: host, ReportPub: host, RootLogin: RootDirect}},
		{"a delegate key of another type", Enrolled{HostPub: host, ReportPub: report, DelegatePub: key(t, "delegate"), RootLogin: RootDirect}},
		{"an issuer with no delegate key", Enrolled{HostPub: host, ReportPub: report, EKIssuer: "CN=EK CA", RootLogin: RootDirect}},
		{"an issuer with a control byte", Enrolled{HostPub: host, ReportPub: report, DelegatePub: delegate, EKIssuer: "CN=EK\aCA", RootLogin: RootDirect}},
		{"no root login", Enrolled{HostPub: host, ReportPub: report}},
		{"a routine CA key that is the host key", Enrolled{HostPub: host, ReportPub: report, RootLogin: RootDirect,
			CA: hostreport.CAKeys{Custody: hostreport.CustodyFile, Pub: host, RelayPub: key(t, "relay")}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, err := EncodeEnrolled(c.e); !errors.Is(err, ErrEnrolled) {
				t.Errorf("EncodeEnrolled = %v, want ErrEnrolled", err)
			}
		})
	}
}

func TestDecodeEnrolledHoldsEachFieldToItsRules(t *testing.T) {
	host, report := keyLine(key(t, "host")), keyLine(key(t, "report"))
	p256, p384 := keyLine(ecKey(t, elliptic.P256())), keyLine(ecKey(t, elliptic.P384()))
	answerAs := func(fields, install, rootLogin string) string {
		return fmt.Sprintf(`{%s"host_pub":%q,%s"krl_listing":true,"report_pub":%q,%s"v":2}`, fields, host, install, report, rootLogin)
	}
	answer := func(fields string) string { return answerAs(fields, ``, `"root_login":"direct",`) }
	longest := fmt.Sprintf(`"delegate_pub":%q,"ek_issuer":%q,`, p256, strings.Repeat(`\"`, MaxIssuer/2))
	for _, c := range []struct {
		name string
		raw  string
		ok   bool
	}{
		{"the fields of a host with no TPM", answer(``), true},
		{"a delegate key, the longest issuer and the longest reason", answerAs(longest, ``, fmt.Sprintf(`"root_login":"blocked","root_login_why":%q,`, strings.Repeat(`"`, MaxRootLoginWhy))), true},
		{"an install user", answerAs(``, `"install_user":"aarajh",`, `"root_login":"direct",`), true},
		{"a root_login that is none of the 3", answerAs(``, ``, `"root_login":"sudo",`), false},
		{"a reason beside a root login that is not blocked", answerAs(``, ``, `"root_login":"account","root_login_why":"no",`), false},
		{"a reason over the cap", answerAs(``, ``, fmt.Sprintf(`"root_login":"blocked","root_login_why":%q,`, strings.Repeat("a", MaxRootLoginWhy+1))), false},
		{"an install user that is root", answerAs(``, `"install_user":"root",`, `"root_login":"direct",`), false},
		{"an install user that is Tilism Access's root account", answerAs(``, `"install_user":"tlmaccess-root",`, `"root_login":"account",`), false},
		{"a delegate key with no issuer", answer(fmt.Sprintf(`"delegate_pub":%q,`, p256)), true},
		{"a delegate key of another type", answer(fmt.Sprintf(`"delegate_pub":%q,`, report)), false},
		{"a delegate key on another curve", answer(fmt.Sprintf(`"delegate_pub":%q,`, p384)), false},
		{"a delegate key and another line after it", answer(fmt.Sprintf(`"delegate_pub":%q,`, p256+"\n"+p256)), false},
		{"an issuer with no delegate key", answer(`"ek_issuer":"CN=EK CA",`), false},
		{"an empty issuer", answer(fmt.Sprintf(`"delegate_pub":%q,"ek_issuer":"",`, p256)), false},
		{"an issuer over the cap", answer(fmt.Sprintf(`"delegate_pub":%q,"ek_issuer":%q,`, p256, strings.Repeat("a", MaxIssuer+1))), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := DecodeEnrolled([]byte(c.raw))
			if c.ok != (err == nil) || (err != nil && !errors.Is(err, ErrEnrolled)) {
				t.Errorf("DecodeEnrolled = %v, want ok %v", err, c.ok)
			}
		})
	}
}
