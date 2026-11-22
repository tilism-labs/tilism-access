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

func TestEncodeEnrolledWritesTheBytesOfEveryHostBuiltBeforeIt(t *testing.T) {
	host, report, delegate := key(t, "host"), key(t, "report"), ecKey(t, elliptic.P256())
	for _, c := range []struct {
		name string
		e    Enrolled
		want string
	}{
		{"a host with no TPM", Enrolled{HostPub: host, ReportPub: report},
			fmt.Sprintf(`{"host_pub":%q,"report_pub":%q,"v":1}`, keyLine(host), keyLine(report))},
		{"a TPM with a certificate", Enrolled{HostPub: host, ReportPub: report, DelegatePub: delegate, EKIssuer: `CN=EK "CA"`},
			fmt.Sprintf(`{"delegate_pub":%q,"ek_issuer":"CN=EK \"CA\"","host_pub":%q,"report_pub":%q,"v":1}`, keyLine(delegate), keyLine(host), keyLine(report))},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := EncodeEnrolled(c.e)
			if err != nil || string(got) != c.want {
				t.Fatalf("EncodeEnrolled = %s, %v, want %s", got, err, c.want)
			}
			back, err := DecodeEnrolled(got)
			if err != nil || keyLine(back.HostPub) != keyLine(c.e.HostPub) || keyLine(back.ReportPub) != keyLine(c.e.ReportPub) ||
				(back.DelegatePub == nil) != (c.e.DelegatePub == nil) || back.EKIssuer != c.e.EKIssuer {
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
		{"no report key", Enrolled{HostPub: host}},
		{"1 key as both", Enrolled{HostPub: host, ReportPub: host}},
		{"a delegate key of another type", Enrolled{HostPub: host, ReportPub: report, DelegatePub: key(t, "delegate")}},
		{"an issuer with no delegate key", Enrolled{HostPub: host, ReportPub: report, EKIssuer: "CN=EK CA"}},
		{"an issuer with a control byte", Enrolled{HostPub: host, ReportPub: report, DelegatePub: delegate, EKIssuer: "CN=EK\aCA"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, err := EncodeEnrolled(c.e); !errors.Is(err, ErrEnrolled) {
				t.Errorf("EncodeEnrolled = %v, want ErrEnrolled", err)
			}
		})
	}
}

func TestDecodeEnrolledHoldsTheDelegateFieldsToTheirRules(t *testing.T) {
	host, report := keyLine(key(t, "host")), keyLine(key(t, "report"))
	p256, p384 := keyLine(ecKey(t, elliptic.P256())), keyLine(ecKey(t, elliptic.P384()))
	answer := func(fields string) string {
		return fmt.Sprintf(`{%s"host_pub":%q,"report_pub":%q,"v":1}`, fields, host, report)
	}
	for _, c := range []struct {
		name string
		raw  string
		ok   bool
	}{
		{"the 3 fields of a host built before the delegate key", answer(``), true},
		{"a delegate key and the longest issuer", answer(fmt.Sprintf(`"delegate_pub":%q,"ek_issuer":%q,`, p256, strings.Repeat(`\"`, MaxIssuer/2))), true},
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
