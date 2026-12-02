package hostanchor

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const OfferVersion = 1

const MaxOffer = 8192

const maxOfferAddrs = 16

// The caps for the offer. A string is limited as written, so an ek_issuer of 1,024 backslashes is 2,048 bytes, and the
// cap on entries is not the rule of at most 16 addrs, which [checkAddrs] holds.
var offerLimits = canon.Limits{MaxBytes: MaxOffer, MaxDepth: 2, MaxKey: 16, MaxString: 2 * MaxIssuer, MaxEntries: 17,
	MaxValues: 34, MaxHeld: 64 << 10}

const maxPlatformWord = 32

// ErrOffer is an offer that the owner's device must not take. It wraps the reason of the rule that the offer breaks:
// [bundle.ErrLimit], [bundle.ErrName], [bundle.ErrKey], [bundle.ErrInvalid] or a refusal of canonical form. Its text
// quotes the server's text only through [canon.Quote].
var ErrOffer = errors.New("hostanchor: not an offer of a server join")

// Offer is what a server says of itself in message 1 of a join, once it has passed every rule of its fields. It is the
// server's own word: only a Ta that verifies shows that the server holding the code sent it.
type Offer struct {
	Addrs                           []string
	Arch, OS, Build                 string
	HostPub, ReportPub, DelegatePub ssh.PublicKey
	CA                              hostreport.CAKeys
	EKIssuer, Hostname, InstallUser string
	KRLListing                      bool
	RootLogin                       RootLogin
	RootLoginWhy                    string
}

type offerFile struct {
	Addrs        []string `bundle:"addrs,omitempty"`
	Arch         string   `bundle:"arch"`
	Build        string   `bundle:"build"`
	CACustody    string   `bundle:"ca_custody,omitempty"`
	CAPub        string   `bundle:"ca_pub,omitempty"`
	CARelayPub   string   `bundle:"ca_relay_pub,omitempty"`
	DelegatePub  string   `bundle:"delegate_pub,omitempty"`
	EKIssuer     string   `bundle:"ek_issuer,omitempty"`
	HostPub      string   `bundle:"host_pub"`
	Hostname     string   `bundle:"hostname,omitempty"`
	InstallUser  string   `bundle:"install_user,omitempty"`
	KRLListing   bool     `bundle:"krl_listing"`
	OS           string   `bundle:"os"`
	ReportPub    string   `bundle:"report_pub"`
	RootLogin    string   `bundle:"root_login"`
	RootLoginWhy string   `bundle:"root_login_why,omitempty"`
	V            uint64   `bundle:"v"`
}

// DecodeOffer reads the offer of message 1 and refuses with [ErrOffer] one over [MaxOffer] bytes before any field is read,
// over a cap, not canonical, or breaking a rule of its fields. It checks the offer alone, so a key that another server
// holds is the caller's check.
func DecodeOffer(raw []byte) (Offer, error) {
	var f offerFile
	if _, err := canon.Decode(raw, offerLimits, &f); err != nil {
		return Offer{}, fmt.Errorf("%w: %w", ErrOffer, err)
	}
	o, err := f.offer()
	if err != nil {
		return Offer{}, fmt.Errorf("%w: %w", ErrOffer, err)
	}
	return o, nil
}

func (f offerFile) offer() (Offer, error) {
	if f.V != OfferVersion {
		return Offer{}, canon.Refuse(bundle.ErrInvalid, "format version %d, and this device reads %d", f.V, OfferVersion)
	}
	o := Offer{Addrs: f.Addrs, Arch: f.Arch, OS: f.OS, Build: f.Build, EKIssuer: f.EKIssuer, Hostname: f.Hostname,
		InstallUser: f.InstallUser, KRLListing: f.KRLListing, RootLogin: RootLogin(f.RootLogin), RootLoginWhy: f.RootLoginWhy}
	var err error
	if o.HostPub, err = hostreport.BareKey("host_pub", f.HostPub, ssh.KeyAlgoED25519); err != nil {
		return Offer{}, err
	}
	if o.ReportPub, err = hostreport.BareKey("report_pub", f.ReportPub, ssh.KeyAlgoED25519); err != nil {
		return Offer{}, err
	}
	if string(o.HostPub.Marshal()) == string(o.ReportPub.Marshal()) {
		return Offer{}, canon.Refuse(bundle.ErrKey, "report_pub is the host_pub")
	}
	if f.DelegatePub != "" {
		if o.DelegatePub, err = hostreport.BareKey("delegate_pub", f.DelegatePub, ssh.KeyAlgoECDSA256); err != nil {
			return Offer{}, err
		}
	}
	if o.CA, err = hostreport.ParseCAKeys(f.CACustody, f.CAPub, f.CARelayPub, o.HostPub, o.ReportPub, o.DelegatePub); err != nil {
		return Offer{}, err
	}
	if err := f.checkText(); err != nil {
		return Offer{}, err
	}
	return o, nil
}

func (f offerFile) checkText() error {
	if err := checkAddrs(f.Addrs); err != nil {
		return err
	}
	switch {
	case f.Hostname != "" && !names.ValidHost(f.Hostname):
		return canon.Refuse(bundle.ErrName, "hostname %s is not a host name", canon.Quote([]byte(f.Hostname)))
	case f.InstallUser != "" && !names.ValidAccount(f.InstallUser):
		return canon.Refuse(bundle.ErrName, "install_user %s is not an account name", canon.Quote([]byte(f.InstallUser)))
	case !platformWord(f.Arch):
		return canon.Refuse(bundle.ErrInvalid, "arch %s is not 1 to %d lower-case letters and digits", canon.Quote([]byte(f.Arch)), maxPlatformWord)
	case !platformWord(f.OS):
		return canon.Refuse(bundle.ErrInvalid, "os %s is not 1 to %d lower-case letters and digits", canon.Quote([]byte(f.OS)), maxPlatformWord)
	case !hostreport.ValidBuild(f.Build):
		return canon.Refuse(bundle.ErrInvalid, "build is not 1 to %d printable characters", hostreport.MaxBuild)
	}
	if err := checkIssuer(f.EKIssuer, f.DelegatePub != ""); err != nil {
		return err
	}
	return checkRootLogin(RootLogin(f.RootLogin), f.RootLoginWhy)
}

// checkAddrs holds addrs to its rule: at most [maxOfferAddrs], which is [bundle.ErrLimit], and each an address in its one
// spelling, none twice. The decoder's cap on entries stops a longer list after its 17th.
func checkAddrs(addrs []string) error {
	if len(addrs) > maxOfferAddrs {
		return canon.Refuse(bundle.ErrLimit, "addrs holds %d addresses, over %d", len(addrs), maxOfferAddrs)
	}
	seen := make(map[string]bool, len(addrs))
	for _, a := range addrs {
		switch {
		case !policydoc.ValidAddr(a):
			return canon.Refuse(bundle.ErrName, "addrs holds %s, which is not an address", canon.Quote([]byte(a)))
		case seen[a]:
			return canon.Refuse(bundle.ErrName, "addrs holds %s twice", canon.Quote([]byte(a)))
		}
		seen[a] = true
	}
	return nil
}

func platformWord(s string) bool {
	return len(s) >= 1 && len(s) <= maxPlatformWord && !strings.ContainsFunc(s, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9')
	})
}

// EncodeOffer is the bytes of o, which [DecodeOffer] reads back as o. It refuses what DecodeOffer would refuse, so that a
// server never sends an offer that the owner's device must turn away.
func EncodeOffer(o Offer) ([]byte, error) {
	if o.HostPub == nil || o.ReportPub == nil {
		return nil, fmt.Errorf("%w: a key is missing", ErrOffer)
	}
	f := offerFile{Addrs: o.Addrs, Arch: o.Arch, Build: o.Build, EKIssuer: o.EKIssuer, HostPub: keyLine(o.HostPub), Hostname: o.Hostname,
		InstallUser: o.InstallUser, KRLListing: o.KRLListing, OS: o.OS, ReportPub: keyLine(o.ReportPub), RootLogin: string(o.RootLogin),
		RootLoginWhy: o.RootLoginWhy, V: OfferVersion}
	if o.DelegatePub != nil {
		f.DelegatePub = keyLine(o.DelegatePub)
	}
	f.CACustody, f.CAPub, f.CARelayPub = o.CA.Lines()
	b, err := canon.Encode(&f)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrOffer, err)
	}
	if _, err := DecodeOffer(b); err != nil {
		return nil, err
	}
	return b, nil
}
