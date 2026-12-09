package hostanchor

import (
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

const EnrolledVersion = 2

// MaxEnrolled is the most bytes an enrol answer may have, with room to spare over the largest legal one. A client reads
// no more than this from a host, whatever it prints.
const MaxEnrolled = 5 << 10

const (
	MaxIssuer       = 1024
	MaxRootLoginWhy = 512
)

// A string is limited as written, and an issuer may hold a quote or a backslash, which each take 2 bytes.
var enrolledLimits = canon.Limits{MaxBytes: MaxEnrolled, MaxDepth: 1, MaxKey: 16, MaxString: 2 * MaxIssuer, MaxEntries: 12,
	MaxValues: 13, MaxHeld: 16 << 10}

// RootLogin is how the owner reaches root on a host, which the host judges by its own sshd.
type RootLogin string

const (
	// RootDirect is a host whose sshd lets root log in with a key.
	RootDirect RootLogin = "direct"
	// RootAccount is a host whose sshd does not, so its policy entry names [names.TilismRootAccount] as its root_account.
	RootAccount RootLogin = "account"
	// RootBlocked is a host on which neither holds, with the host's reason.
	RootBlocked RootLogin = "blocked"
)

// ErrEnrolled is an enrol answer that a client must not take. Its text holds only what the host printed as [canon.Quote]
// clips it.
var ErrEnrolled = errors.New("hostanchor: not an enrol answer")

// Enrolled is what `tlmaccess-apply enroll` answers, the 1 declaration that the host encodes and the client decodes. HostPub and ReportPub
// differ, DelegatePub is nil for a host with no TPM, and only a host with a DelegatePub has an EKIssuer.
type Enrolled struct {
	HostPub, ReportPub, DelegatePub ssh.PublicKey
	CA                              hostreport.CAKeys
	EKIssuer                        string
	RootLogin                       RootLogin
	RootLoginWhy                    string
	InstallUser                     string
	KRLListing                      bool
}

type enrolledFile struct {
	CACustody    string `bundle:"ca_custody,omitempty"`
	CAPub        string `bundle:"ca_pub,omitempty"`
	CARelayPub   string `bundle:"ca_relay_pub,omitempty"`
	DelegatePub  string `bundle:"delegate_pub,omitempty"`
	EKIssuer     string `bundle:"ek_issuer,omitempty"`
	HostPub      string `bundle:"host_pub"`
	InstallUser  string `bundle:"install_user,omitempty"`
	KRLListing   bool   `bundle:"krl_listing"`
	ReportPub    string `bundle:"report_pub"`
	RootLogin    string `bundle:"root_login"`
	RootLoginWhy string `bundle:"root_login_why,omitempty"`
	V            uint64 `bundle:"v"`
}

// ValidIssuer is whether s may be an enrol answer's ek_issuer: 1 to [MaxIssuer] bytes of printable ASCII. A host asks it
// before it builds its answer, so that an issuer its client would refuse is left out and never fails the enrol.
func ValidIssuer(s string) bool { return names.Text(s, 1, MaxIssuer) }

// ValidRootLoginWhy is whether s may be an enrol answer's root_login_why: 1 to [MaxRootLoginWhy] bytes of printable ASCII.
func ValidRootLoginWhy(s string) bool { return names.Text(s, 1, MaxRootLoginWhy) }

// ValidInstallUser is whether s may be an enrol answer's install_user: an account name that is not root, not one that
// [names.RootAccountOnly] keeps for a root account and not one that [names.Reserved] keeps, since the owner's tool may
// make it the user of the host's target.
func ValidInstallUser(s string) bool {
	return names.ValidAccount(s) && s != names.RootAccount && !names.RootAccountOnly(s) && !names.Reserved(s)
}

// DecodeEnrolled reads an enrol answer, without the line end that the host prints after it, and refuses with [ErrEnrolled]
// one that is not canonical, is of another version or breaks a rule of its fields. A host with no TPM, which has neither
// delegate field, decodes with a nil DelegatePub.
func DecodeEnrolled(b []byte) (Enrolled, error) {
	var f enrolledFile
	if _, err := canon.Decode(b, enrolledLimits, &f); err != nil {
		return Enrolled{}, fmt.Errorf("%w: %w", ErrEnrolled, err)
	}
	e, err := f.enrolled()
	if err != nil {
		return Enrolled{}, fmt.Errorf("%w: %w", ErrEnrolled, err)
	}
	return e, nil
}

func (f enrolledFile) enrolled() (Enrolled, error) {
	if f.V != EnrolledVersion {
		return Enrolled{}, fmt.Errorf("format version %d, and this client reads %d", f.V, EnrolledVersion)
	}
	hostPub, err := keyOfRole("host_pub", f.HostPub, names.HostKey)
	if err != nil {
		return Enrolled{}, err
	}
	reportPub, err := keyOfRole("report_pub", f.ReportPub, names.ReportKey)
	if err != nil {
		return Enrolled{}, err
	}
	if string(hostPub.Marshal()) == string(reportPub.Marshal()) {
		return Enrolled{}, errors.New("host_pub and report_pub are the same key")
	}
	e := Enrolled{HostPub: hostPub, ReportPub: reportPub, EKIssuer: f.EKIssuer, RootLogin: RootLogin(f.RootLogin),
		RootLoginWhy: f.RootLoginWhy, InstallUser: f.InstallUser, KRLListing: f.KRLListing}
	if f.DelegatePub != "" {
		if e.DelegatePub, err = keyOfRole("delegate_pub", f.DelegatePub, names.DelegateKey); err != nil {
			return Enrolled{}, err
		}
	}
	if e.CA, err = hostreport.ParseCAKeys(f.CACustody, f.CAPub, f.CARelayPub, hostPub, reportPub, e.DelegatePub); err != nil {
		return Enrolled{}, err
	}
	if err := checkIssuer(f.EKIssuer, f.DelegatePub != ""); err != nil {
		return Enrolled{}, err
	}
	if err := checkRootLogin(e.RootLogin, f.RootLoginWhy); err != nil {
		return Enrolled{}, err
	}
	if f.InstallUser != "" && !ValidInstallUser(f.InstallUser) {
		return Enrolled{}, errors.New("install_user is not an account name that a target may have")
	}
	return e, nil
}

// checkIssuer holds ek_issuer to its grammar and to coming only beside a delegate_pub, for the enrol answer and the offer
// alike. A refusal wraps [bundle.ErrInvalid].
func checkIssuer(issuer string, hasDelegate bool) error {
	switch {
	case issuer != "" && !hasDelegate:
		return canon.Refuse(bundle.ErrInvalid, "ek_issuer comes only with a delegate_pub, and there is none")
	case issuer != "" && !ValidIssuer(issuer):
		return canon.Refuse(bundle.ErrInvalid, "ek_issuer is not 1 to %d bytes of printable ASCII", MaxIssuer)
	}
	return nil
}

// checkRootLogin holds root_login to its 3 values, and root_login_why to its grammar and to being present exactly when root
// login is blocked. A refusal wraps [bundle.ErrInvalid].
func checkRootLogin(how RootLogin, why string) error {
	switch {
	case how != RootDirect && how != RootAccount && how != RootBlocked:
		return canon.Refuse(bundle.ErrInvalid, "root_login %s is not direct, account or blocked", canon.Quote([]byte(how)))
	case (why != "") != (how == RootBlocked):
		return canon.Refuse(bundle.ErrInvalid, "root_login_why is given exactly when root_login is blocked, and root_login is %s", how)
	case why != "" && !ValidRootLoginWhy(why):
		return canon.Refuse(bundle.ErrInvalid, "root_login_why is not 1 to %d bytes of printable ASCII", MaxRootLoginWhy)
	}
	return nil
}

func keyOfRole(field, line string, role names.KeyRole) (ssh.PublicKey, error) {
	k, err := names.KeyLine(line)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", field, err)
	}
	if !role.Allows(k) {
		return nil, fmt.Errorf("%s is a %s key, and it must be %s", field, canon.Quote([]byte(k.Type())), role.Wanted())
	}
	return k, nil
}

// EncodeEnrolled is the bytes of e, which [DecodeEnrolled] reads back as e, with no line end. It refuses what
// DecodeEnrolled would refuse, so that a host never prints an answer that its client must turn away.
func EncodeEnrolled(e Enrolled) ([]byte, error) {
	if e.HostPub == nil || e.ReportPub == nil {
		return nil, fmt.Errorf("%w: a key is missing", ErrEnrolled)
	}
	f := enrolledFile{HostPub: keyLine(e.HostPub), ReportPub: keyLine(e.ReportPub), EKIssuer: e.EKIssuer, RootLogin: string(e.RootLogin),
		RootLoginWhy: e.RootLoginWhy, InstallUser: e.InstallUser, KRLListing: e.KRLListing, V: EnrolledVersion}
	if e.DelegatePub != nil {
		f.DelegatePub = keyLine(e.DelegatePub)
	}
	f.CACustody, f.CAPub, f.CARelayPub = e.CA.Lines()
	b, err := canon.Encode(&f)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEnrolled, err)
	}
	if _, err := DecodeEnrolled(b); err != nil {
		return nil, err
	}
	return b, nil
}

func keyLine(k ssh.PublicKey) string { return hostreport.BareLine(k) }

// keyLines is each of keys as [keyLine] writes it, nil for none, so that an empty list is left out of the canonical form.
func keyLines(keys []ssh.PublicKey) []string {
	var out []string
	for _, k := range keys {
		out = append(out, keyLine(k))
	}
	return out
}
