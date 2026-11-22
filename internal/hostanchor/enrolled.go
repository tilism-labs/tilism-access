package hostanchor

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
)

const EnrolledVersion = 1

// MaxEnrolled is the most bytes an enrol answer may have, with room to spare over the largest legal one. A client reads
// no more than this from a host, whatever it prints.
const MaxEnrolled = 4 << 10

const MaxIssuer = 1024

// A string is limited as written, and an issuer may hold a quote or a backslash, which each take 2 bytes.
var enrolledLimits = canon.Limits{MaxBytes: MaxEnrolled, MaxDepth: 1, MaxKey: 16, MaxString: 2 * MaxIssuer, MaxEntries: 5,
	MaxValues: 6, MaxHeld: 16 << 10}

// ErrEnrolled is an enrol answer that a client must not take. Its text holds only what the host printed as [canon.Quote]
// clips it.
var ErrEnrolled = errors.New("hostanchor: not an enrol answer")

// Enrolled is what `tlmaccess-apply enroll` answers, the 1 declaration that the host encodes and the client decodes.
// HostPub and ReportPub differ, DelegatePub is nil for a host with no TPM, and only a host with a DelegatePub has an
// EKIssuer.
type Enrolled struct {
	HostPub, ReportPub, DelegatePub ssh.PublicKey
	EKIssuer                        string
}

type enrolledFile struct {
	DelegatePub string `bundle:"delegate_pub,omitempty"`
	EKIssuer    string `bundle:"ek_issuer,omitempty"`
	HostPub     string `bundle:"host_pub"`
	ReportPub   string `bundle:"report_pub"`
	V           uint64 `bundle:"v"`
}

// ValidIssuer is whether s may be an enrol answer's ek_issuer: 1 to [MaxIssuer] bytes of printable ASCII. A host asks it
// before it builds its answer, so that an issuer its client would refuse is left out and never fails the enrol.
func ValidIssuer(s string) bool { return names.Text(s, 1, MaxIssuer) }

// DecodeEnrolled reads an enrol answer, without the line end that the host prints after it, and refuses with
// [ErrEnrolled] one that is not canonical, is of another version or breaks a rule of its fields. A host built before the
// delegate key, which has neither delegate field, decodes with a nil DelegatePub.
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
	hostPub, err := keyOfType("host_pub", f.HostPub, ssh.KeyAlgoED25519)
	if err != nil {
		return Enrolled{}, err
	}
	reportPub, err := keyOfType("report_pub", f.ReportPub, ssh.KeyAlgoED25519)
	if err != nil {
		return Enrolled{}, err
	}
	if string(hostPub.Marshal()) == string(reportPub.Marshal()) {
		return Enrolled{}, errors.New("host_pub and report_pub are the same key")
	}
	e := Enrolled{HostPub: hostPub, ReportPub: reportPub, EKIssuer: f.EKIssuer}
	if f.DelegatePub != "" {
		if e.DelegatePub, err = keyOfType("delegate_pub", f.DelegatePub, ssh.KeyAlgoECDSA256); err != nil {
			return Enrolled{}, err
		}
	}
	switch {
	case f.EKIssuer != "" && f.DelegatePub == "":
		return Enrolled{}, errors.New("ek_issuer comes only with a delegate_pub, and there is none")
	case f.EKIssuer != "" && !ValidIssuer(f.EKIssuer):
		return Enrolled{}, fmt.Errorf("ek_issuer is not 1 to %d bytes of printable ASCII", MaxIssuer)
	}
	return e, nil
}

func keyOfType(field, line, algo string) (ssh.PublicKey, error) {
	k, err := names.KeyLine(line)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", field, err)
	}
	if k.Type() != algo {
		return nil, fmt.Errorf("%s is a %s key, and it must be %s", field, canon.Quote([]byte(k.Type())), algo)
	}
	return k, nil
}

// EncodeEnrolled is the bytes of e, which [DecodeEnrolled] reads back as e, with no line end. It refuses what
// DecodeEnrolled would refuse, so that a host never prints an answer that its client must turn away.
func EncodeEnrolled(e Enrolled) ([]byte, error) {
	if e.HostPub == nil || e.ReportPub == nil {
		return nil, fmt.Errorf("%w: a key is missing", ErrEnrolled)
	}
	f := enrolledFile{HostPub: keyLine(e.HostPub), ReportPub: keyLine(e.ReportPub), EKIssuer: e.EKIssuer, V: EnrolledVersion}
	if e.DelegatePub != nil {
		f.DelegatePub = keyLine(e.DelegatePub)
	}
	b, err := canon.Encode(&f)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEnrolled, err)
	}
	if _, err := DecodeEnrolled(b); err != nil {
		return nil, err
	}
	return b, nil
}

func keyLine(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }
