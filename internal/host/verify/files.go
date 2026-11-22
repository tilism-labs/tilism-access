package verify

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// maxReplaced is how many hashes replaced.json may hold. An owner document adds one only when it replaces a delegated
// one, so the cap is far above any host's history.
const maxReplaced = 1 << 16

var (
	appliedLimits   = canon.Limits{MaxBytes: 8 << 20, MaxDepth: 3, MaxKey: 16, MaxString: 6 << 20, MaxEntries: sshsig.MaxSignatures, MaxValues: 64, MaxHeld: 16 << 20}
	recordLimits    = canon.Limits{MaxBytes: 192 << 10, MaxDepth: 3, MaxKey: 16, MaxString: 128 << 10, MaxEntries: sshsig.MaxSignatures, MaxValues: 64, MaxHeld: 2 << 20}
	enrolmentLimits = canon.Limits{MaxBytes: 256 << 10, MaxDepth: 2, MaxKey: 16, MaxString: bundle.MaxString, MaxEntries: sshsig.MaxSignatures, MaxValues: 32, MaxHeld: 1 << 20}
	floorLimits     = canon.Limits{MaxBytes: 64, MaxDepth: 1, MaxKey: 16, MaxString: 8, MaxEntries: 1, MaxValues: 2, MaxHeld: 1 << 10}
	replacedLimits  = canon.Limits{MaxBytes: 8 << 20, MaxDepth: 2, MaxKey: 16, MaxString: 80, MaxEntries: maxReplaced, MaxValues: maxReplaced + 2, MaxHeld: 16 << 20}
)

// signedFile is what applied.json and a record file both hold of a signed object. Bytes travel as base64, since a record
// that verified and did not parse is kept as it came, and those bytes need not be text.
type signedFile struct {
	Namespace string   `bundle:"namespace"`
	Raw       string   `bundle:"raw"`
	Signers   []string `bundle:"signers"`
	Sigs      []string `bundle:"sigs"`
}

func packSigned(s Signed, namespace string, signers []ssh.PublicKey) signedFile {
	f := signedFile{Namespace: namespace, Raw: base64.StdEncoding.EncodeToString(s.Raw)}
	for _, k := range signers {
		f.Signers = append(f.Signers, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))))
	}
	for _, sig := range s.Sigs {
		f.Sigs = append(f.Sigs, base64.StdEncoding.EncodeToString(sig))
	}
	return f
}

func (f signedFile) unpack(namespaces []string) (Signed, []ssh.PublicKey, error) {
	if !slices.Contains(namespaces, f.Namespace) {
		return Signed{}, nil, fmt.Errorf("namespace %s is not one that the file holds", canon.Quote([]byte(f.Namespace)))
	}
	var s Signed
	var err error
	if s.Raw, err = base64.StdEncoding.Strict().DecodeString(f.Raw); err != nil {
		return Signed{}, nil, errors.New("raw is not base64")
	}
	for _, enc := range f.Sigs {
		sig, err := base64.StdEncoding.Strict().DecodeString(enc)
		if err != nil {
			return Signed{}, nil, errors.New("a signature is not base64")
		}
		s.Sigs = append(s.Sigs, sig)
	}
	keys := make([]ssh.PublicKey, len(f.Signers))
	for i, line := range f.Signers {
		if keys[i], err = names.KeyLine(line); err != nil {
			return Signed{}, nil, fmt.Errorf("signer %d: %w", i, err)
		}
	}
	return s, keys, nil
}

// appliedFile is applied.json: the grants document that the host runs, and what shows that it is the document that
// verified.
type appliedFile struct {
	Doc     signedFile `bundle:"doc"`
	Hash    string     `bundle:"hash"`
	Version uint64     `bundle:"version,decimal"`
}

var grantsNamespaces = []string{bundle.NamespaceGrants, bundle.NamespaceGrantsDelegated}

// EncodeApplied is the bytes of state/applied.json for doc, as it arrived in s. It refuses a doc that is not the object of
// s.Raw, or not a grants document, since the file would then fail its own reader.
func EncodeApplied(s Signed, doc bundle.Parsed) ([]byte, error) {
	f, err := newAppliedFile(s, doc)
	if err != nil {
		return nil, err
	}
	return canon.Encode(&f)
}

func newAppliedFile(s Signed, doc bundle.Parsed) (appliedFile, error) {
	g, ok := doc.Grants()
	if !ok || doc.Hash() != bundle.RecordID(s.Raw) {
		return appliedFile{}, errors.New("verify: the bytes are not the grants document that was verified")
	}
	return appliedFile{Doc: packSigned(s, doc.Namespace(), doc.Keys()), Hash: doc.Hash(), Version: g.Version}, nil
}

// DecodeApplied is the document that state/applied.json holds, after checks that the file decodes, its bytes have the
// hash it states, its kept signatures verify under its kept signers, and the bytes parse as a grants document of the
// stated version. A partly written or edited file fails one of them, so it never applies.
func DecodeApplied(ctx context.Context, v sigdoc.Verifier, b []byte) (bundle.Parsed, error) {
	var f appliedFile
	if _, err := canon.Decode(b, appliedLimits, &f); err != nil {
		return bundle.Parsed{}, err
	}
	_, doc, err := f.decode(ctx, v)
	return doc, err
}

func (f appliedFile) decode(ctx context.Context, v sigdoc.Verifier) (Signed, bundle.Parsed, error) {
	s, signers, err := f.Doc.unpack(grantsNamespaces)
	if err != nil {
		return Signed{}, bundle.Parsed{}, err
	}
	if bundle.RecordID(s.Raw) != f.Hash {
		return Signed{}, bundle.Parsed{}, errors.New("the bytes do not have the hash that the file states")
	}
	verified, err := v.VerifyAll(ctx, signers, f.Doc.Namespace, s.Raw, s.Sigs, len(signers))
	if err != nil {
		return Signed{}, bundle.Parsed{}, fmt.Errorf("the signatures do not verify: %w", err)
	}
	doc, err := bundle.Parse(verified)
	if err != nil {
		return Signed{}, bundle.Parsed{}, err
	}
	if g, ok := doc.Grants(); !ok || g.Version != f.Version {
		return Signed{}, bundle.Parsed{}, errors.New("the document is not at the version that the file states")
	}
	return s, doc, nil
}

// Applying is the document that a run is publishing, as state/applying.json holds it. The prologue reads it to tell a
// document that went live, which it records, from one that never did.
type Applying struct {
	Signed
	Doc        bundle.Parsed
	Step       bundle.Step
	Generation string
}

type applyingFile struct {
	Applied    appliedFile `bundle:"applied"`
	Generation string      `bundle:"generation"`
	Replaces   string      `bundle:"replaces,omitempty"`
}

var applyingLimits = canon.Limits{MaxBytes: appliedLimits.MaxBytes, MaxDepth: appliedLimits.MaxDepth + 1, MaxKey: appliedLimits.MaxKey,
	MaxString: appliedLimits.MaxString, MaxEntries: appliedLimits.MaxEntries, MaxValues: appliedLimits.MaxValues + 2, MaxHeld: appliedLimits.MaxHeld}

func (f applyingFile) validate() error {
	switch {
	case f.Generation == "":
		return errors.New("generation names no generation")
	case f.Replaces != "" && !names.ValidPreviousHash(f.Replaces):
		return errors.New("replaces is not a document hash")
	}
	return nil
}

// EncodeApplying is the bytes of state/applying.json for a. It refuses what [DecodeApplying] would, as [EncodeApplied]
// does.
func EncodeApplying(a Applying) ([]byte, error) {
	applied, err := newAppliedFile(a.Signed, a.Doc)
	if err != nil {
		return nil, err
	}
	f := applyingFile{Applied: applied, Generation: a.Generation, Replaces: a.Step.Replaces}
	if err := f.validate(); err != nil {
		return nil, fmt.Errorf("verify: %w", err)
	}
	return canon.Encode(&f)
}

func DecodeApplying(ctx context.Context, v sigdoc.Verifier, b []byte) (Applying, error) {
	f, err := canon.DecodeChecked(b, applyingLimits, applyingFile.validate)
	if err != nil {
		return Applying{}, err
	}
	s, doc, err := f.Applied.decode(ctx, v)
	if err != nil {
		return Applying{}, err
	}
	return Applying{Signed: s, Doc: doc, Step: bundle.Step{Replaces: f.Replaces}, Generation: f.Generation}, nil
}

type enrolmentFile struct {
	AdminKeys []string `bundle:"admin_keys"`
	Server    string   `bundle:"server"`
	Tenant    string   `bundle:"tenant"`
	Threshold uint64   `bundle:"threshold"`
	Version   uint64   `bundle:"version,decimal"`
}

// EncodeEnrolment is the bytes of state/enrolment.json. Whether the enrolment can anchor a document is [bundle.NewAnchor]'s
// to say when the first one arrives, so the file is not a second judge of it.
func EncodeEnrolment(e Enrolment) ([]byte, error) {
	if e.Threshold < 0 { // backs up validate, which would see a negative threshold as the huge number that it wraps to
		return nil, fmt.Errorf("verify: an enrolment threshold of %d is not a threshold", e.Threshold)
	}
	f := enrolmentFile{Server: e.Server, Tenant: e.Tenant, Threshold: uint64(e.Threshold), Version: e.Version}
	for _, k := range e.AdminKeys {
		f.AdminKeys = append(f.AdminKeys, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))))
	}
	if err := f.validate(); err != nil {
		return nil, fmt.Errorf("verify: %w", err)
	}
	return canon.Encode(&f)
}

func (f enrolmentFile) validate() error {
	if len(f.AdminKeys) > sshsig.MaxSignatures || f.Threshold > sshsig.MaxSignatures {
		return errors.New("more admin keys, or a higher threshold, than a document may name")
	}
	return nil
}

func DecodeEnrolment(b []byte) (Enrolment, error) {
	f, err := canon.DecodeChecked(b, enrolmentLimits, enrolmentFile.validate)
	if err != nil {
		return Enrolment{}, err
	}
	e := Enrolment{Tenant: f.Tenant, Server: f.Server, Threshold: int(f.Threshold), Version: f.Version} //nolint:gosec // G115: the check above holds it to 16
	for _, line := range f.AdminKeys {
		k, err := names.KeyLine(line)
		if err != nil {
			return Enrolment{}, fmt.Errorf("admin key: %w", err)
		}
		e.AdminKeys = append(e.AdminKeys, k)
	}
	return e, nil
}

type floorFile struct {
	Threshold uint64 `bundle:"threshold"`
}

func EncodeFloor(threshold int) ([]byte, error) {
	if threshold < 0 || threshold > sshsig.MaxSignatures {
		return nil, fmt.Errorf("verify: a floor of %d is not a threshold", threshold)
	}
	return canon.Encode(&floorFile{Threshold: uint64(threshold)})
}

func DecodeFloor(b []byte) (int, error) {
	f, err := canon.DecodeChecked(b, floorLimits, func(f floorFile) error {
		if f.Threshold > sshsig.MaxSignatures {
			return errors.New("threshold is more than a document may name")
		}
		return nil
	})
	return int(f.Threshold), err //nolint:gosec // G115: the check above holds it to 16
}

type replacedFile struct {
	Hashes []string `bundle:"hashes,omitempty"`
}

func (f replacedFile) validate() error {
	if len(f.Hashes) > maxReplaced || slices.ContainsFunc(f.Hashes, func(h string) bool { return !names.ValidPreviousHash(h) }) {
		return errors.New("hashes are not at most 65536 document hashes")
	}
	return nil
}

func EncodeReplaced(hashes []string) ([]byte, error) {
	f := replacedFile{Hashes: hashes}
	if err := f.validate(); err != nil {
		return nil, fmt.Errorf("verify: %w", err)
	}
	return canon.Encode(&f)
}

func DecodeReplaced(b []byte) ([]string, error) {
	f, err := canon.DecodeChecked(b, replacedLimits, replacedFile.validate)
	return f.Hashes, err
}

// Kept is a revocation record as the host keeps it in records/<id>.json. Scope, set only on a record refused for what it
// names, its role or its signatures, is the basis of that refusal, and readmission judges the record again under a document
// that gives another.
type Kept struct {
	Signed
	Namespace string
	Signers   []ssh.PublicKey
	Refused   bool
	Scope     string
}

type recordFile struct {
	Doc     signedFile `bundle:"doc"`
	Refused bool       `bundle:"refused,omitempty"`
	Scope   string     `bundle:"scope,omitempty"`
}

// EncodeKept returns the ID of a record, which names its file, and the bytes of that file, and refuses a record whose
// file the reader would refuse. That the verdict keeps the record at all is the store's to check.
func EncodeKept(k Kept) (id string, b []byte, err error) {
	f := recordFile{Doc: packSigned(k.Signed, k.Namespace, k.Signers), Refused: k.Refused, Scope: k.Scope}
	if _, _, err := f.unpack(); err != nil {
		return "", nil, fmt.Errorf("verify: the record cannot be kept: %w", err)
	}
	b, err = canon.Encode(&f)
	return bundle.RecordID(k.Raw), b, err
}

// DecodeKept reads the bytes of a record file. It does not check the ID, which the name of the file states and the reader
// holds to the object.
func DecodeKept(b []byte) (Kept, error) {
	var f recordFile
	if _, err := canon.Decode(b, recordLimits, &f); err != nil {
		return Kept{}, err
	}
	s, signers, err := f.unpack()
	if err != nil {
		return Kept{}, err
	}
	return Kept{Signed: s, Namespace: f.Doc.Namespace, Signers: signers, Refused: f.Refused, Scope: f.Scope}, nil
}

func (f recordFile) unpack() (Signed, []ssh.PublicKey, error) {
	switch {
	case f.Scope != "" && !f.Refused:
		return Signed{}, nil, errors.New("verify: the record file has a Scope refusal on a record that is not refused")
	case f.Scope != "" && !names.ValidHex32(f.Scope):
		return Signed{}, nil, errors.New("verify: the record file has a Scope refusal whose basis is not 64 lower-case hexadecimal digits")
	}
	return f.Doc.unpack(bundle.RecordNamespaces())
}
