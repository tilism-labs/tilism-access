package testvectors

import (
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
)

var ErrSignerCase = errors.New("testvectors: a signer case breaks a rule of its family")

// AnswerOther is the answer of a case that the helper refuses with a failure that the answers table does not name, so
// its stderr starts with none of [signerAnswers].
const AnswerOther = "other"

var signerAnswers = []string{
	"unknown command",
	"bad sign-first-publish framing",
	"bad sign-recovery-publish framing",
	"bad sign-move-publish framing",
	"bad sign-publish framing",
	"bad sign-host-certs framing",
	"refusing to sign the first publish",
	"refusing to sign the recovery publish",
	"refusing to sign the move publish",
	"refusing to sign this publish as a pair",
	"refusing a publish that is not the one approved",
	"bad follow framing",
	"bad sign-record framing",
	"refusing to sign this record",
	"refusing to sign: unconfirmed baseline",
	"bad open-seal framing",
	"refusing to open this seal",
	"refusing to follow",
	"refusing to sign this join",
	"refusing to read a token",
	"bad read-join-confirm framing",
	"refusing to read a confirmation",
	"denied by the owner",
}

const (
	roleStdin    = "stdin"
	roleContext  = "context"
	roleBaseline = "baseline"
	roleBases    = "bases"
)

const (
	RoleAdmin = "admin"
	RoleRead  = "read"
)

// SignerEntry is 1 case of the signer family. Its fields are in the order RFC 8785 writes them.
type SignerEntry struct {
	// Answer is set exactly on a refusal. It is an answer that the helper's stderr starts with, or [AnswerOther].
	Answer string `bundle:"answer,omitempty"`
	// Argv is the call after PREFIX and without --presence, 1 token for each element, so that no runner splits a string.
	Argv canon.List[string] `bundle:"argv"`
	// Digest is the 64 lower-case hex digits of the digest line that the helper answers. It is set exactly on a
	// sign-host-certs accept.
	Digest string `bundle:"digest,omitempty"`
	// Files maps a role (stdin, context, baseline, bases) to a path relative to the family directory.
	Files canon.Entries[string] `bundle:"files"`
	// ID is <call>-<want>-<what>, with <call> the name that Argv gives the call, so that a failing line names its
	// subcommand and verdict and a copied case with a stale id fails.
	ID string `bundle:"id"`
	// Reason is the Go sentinel that refuses the request before the helper runs, without its Err prefix. It is set only
	// on a refusal, and is empty when Go's own check passes.
	Reason string `bundle:"reason,omitempty"`
	Want   string `bundle:"want"`
}

type SignerManifest = manifestOf[SignerEntry]

// SignerContext is a case's context file: what the helper knows beyond its stdin, its key and its baseline.
type SignerContext struct {
	// HeldTenants are the helper's held tenants, each a tenant ID, and absent when it holds none.
	HeldTenants canon.List[string] `bundle:"held_tenants,omitempty"`
	// Now is the helper's clock in whole Unix seconds.
	Now int64 `bundle:"now"`
	// Role is the kind of key that the helper holds, admin or read.
	Role string `bundle:"role"`
}

type SignerCase struct {
	SignerEntry
	Context SignerContext
	files   map[string][]byte
}

// File returns the bytes of the file the case names for role, or nil when it names none.
func (c SignerCase) File(role string) []byte { return c.files[role] }

var contextLimits = canon.Limits{MaxBytes: 512, MaxDepth: 2, MaxKey: 12, MaxString: 36, MaxEntries: 4, MaxValues: 8, MaxHeld: 1 << 10}

// LoadSigner returns the cases of the signer family from the embedded corpus, in manifest order. It fails as [Load]
// does, with [ErrSignerCase] when a case breaks a rule of the family, and when a context file is
// not canonical, has a field the schema does not, or holds a clock that is not positive, a role that is not admin or
// read, or a held tenant that is not a tenant ID.
func LoadSigner() ([]SignerCase, error) { return LoadSignerFS(corpus) }

// LoadSignerFS is [LoadSigner] over any file system whose root holds the families.
func LoadSignerFS(fsys fs.FS) ([]SignerCase, error) {
	read, err := readFamily[SignerEntry](fsys, "signer")
	if err != nil {
		return nil, err
	}
	cases := make([]SignerCase, 0, len(read))
	for _, r := range read {
		ctx, err := canon.DecodeChecked(r.files[roleContext], contextLimits, checkContext)
		if err != nil {
			return nil, fmt.Errorf("testvectors: signer case %q, context: %w", r.entry.ID, err)
		}
		cases = append(cases, SignerCase{SignerEntry: r.entry, Context: ctx, files: r.files})
	}
	return cases, nil
}

// checkContext holds a context to the forms of its fields. now has no default, so 0 is a case that forgot it.
func checkContext(c SignerContext) error {
	if c.Now <= 0 {
		return fmt.Errorf("%w: now is %d, and a clock is a positive count of seconds", ErrSignerCase, c.Now)
	}
	if c.Role != RoleAdmin && c.Role != RoleRead {
		return fmt.Errorf("%w: the role %q is not admin or read", ErrSignerCase, c.Role)
	}
	// The decoder refuses a held tenant that is no tenant ID before it reads the request, so a case with one would test
	// that refusal and not the case's own.
	for _, tenant := range c.HeldTenants.All() {
		if !names.ValidTenant(tenant) {
			return fmt.Errorf("%w: the held tenant %q is not a tenant ID", ErrSignerCase, tenant)
		}
	}
	return nil
}

func (e SignerEntry) caseID() string                   { return e.ID }
func (e SignerEntry) caseFiles() canon.Entries[string] { return e.Files }

var (
	sha256Hash = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	digestHex  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	caseWords  = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
)

func (e SignerEntry) check() error {
	argv := make([]string, 0, e.Argv.Len())
	for _, token := range e.Argv.All() {
		argv = append(argv, token)
	}
	call, ok := signerCall(argv)
	if !ok {
		return fmt.Errorf("%w: argv %q is not a call that the family holds", ErrSignerCase, argv)
	}
	if e.Want != Accept && e.Want != Refuse {
		return fmt.Errorf("%w: want is %q, which is not accept or refuse", ErrSignerCase, e.Want)
	}
	prefix := call + "-" + e.Want + "-"
	if what, ok := strings.CutPrefix(e.ID, prefix); !ok || !caseWords.MatchString(what) {
		return fmt.Errorf("%w: the id is not %s and lower-case words joined by -", ErrSignerCase, prefix)
	}
	if e.Reason != "" && e.Want != Refuse {
		return fmt.Errorf("%w: an accept with the reason %q", ErrSignerCase, e.Reason)
	}
	if (e.Answer != "") != (e.Want == Refuse) {
		return fmt.Errorf("%w: want %s with the answer %q, and exactly a refusal has an answer", ErrSignerCase, e.Want, e.Answer)
	}
	if e.Answer != "" && e.Answer != AnswerOther && !slices.Contains(signerAnswers, e.Answer) {
		return fmt.Errorf("%w: the answer %q is not in signer.md's table or %s", ErrSignerCase, e.Answer, AnswerOther)
	}
	if hostCertsAccept := call == "sign-host-certs" && e.Want == Accept; (e.Digest != "") != hostCertsAccept {
		return fmt.Errorf("%w: a digest of %q, and exactly a sign-host-certs accept has one", ErrSignerCase, e.Digest)
	}
	if e.Digest != "" && !digestHex.MatchString(e.Digest) {
		return fmt.Errorf("%w: the digest is not 64 lower-case hex digits", ErrSignerCase)
	}
	return checkSignerFiles(e.Files)
}

// checkSignerFiles holds a case's files to the roles of the family: stdin and context always, baseline when the helper
// holds one, and bases only beside a baseline, because a helper drops its bases whenever its baseline moves.
func checkSignerFiles(files canon.Entries[string]) error {
	for f := range files.All() {
		if f.Name != roleStdin && f.Name != roleContext && f.Name != roleBaseline && f.Name != roleBases {
			return fmt.Errorf("%w: a file of the role %q, which is not stdin, context, baseline or bases", ErrSignerCase, f.Name)
		}
	}
	for _, role := range []string{roleStdin, roleContext} {
		if _, ok := files.Get(role); !ok {
			return fmt.Errorf("%w: no %s file", ErrSignerCase, role)
		}
	}
	_, hasBases := files.Get(roleBases)
	if _, hasBaseline := files.Get(roleBaseline); hasBases && !hasBaseline {
		return fmt.Errorf("%w: bases with no baseline, which they are verified under", ErrSignerCase)
	}
	return nil
}

func signerCall(argv []string) (string, bool) {
	if len(argv) == 0 {
		return "", false
	}
	switch head, args := argv[0], argv[1:]; head {
	case "sign":
		if len(args) == 0 {
			return "sign", true
		}
		if slices.Equal(args, []string{"--message-stdin"}) {
			return "sign-message", true
		}
	case "sign-first-publish", "sign-recovery-publish", "sign-move-publish", "sign-publish", "sign-host-certs", "sign-record":
		if len(args) == 0 {
			return head, true
		}
	case "forget-first-publish":
		if len(args) == 1 && sha256Hash.MatchString(args[0]) {
			return head, true
		}
	}
	return "", false
}
