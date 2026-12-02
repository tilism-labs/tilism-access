// Package render turns the applied grants document, minus what the applied revocations take away, into the bytes of the
// files that sshd reads. It is pure and writes no file, and a key line reaches a keys file only through [names.KeyLine],
// written from the parsed key, never copied.
package render

import (
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/krl"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

const (
	DropInFile   = "10-tlmaccess.conf"
	KeysDir      = "keys"
	HostCertFile = "host-cert.pub"
	// TakenFile lists the agents that the records take, for the host signer. sshd never reads it.
	TakenFile = "taken"
	KRLFile   = "revoked.krl"

	// FileMode is the mode of every rendered file. sshd's StrictModes wants a file that nobody but its owner or root can
	// write.
	FileMode fs.FileMode = 0o644
)

// Input is what a render reads. Apply makes it from its own state and never from a coordinator.
type Input struct {
	Grants  bundle.Grants
	Revoked bundle.Revoked
	// Now is the host's time high-water mark. At or after Grants.Expires only the admin and break-glass lines are
	// rendered, and it is also the time that ends a delegate's principals and lines.
	Now time.Time
	// Zone is the zone that sshd reads the expiry-time of a line in, the host's local zone. Nil is [time.Local].
	Zone *time.Location
	// Live is the path that sshd sees the current generation at, a symlink that the host swaps by rename.
	Live string
	// Static are the AuthorizedKeysFile values in effect before enrolment, which a host that was not enrolled strictly
	// keeps after tilism's own. None means strict: only tilism's keys files are read.
	Static []string
	// Seeds are the accounts that reach root by the groups they join on this host, which Parse never reads.
	Seeds []names.Seed
	// RoutineAccounts are the accounts that tilism created and re-checked, which are the only ones that get a line of the
	// routine CA, whatever the document says. The exception is a bounded line on root.
	RoutineAccounts map[string]bool
	// HostCert is the host certificate that sshd serves, as the file's bytes, which apply fills only from a certificate
	// that it has checked, because render does not read the certificate. Empty is none: no HostCertificate line is
	// written.
	HostCert []byte
	// SyncDropped renders the document without the lines of the routine CA, as a host does after N hours without a
	// verified sync. The lines of delegations, the admin lines and the break-glass lines stay.
	SyncDropped bool
}

func (in Input) Strict() bool { return len(in.Static) == 0 }

// Created is whether the host service created the account name, by RoutineAccounts. It is the render's 1 judgement of
// that, so that the accounts that the applied report lists as the server's own are the ones that get no routine line.
func (in Input) Created(name string) bool { return in.RoutineAccounts[name] }

type File struct {
	Data []byte
	Mode fs.FileMode
}

type Output struct {
	// Files are by path relative to the generation: [DropInFile], [TakenFile], [KeysDir]/<account> for each account of the
	// document, and [HostCertFile] when the document has a host certificate. The KRL is not here, since it is binary, and
	// callers compare it as [Output.KRL].
	Files map[string]File
	// KRL is what [KRLFile] revokes, in its canonical form. sshd treats a KRL that it cannot load as every key revoked,
	// so a caller does not swap a generation in until the file reads back as this and OpenSSH loads it and answers each
	// of KRLChecks.
	KRL krl.List
	// KRLChecks are what `ssh-keygen -Q -f <KRL> <key>` must say of keys. Each revoked key must read revoked, and the
	// control key, which the list does not hold, must not, so that a list that loads and revokes everything fails as a list
	// that does not load.
	KRLChecks []KRLCheck
	// KRLListed are the hashes, in ascending order, of the revoked key forms that the render holds no key of. There is no
	// key to ask `ssh-keygen -Q` about, so the list's listing (`ssh-keygen -Q -l`) must show each of them.
	KRLListed []krl.KeyHash
	// Dangers say what the render left out because of what the document says now. A render that leaves something out
	// has still succeeded: a revocation must reach sshd even when a line cannot.
	Dangers []string
	// Expired is that Now was at or after the document's expiry, so the render dropped the routine and delegated lines. It
	// is given to the caller so that nothing judges the expiry a second time.
	Expired bool
}

type KRLCheck struct {
	Key     ssh.PublicKey
	Revoked bool
}

// Render refuses a name, a principal, a command or an address that is outside its grammar, a key line that is not
// exactly 1 public key, or an unsafe Live or Static value, and then renders nothing. Parse holds a document to the same
// grammars, so an error here means that the document was not parsed, or that a grammar changed.
func Render(in Input) (Output, error) {
	if err := checkPaths(in); err != nil {
		return Output{}, err
	}
	r := &renderer{in: in, g: in.Revoked.Subtract(in.Grants)}
	r.expired = in.Now.Unix() >= r.g.Expires
	r.out.Expired = r.expired
	r.reach = r.g.RootReaching(in.Seeds...)
	r.out.Files = map[string]File{}
	r.out.KRL, r.out.KRLChecks, r.out.KRLListed = r.revocationList()
	r.hostCert()
	if err := r.keysFiles(); err != nil {
		return Output{}, err
	}
	r.add(DropInFile, r.dropIn())
	r.add(TakenFile, takenFile(in.Grants, in.Revoked))
	return r.out, nil
}

type renderer struct {
	in      Input
	g       bundle.Grants
	expired bool
	reach   map[string]string
	out     Output
}

func (r *renderer) add(path, data string) { r.out.Files[path] = File{[]byte(data), FileMode} }

func (r *renderer) danger(format string, args ...any) {
	r.out.Dangers = append(r.out.Dangers, fmt.Sprintf(format, args...))
}

// checkPaths holds Live and each Static value to 1 word of an sshd option. Live is clean and absolute, and has no `%`,
// which sshd would expand.
func checkPaths(in Input) error {
	if why := rootowned.Unclean(in.Live); why != "" || !OptionWord(in.Live) || strings.Contains(in.Live, "%") {
		return fmt.Errorf("render: live path %q is not a clean absolute path of 1 sshd word", in.Live)
	}
	for _, p := range in.Static {
		if !OptionWord(p) {
			return fmt.Errorf("render: AuthorizedKeysFile value %q is not 1 sshd word", p)
		}
	}
	return nil
}

// OptionWord reports whether s is printable ASCII that sshd reads as 1 word of an option: no space, backslash or `#`, and
// no quote of either kind, since sshd's argument splitter opens a quote on `'` as on `"`.
func OptionWord(s string) bool {
	return s != "" && names.Printable(s) && !strings.ContainsAny(s, " \"'\\#")
}

// dropIn is the sshd_config fragment. It sets no CASignatureAlgorithms, because the default list holds every type that
// a key line may be, and a shorter one would turn certificates of the other types away.
func (r *renderer) dropIn() string {
	live := r.in.Live
	keyFiles := append([]string{live + "/" + KeysDir + "/%u"}, r.in.Static...)
	s := "# managed by tlmaccess-apply; first in sort order, so its values win\n" +
		"AuthorizedKeysFile " + strings.Join(keyFiles, " ") + "\n" +
		"RevokedKeys " + live + "/" + KRLFile + "\n" +
		"ExposeAuthInfo yes\n"
	if _, ok := r.out.Files[HostCertFile]; ok {
		s += "HostCertificate " + live + "/" + HostCertFile + "\n"
	}
	return s
}

// hostCert writes the checked certificate that apply gave, byte for byte. A document that wants one when apply has none
// is no refusal, because the revocations of this generation must still reach sshd.
func (r *renderer) hostCert() {
	switch {
	case r.g.HostCert == "" && !r.g.HostCertKeep:
	case len(r.in.HostCert) == 0:
		r.danger("no HostCertificate line, since the document has a host certificate and apply gave none that it checked")
	default:
		r.out.Files[HostCertFile] = File{slices.Clone(r.in.HostCert), FileMode}
	}
}
