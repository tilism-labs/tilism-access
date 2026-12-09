package helper

import (
	"bytes"
	"encoding/hex"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const (
	loginKeyID       = "owner-login"
	loginExtension   = "permit-pty"
	loginMaxSeconds  = 12 * 3600
	hostMaxSeconds   = 94_608_000
	beginsBefore     = 300
	beginsAfter      = 120
	maxPrincipals    = 256
	certificateNonce = 32
)

var namedExtensions = []string{"no-touch-required", "permit-X11-forwarding", "permit-agent-forwarding",
	"permit-port-forwarding", "permit-pty", "permit-user-rc"}

// parseToSign reads the bytes to sign of a certificate. They must be exactly what OpenSSH writes for the certificate
// they read as, which x/crypto/ssh holds them to by writing them back.
func parseToSign(tbs []byte) (*ssh.Certificate, error) {
	if bytes.HasPrefix(tbs, []byte("SSHSIG")) {
		return nil, errors.New("the bytes to sign of a certificate are an SSHSIG preimage, which only --message-stdin signs")
	}
	whole := append(slices.Clip(tbs), ssh.Marshal(struct{ S []byte }{ssh.Marshal(ssh.Signature{Format: "x"})})...)
	k, err := ssh.ParsePublicKey(whole)
	cert, ok := k.(*ssh.Certificate)
	switch {
	case err != nil || !ok || !bytes.Equal(cert.Marshal(), whole):
		return nil, errors.New("not a certificate in the one layout OpenSSH writes")
	case len(cert.Nonce) != certificateNonce:
		return nil, errors.New("the nonce is not 32 bytes")
	case !keyLineKey(cert.Key) || !keyLineKey(cert.SignatureKey):
		return nil, errors.New("a key of the certificate is not a key that a key line may hold")
	case !names.ValidCertID(cert.KeyId):
		return nil, errors.New("the key ID is not one a revocation can name (revocation.md, the id row)")
	case cert.CertType != ssh.UserCert && cert.CertType != ssh.HostCert:
		return nil, errors.New("the type is neither user nor host")
	case len(cert.ValidPrincipals) == 0 || len(cert.ValidPrincipals) > maxPrincipals:
		return nil, errors.New("it has no principal, which OpenSSH reads as every principal, or more than 256")
	case cert.ValidAfter >= cert.ValidBefore || cert.ValidBefore > maxSeconds:
		return nil, errors.New("its window is empty or ends after the year 9999")
	case len(cert.Reserved) != 0:
		return nil, errors.New("the reserved field is not empty")
	}
	// An empty or non-UTF-8 text could not be shown to the owner as it is.
	shown := func(s string) bool { return s != "" && utf8.ValidString(s) }
	for o, v := range cert.CriticalOptions {
		if (o != "force-command" && o != "source-address") || !shown(v) {
			return nil, errors.New("a critical option that no host of Tilism Access honours, or one with no text to show")
		}
	}
	for e, v := range cert.Extensions {
		if v != "" || !shown(e) {
			return nil, errors.New("an extension with data, or one with no text to show")
		}
	}
	return cert, nil
}

func keyLineKey(k ssh.PublicKey) bool {
	_, err := names.KeyLine(strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))))
	return err == nil
}

func lifetime(c *ssh.Certificate) uint64 { return c.ValidBefore - c.ValidAfter }

func beginsAboutNow(c *ssh.Certificate, now int64) bool {
	after := int64(c.ValidAfter) //nolint:gosec // G115: at most maxSeconds, which parseToSign holds it to
	return after >= now-beginsBefore && after <= now+beginsAfter
}

func (c *call) certFault(cert *ssh.Certificate) string {
	same := func(a, b ssh.PublicKey) bool { return bytes.Equal(a.Marshal(), b.Marshal()) }
	switch {
	case !same(cert.SignatureKey, c.key):
		return "it is not signed by this call's key"
	case cert.CertType == ssh.HostCert:
		return hostFault(cert, c.key, c.Now)
	case cert.KeyId == loginKeyID:
		return loginFault(cert, c.key)
	}
	return principalFault(cert)
}

func hostFault(cert *ssh.Certificate, own ssh.PublicKey, now int64) string {
	switch {
	case bytes.Equal(cert.Key.Marshal(), own.Marshal()):
		return "it certifies this call's own key as a host key"
	case !beginsAboutNow(cert, now):
		return "it does not begin within 5 minutes before and 2 minutes after the helper's clock"
	case len(cert.CriticalOptions) != 0 || len(cert.Extensions) != 0:
		return "a host certificate has a critical option or an extension"
	case !slices.Contains(cert.ValidPrincipals, cert.KeyId):
		return "the key ID is none of its names"
	case lifetime(cert) > hostMaxSeconds:
		return "it is valid for more than 94,608,000 seconds"
	}
	for _, p := range cert.ValidPrincipals {
		if !bundle.ValidServer(p) && !policydoc.ValidAddr(p) {
			return "a name is neither a lower-case host name nor an address"
		}
	}
	return ""
}

func loginFault(cert *ssh.Certificate, own ssh.PublicKey) string {
	switch {
	case cert.Key.Type() != ssh.KeyAlgoED25519:
		return "a login certificate certifies a key that is not a plain ssh-ed25519 key"
	case bytes.Equal(cert.Key.Marshal(), own.Marshal()):
		return "a login certificate certifies this call's own key"
	case len(cert.CriticalOptions) != 0:
		return "a login certificate has a critical option"
	case lifetime(cert) > loginMaxSeconds:
		return "a login certificate is valid for more than 12 hours"
	}
	for e := range cert.Extensions {
		if e != loginExtension {
			return "a login certificate has an extension other than permit-pty"
		}
	}
	return principalFault(cert)
}

func principalFault(cert *ssh.Certificate) string {
	for _, p := range cert.ValidPrincipals {
		if !names.ValidPrincipal(p) {
			return "a principal is outside the principal grammar"
		}
	}
	if from, ok := cert.CriticalOptions["source-address"]; ok && !policydoc.ValidFrom(from) {
		return "the source-address is not a From list"
	}
	return ""
}

func (c *call) signCertificate() (*decoded, error) {
	const refused = "not a certificate that Tilism Access signs: %s"
	cert, err := parseToSign(c.Stdin)
	switch {
	case !c.admin:
		return nil, refuse(toSignAnswer, refused, "the read key never signs a certificate")
	case err != nil:
		return nil, refuse(toSignAnswer, refused, err)
	}
	if fault := c.certFault(cert); fault != "" {
		return nil, refuse(toSignAnswer, refused, fault)
	}
	head, err := storedPolicy(c.Policy)
	if err != nil {
		return nil, err
	}
	lines, reason := order(nil, []headline{newHeadline("certificate", fingerprint(cert.Key), 0, widens, reach(cert, head))})
	return &decoded{
		Description: description{Reason: reason, Kind: certKind(cert), Headlines: lines, Details: certDetails(cert)},
		ToSign:      []toSign{{Bytes: c.Stdin}},
	}, nil
}

func certKind(cert *ssh.Certificate) string {
	switch {
	case cert.CertType == ssh.HostCert:
		return "Host certificate"
	case cert.KeyId == loginKeyID:
		return "Login certificate"
	}
	return "Agent certificate"
}

func reach(cert *ssh.Certificate, head *policydoc.Doc) string {
	key, byFingerprint := keyName(cert.Key, head)
	var line string
	switch {
	case cert.CertType == ssh.HostCert:
		line = "Vouch for " + key + " as " + sentenceList(escaped(cert.ValidPrincipals)) + ", until " +
			moment(int64(cert.ValidBefore)) //nolint:gosec // G115: at most maxSeconds
	case cert.KeyId == loginKeyID:
		line, byFingerprint = "Log you in as "+userReach(cert), false
	default:
		line = "Let " + key + " log in as " + userReach(cert)
	}
	if byFingerprint {
		return line
	}
	return line + " (" + fingerprint(cert.Key) + ")"
}

func escaped(items []string) []string {
	out := make([]string, len(items))
	for i, s := range items {
		out[i] = escape(s)
	}
	return out
}

func userReach(cert *ssh.Certificate) string {
	command, from := "with any command", "from any address"
	if _, ok := cert.CriticalOptions["force-command"]; ok {
		command = "with a forced command"
	}
	if list, ok := cert.CriticalOptions["source-address"]; ok {
		var items []string
		for item := range strings.SplitSeq(list, ",") {
			if strings.HasSuffix(item, "/0") {
				item = "any address"
			}
			items = append(items, escape(item))
		}
		from = "from " + sentenceList(items)
	}
	var exts []string
	for _, e := range slices.Sorted(maps.Keys(cert.Extensions)) {
		if !slices.Contains(namedExtensions, e) {
			e = "an unknown extension"
		}
		exts = append(exts, e)
	}
	extensions := "with no extensions"
	if len(exts) > 0 {
		extensions = "with " + sentenceList(exts)
	}
	return sentenceList(escaped(cert.ValidPrincipals)) + " for " + duration(lifetime(cert)) + ", " +
		strings.Join([]string{command, from, extensions}, ", ")
}

func certDetails(cert *ssh.Certificate) []detail {
	d := []detail{{"key ID", escape(cert.KeyId)}}
	for _, p := range cert.ValidPrincipals {
		d = append(d, detail{"principal", escape(p)})
	}
	d = append(d,
		detail{"certified key", cert.Key.Type() + " " + fingerprint(cert.Key)},
		detail{"valid after", moment(int64(cert.ValidAfter))},   //nolint:gosec // G115: below ValidBefore
		detail{"valid before", moment(int64(cert.ValidBefore))}, //nolint:gosec // G115: at most maxSeconds
		detail{"lifetime", duration(lifetime(cert))})
	if len(cert.CriticalOptions) == 0 {
		d = append(d, detail{"critical options", "none"})
	}
	for _, o := range slices.Sorted(maps.Keys(cert.CriticalOptions)) {
		d = append(d, detail{o, escape(cert.CriticalOptions[o])})
	}
	if len(cert.Extensions) == 0 {
		d = append(d, detail{"extensions", "none"})
	}
	for _, e := range slices.Sorted(maps.Keys(cert.Extensions)) {
		d = append(d, detail{"extension", escape(e)})
	}
	certType := "user"
	if cert.CertType == ssh.HostCert {
		certType = "host"
	}
	return append(d, detail{"type", certType}, detail{"serial", strconv.FormatUint(cert.Serial, 10)},
		detail{"signed by", fingerprint(cert.SignatureKey)}, detail{"nonce", hex.EncodeToString(cert.Nonce)})
}
