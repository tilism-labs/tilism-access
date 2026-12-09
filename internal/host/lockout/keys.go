package lockout

import (
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// loginCertTypes are the types of the owner's login certificate, of [names.LoginKey], which the client makes and
// accepts and nothing else. The document does not carry the type, so the check holds sshd to these.
func loginCertTypes() []string { return names.LoginKey.CertTypes() }

// missingHostCertType is the certificate type of [names.HostKey] that algs, sshd's HostKeyAlgorithms, leaves out, or "".
// sshdHostKey refuses any other host key type and hostcert.CheckHostCert requires the certificate to certify that key, so
// the certificate file need not be read.
func missingHostCertType(algs []string) string {
	if cert := names.HostKey.CertTypes()[0]; !inList(algs, cert) {
		return cert
	}
	return ""
}

func keyTypes(l bundle.List[string]) []string {
	var types []string
	for _, line := range l.All() {
		k, _, _ := strings.Cut(line, " ")
		types = append(types, k)
	}
	slices.Sort(types)
	return slices.Compact(types)
}

// keyRefusal says why sshd would turn away every signature of a key or certificate that the owner logs in to l with, or
// "", by PubkeyAcceptedAlgorithms, CASignatureAlgorithms and PubkeyAuthOptions verify-required, since the owner's security
// keys have no PIN. A list that `sshd -T` did not print is sshd's default, which holds every type that a key line may
// have.
func keyRefusal(t map[string][]string, l Login) string {
	accepted := t["pubkeyacceptedalgorithms"]
	if accepted == nil {
		accepted = t["pubkeyacceptedkeytypes"]
	}
	for _, k := range l.KeyTypes {
		if accepted != nil && !slices.ContainsFunc(signatureAlgorithms(k), func(alg string) bool { return inList(accepted, alg) }) {
			return "PubkeyAcceptedAlgorithms leaves out " + k + ", which the owner logs in with"
		}
		if strings.HasPrefix(k, "sk-") && slices.Contains(t["pubkeyauthoptions"], "verify-required") {
			return "PubkeyAuthOptions verify-required turns away the owner's " + k + " key, which has no PIN"
		}
	}
	for _, k := range l.CATypes {
		if ca := t["casignaturealgorithms"]; ca != nil && !inList(ca, caSignature(k)) {
			return "CASignatureAlgorithms leaves out " + caSignature(k) + ", which an admin key signs the owner's certificates with"
		}
	}
	return ""
}

func inList(list []string, alg string) bool {
	return slices.Contains(strings.Split(strings.Join(list, ","), ","), alg)
}

// signatureAlgorithms are the algorithms that a client signs a login with a key or certificate of type k with. An RSA
// key signs with rsa-sha2-512 alone, since the client signs with it first and many sshd versions refuse it when the list
// holds -256 alone, and refusing every such host keeps the check from needing sshd's version.
func signatureAlgorithms(k string) []string {
	switch k {
	case ssh.KeyAlgoRSA:
		return []string{ssh.KeyAlgoRSASHA512}
	case ssh.CertAlgoRSAv01:
		return []string{ssh.CertAlgoRSASHA512v01}
	}
	return []string{k}
}

// caSignature is the algorithm of the signature that a CA key of type k puts on a certificate: its own type, and for RSA
// the rsa-sha2-512 that both ssh-keygen and x/crypto's SignCert sign with.
func caSignature(k string) string {
	if k == ssh.KeyAlgoRSA {
		return ssh.KeyAlgoRSASHA512
	}
	return k
}
