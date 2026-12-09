package helper

import (
	"encoding/base64"
	"encoding/hex"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// tokenAhead is how far past the helper's clock a token may be issued.
const tokenAhead = 30

func malformed(ns, why string) error {
	return refuse(toSignAnswer, "a %s message is malformed: %s", ns, why)
}

// header is doc as the header of a token with a 1-byte stand-in signature, so that the parsers of pkg/readauth read the
// message. No signature is checked here.
func header(doc []byte) string { return base64.RawURLEncoding.EncodeToString(doc) + ".AA" }

func fixed(kind, line, change string, details []detail) description {
	return description{Reason: reasonOf(line, 1), Kind: kind, Headlines: []string{line}, Change: change, Details: details}
}

func accountName(tenant string) string { return escape(tenant[:min(8, len(tenant))]) }

func tenantSentence(tenant string) string {
	return "Your account's tenant is " + accountName(tenant) + "."
}

// window holds a token's times to the helper's clock and gives their Details; the parsers hold the lifetime.
func (c *call) window(ns string, iat, exp int64) ([]detail, error) {
	switch {
	case iat > c.Now+tokenAhead:
		return nil, malformed(ns, "it starts more than 30 seconds from now")
	case exp <= c.Now:
		return nil, malformed(ns, "it has already ended")
	}
	return []detail{{"signed by", fingerprint(c.key)}, {"issued", moment(iat)}, {"expires", moment(exp)},
		{"lifetime", duration(uint64(exp - iat))}}, nil //nolint:gosec // G115: the parsers hold exp - iat to 1 to 300
}

// audience splits "TENANT URL PIN" and gives its Details. It holds the URL to the 1 spelling of an origin that every
// signer writes, so that the owner is never shown a URL that reads as another host, such as one with user information.
func audience(ns, aud string) (tenant string, rows []detail, err error) {
	f := strings.Split(aud, " ") // the parsers split at single spaces, and so the fields shown are the ones signed
	if len(f) != 3 || !isOrigin(f[1]) {
		return "", nil, malformed(ns, "the audience is not a tenant, a service URL and a pin")
	}
	return f[0], []detail{{"service", escape(f[1])}, {"tenant", accountName(f[0])}, {"pin", escape(f[2])}}, nil
}

// isOrigin is whether url is the 1 spelling of a service origin that pkg/svc writes.
func isOrigin(url string) bool {
	origin, err := svc.CanonicalURL(url)
	return err == nil && origin == url
}

// holdTenant holds a token for tenant to this device's tenant, the stored policy's or else the request's. With
// neither, an admin key signs it with the tenant open, and a read key refuses.
func (c *call) holdTenant(ns, tenant string, head *policydoc.Doc) (open string, err error) {
	held := c.Tenant
	if head != nil {
		if held != "" && held != head.Tenant {
			return "", malformed(ns, "this device's tenant is not its stored policy's")
		}
		held = head.Tenant
	}
	switch {
	case held == "" && !c.admin:
		return "", malformed(ns, "this device knows no tenant to bind the read key's token to")
	case held == "":
		return tenantSentence(tenant), nil
	case held != tenant:
		return "", malformed(ns, "the audience is for another tenant than this device's")
	}
	return "", nil
}

type readClaims struct {
	aud, key  string
	site      string // a console token's, which the stored policy's console_url must equal byte for byte
	iat, exp  int64
	lead, mid []detail
}

func parseToken(m message) (readClaims, error) {
	switch m.namespace {
	case readauth.Namespace:
		t, err := readauth.Parse(header(m.message))
		if err != nil {
			return readClaims{}, err
		}
		cl := t.Claims()
		return readClaims{cl.Aud, cl.Key, "", cl.Iat, cl.Exp, []detail{{"procedure", escape(cl.Proc)}}, nil}, nil
	case "tlmaccess-call":
		t, err := readauth.ParseCall(header(m.message))
		if err != nil {
			return readClaims{}, err
		}
		cl := t.Claims()
		return readClaims{cl.Aud, cl.Key, "", cl.Iat, cl.Exp, []detail{{"procedure", escape(cl.Proc)}},
			[]detail{{"body hash", escape(cl.Body)}}}, nil
	}
	t, err := readauth.ParseConsole(header(m.message))
	if err != nil {
		return readClaims{}, err
	}
	cl := t.Claims()
	return readClaims{cl.Aud, cl.Key, cl.Site, cl.Iat, cl.Exp, []detail{{"console", escape(cl.Site)},
		{"return path", escape(cl.Path)}}, nil}, nil
}

func describeToken(c *call, m message) (*decoded, error) {
	t, err := parseToken(m)
	if err != nil {
		return nil, malformed(m.namespace, err.Error())
	}
	times, err := c.window(m.namespace, t.iat, t.exp)
	if err != nil {
		return nil, err
	}
	if t.key != ssh.FingerprintSHA256(c.key) {
		return nil, malformed(m.namespace, "the key is not the fingerprint of this call's key")
	}
	head, err := storedPolicy(c.Policy)
	if err != nil {
		return nil, err
	}
	tenant, rows, err := audience(m.namespace, t.aud)
	if err != nil {
		return nil, err
	}
	console, site := m.namespace == readauth.ConsoleNamespace, ""
	if console {
		if head == nil {
			return nil, malformed(m.namespace, "this device holds no policy, so it knows no console")
		}
		site = head.Services.ConsoleURL
	}
	open, err := c.holdTenant(m.namespace, tenant, head)
	if err != nil {
		return nil, err
	}
	rows = append(append(append(t.lead, rows...), t.mid...), times...)
	switch {
	case m.namespace == readauth.Namespace:
		return signed(m, fixed("Read token", "Read your account", open, rows)), nil
	case !console:
		return signed(m, fixed("Call token", "Make 1 call to your coordinator", open, rows)), nil
	case site == "":
		return nil, malformed(m.namespace, "the stored policy names no console")
	case t.site != site:
		return nil, malformed(m.namespace, "the site is not the console of the stored policy")
	}
	return signed(m, fixed("Console sign-in", "Sign 1 browser in to your console for "+duration(uint64(t.exp-t.iat)), //nolint:gosec // G115: see window
		tenantSentence(tenant)+" The console is at "+t.lead[0].Value+".", rows)), nil
}

const keyCheckText = keyCheckNamespace + "\n"

func describeKeyCheck(_ *call, m message) (*decoded, error) {
	random, ok := strings.CutPrefix(string(m.message), keyCheckText)
	if !ok || len(random) != 32 {
		return nil, malformed(m.namespace, "it is not the key-check text and 32 random bytes")
	}
	return signed(m, fixed("Key check", "Check that this key signs", "",
		[]detail{{"namespace", keyCheckNamespace}, {"random bytes", hex.EncodeToString([]byte(random))}})), nil
}
