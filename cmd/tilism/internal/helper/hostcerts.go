package helper

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const (
	hostCertsLife  = 120
	mostHostCerts  = 4096
	hostCertsToken = "tlmaccess-host-certs" //nolint:gosec // G101: the public first word of the request line (signer.md, "`sign-host-certs`"), no secret
)

type hostCerts struct {
	Nonce        hash32   `json:"nonce"`
	Expiry       int64    `json:"expiry"`
	Certificates []hash32 `json:"certificates"`
	DigestLine   string   `json:"digest_line"`
}

var (
	decimal     = `(0|[1-9][0-9]*)`
	requestLine = regexp.MustCompile(`^` + hostCertsToken + ` 3 ([0-9a-f]{64}) ` + decimal + ` ` + decimal + ` ` + decimal + `$`)
	otherLine   = regexp.MustCompile(`^` + hostCertsToken + ` ` + decimal + `( |$)`)
)

type hostCertsRequest struct {
	nonce          hash32
	expiry         int64
	n, k           int
	r              *publishReq
	bundles, certs [][]byte
}

func readHostCerts(in []byte) (hostCertsRequest, error) {
	b := hostCertsBatch
	var q hostCertsRequest
	if len(in) < 4 || int64(binary.BigEndian.Uint32(in)) > int64(len(in))-4 || len(in) > batchLimit {
		return q, b.framing("the request line's chunk is cut short or runs past the end of stdin")
	}
	// The line is read before the rest, so that a version this helper lacks is unknown whatever follows it.
	end := 4 + int(binary.BigEndian.Uint32(in))
	m := requestLine.FindStringSubmatch(string(in[4:end]))
	if m == nil {
		// A version that this helper does not implement is a subcommand that it lacks.
		if v := otherLine.FindStringSubmatch(string(in[4:end])); v != nil && v[1] != "3" {
			return q, refusal{unknownCommand}
		}
		return q, b.framing("the request line is not tlmaccess-host-certs 3, a nonce, an expiry and 2 counts")
	}
	expiry, errE := strconv.ParseInt(m[2], 10, 64)
	n, errN := strconv.Atoi(m[3])
	k, errK := strconv.Atoi(m[4])
	parts, err := b.split(in[end:], batchLimit, grantsChunks)
	if err != nil {
		return q, err
	}
	if errE != nil || errN != nil || errK != nil || n > grantsChunks || k > grantsChunks || len(parts) < 4+n+2*k {
		return q, b.framing("there are fewer than the 4 chunks of the pair, the %d bundles and the %d host-key pairs", n, k)
	}
	q.certs = parts[4+n+2*k:]
	if len(q.certs) == 0 {
		return q, b.framing("no chunk is left for a certificate")
	}
	q.r, err = b.readPublish(slices.Concat(parts[:4], parts[4+n:4+n+2*k]))
	if err == nil && len(q.r.bundles) > 0 {
		err = b.framing("a pair after the bundles is not a tlmaccess-host-key pair")
	}
	_ = q.nonce.UnmarshalText([]byte(m[1]))
	q.expiry, q.n, q.k, q.bundles = expiry, n, k, parts[4:4+n]
	return q, err
}

func (c *call) signHostCerts() (*decoded, error) {
	b := hostCertsBatch
	q, err := readHostCerts(c.Stdin)
	if err != nil {
		return nil, err
	}
	r, certs, n, k, nonce, expiry := q.r, q.certs, q.n, q.k, q.nonce, q.expiry
	switch {
	case expiry <= c.Now:
		return nil, refuse(b.answer, "the request has expired by this helper's clock")
	case expiry-c.Now > hostCertsLife:
		return nil, refuse(b.answer, "the request is good for more than 2 minutes by this helper's clock")
	}
	d, err := c.hostCerts(r, q.bundles, certs, n, k)
	switch {
	case err != nil && strings.HasPrefix(err.Error(), "bad "+b.name+" framing"):
		return nil, err
	case err != nil:
		return nil, reanswer(err, b.answer)
	}
	sums := make([]hash32, len(certs))
	for i, tbs := range certs {
		sums[i] = sha256.Sum256(tbs)
	}
	sorted := slices.SortedFunc(slices.Values(sums), func(a, b hash32) int { return bytes.Compare(a[:], b[:]) })
	all := sha256.New()
	for _, sum := range sorted {
		all.Write(sum[:])
	}
	d.HostCerts = &hostCerts{Nonce: nonce, Expiry: expiry, Certificates: sums, DigestLine: "digest " + hex.EncodeToString(all.Sum(nil))}
	d.PublishDigest = publishDigest(r, q.bundles)
	return d, nil
}

func (c *call) hostCerts(r *publishReq, rawBundles, certs [][]byte, n, k int) (*decoded, error) {
	if err := c.requireSigners(false); err != nil {
		return nil, err
	}
	was, err := c.ownBaseline(toSignAnswer)
	if err != nil {
		return nil, err
	}
	pr, err := c.followingPair(r, was)
	if err != nil {
		return nil, err
	}
	now := pr.doc
	if n > now.Hosts.Len() || k > now.Hosts.Len() {
		return nil, hostCertsBatch.framing("a count of the request line is above the policy's %d servers", now.Hosts.Len())
	}
	hostKeys, err := checkHostKeys(r.hostKeys, now)
	if err != nil {
		return nil, err
	}
	msgs := make([]message, len(rawBundles))
	for i, raw := range rawBundles {
		msgs[i] = message{message: raw}
	}
	bundles, err := c.checkBundles(msgs, &now, was, true)
	if err != nil {
		return nil, err
	}
	if len(certs) > mostHostCerts {
		return nil, refuse(toSignAnswer, "the request carries %d certificates, and the approval shows at most %d", len(certs), mostHostCerts)
	}
	parsed := make([]*ssh.Certificate, len(certs))
	for i, tbs := range certs {
		cert, err := parseToSign(tbs)
		if err != nil {
			return nil, refuse(toSignAnswer, "certificate %d is refused: %v", i+1, err)
		}
		fault := "it is not a host certificate"
		if cert.CertType == ssh.HostCert {
			fault = c.certFault(cert)
		}
		if fault == "" && slices.ContainsFunc(parsed[:i], func(o *ssh.Certificate) bool { return o.KeyId == cert.KeyId }) {
			fault = "2 certificates have its key ID"
		}
		if fault != "" {
			return nil, refuse(toSignAnswer, "certificate %d is refused: %s", i+1, fault)
		}
		parsed[i] = cert
	}
	if err := tieCerts(now, bundles, parsed); err != nil {
		return nil, err
	}
	s := shownPublish{was: was, pr: pr, rest: &rest{bundles: bundles, hostKeys: hostKeys}}
	docs := s.documents()
	rows := s.details()
	for _, cert := range parsed {
		docs = append(docs, []headline{newHeadline("certificate", fingerprint(cert.Key), 0, widens, reach(cert, was))})
		for _, d := range certDetails(cert) {
			rows = append(rows, detail{escape(cert.KeyId) + " certificate " + d.Label, d.Value})
		}
	}
	applies := append([]string{"It approves applying version " + strconv.FormatUint(now.Version, 10) + " of the policy, " +
		"which follows the stored version " + strconv.FormatUint(was.Version, 10) + " and is then signed with no second prompt."},
		s.carries()...)
	open := nonEmpty(pr.p.console)
	if len(policydoc.DroppedSigningKeys(*was, now)) > 0 {
		open = append(open, noRecords)
	}
	lines, _ := order(nil, docs...)
	out := &decoded{Description: description{
		Reason: "sign " + counted(len(certs), "host certificate", "host certificates") + " and approve policy version " +
			strconv.FormatUint(now.Version, 10),
		Kind: "Host certificates", Headlines: lines, Change: strings.Join(open, " "),
		Details: append([]detail{{"what changed", s.whatChanged(true)}, {"what this applies", strings.Join(applies, " ")}}, rows...),
	}, AgentKeys: pr.p.agents}
	for _, tbs := range certs {
		out.ToSign = append(out.ToSign, toSign{Bytes: tbs})
	}
	return out, nil
}

// tieCerts holds the bundles to carry no certificate, and to keep none where the request signs one, and each certificate
// to a server of a bundle, with that server's name, names and addresses as its principals in the policy's order.
func tieCerts(now policydoc.Doc, bundles []bundleShown, certs []*ssh.Certificate) error {
	certified := func(server string) bool {
		return slices.ContainsFunc(certs, func(c *ssh.Certificate) bool { return c.KeyId == server })
	}
	for _, b := range bundles {
		switch {
		case b.g.HostCert != "":
			return refuse(toSignAnswer, "the bundle for %s holds a host certificate", quoted(b.g.Server))
		case b.g.HostCertKeep && certified(b.g.Server):
			return refuse(toSignAnswer, "the bundle for %s keeps the host's certificate, and this request signs one", quoted(b.g.Server))
		}
	}
	hosts := byName(now.Hosts)
	for _, cert := range certs {
		h, ok := hosts[cert.KeyId]
		if !ok || !slices.ContainsFunc(bundles, func(b bundleShown) bool { return b.g.Server == cert.KeyId }) {
			return refuse(toSignAnswer, "the key ID %s of a certificate is not the server of a bundle", quoted(cert.KeyId))
		}
		if !slices.Equal(cert.ValidPrincipals, slices.Concat([]string{cert.KeyId}, items(h.Names), items(h.Addrs))) {
			return refuse(toSignAnswer, "the principals of the certificate for %s are not the server's", quoted(cert.KeyId))
		}
	}
	return nil
}
