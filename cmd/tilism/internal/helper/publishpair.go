package helper

import (
	"crypto/sha256"
	"encoding/binary"
	"slices"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func (c *call) signPublish() (*decoded, error) {
	b := publishBatch
	parts, err := b.split(c.Stdin, batchLimit, recordsChunks)
	if err != nil {
		return nil, err
	}
	r, err := b.readPublish(parts)
	if err != nil {
		return nil, err
	}
	d, err := c.publish(r)
	return d, reanswer(err, b.answer)
}

func (c *call) publish(r *publishReq) (*decoded, error) {
	records := len(r.entries)+len(r.owners) > 0
	if err := c.requireSigners(len(r.owners) > 0); err != nil {
		return nil, err
	}
	was, err := c.ownBaseline(toSignAnswer)
	if err != nil {
		return nil, err
	}
	if r.recordsMisordered {
		return nil, refuse(toSignAnswer, "a dropped key's record comes after a record pair, or a bundle or a host key "+
			"document after a dropped key's record or a record pair")
	}
	pr, err := c.followingPair(r, was)
	if err != nil {
		return nil, err
	}
	rs, err := c.checkRest(r, &pr.doc, was, true)
	if err != nil {
		return nil, err
	}
	var carried *carriedShown
	if records {
		if carried, err = c.carry(r, was, pr, rs); err != nil {
			return nil, err
		}
	}
	s := shownPublish{was: was, pr: pr, rest: rs}
	out := signedPublish(r, pr, s.describe(carried), rs.bundles)
	if !records && r.login == nil && c.carriesRecord(rs.bundles) {
		cut := make([][]byte, len(rs.bundles))
		for i, b := range rs.bundles {
			if cut[i] = r.bundles[i].message; b.g.HostCert != "" {
				g := b.g
				g.HostCert = ""
				if _, cut[i], err = bundle.NewGrantsDraft(g); err != nil {
					return nil, refuse(toSignAnswer, "the bundle for %s does not encode without its host certificate", quoted(g.Server))
				}
			}
		}
		out.PublishDigest = publishDigest(r, cut)
	}
	return out, nil
}

// followingPair holds the pair to the baseline was: the version after it, which this call's key alone may sign, with
// this device's seal key kept or the one that the helper answers.
func (c *call) followingPair(r *publishReq, was *policydoc.Doc) (*pair, error) {
	pr, err := readPair(r)
	if err != nil {
		return nil, err
	}
	position, err := c.chainPosition(was, pr.doc)
	switch {
	case err != nil:
		return nil, err
	case position != "which follows the stored version ":
		return nil, refuse(toSignAnswer, "the policy is not newer than the stored version %d", was.Version)
	}
	if err := policydoc.Shortfall(*was, pr.doc, []ssh.PublicKey{c.key}); err != nil {
		return nil, refuse(toSignAnswer, "this device's signature alone does not meet the change's counts: %v", err)
	}
	if err := c.holdSeal(pr.doc, was); err != nil {
		return nil, err
	}
	pr.p = policyChange(was, pr.doc)
	return pr, nil
}

func (c *call) carriesRecord(bundles []bundleShown) bool {
	var carried []hash32
	for _, b := range bundles {
		if k, err := bundle.HostCert(b.g.HostCert); err == nil {
			carried = append(carried, sha256.Sum256(certToSign(k)))
		}
	}
	for _, h := range c.CertificateRecord {
		if !slices.Contains(carried, h) {
			return false
		}
	}
	return true
}

// publishDigest is the approved publish of sign-host-certs, step 7: the SHA-256 of the pair, the bundles with no
// host_cert and the host-key pairs, each chunk with its length as stdin frames it.
func publishDigest(r *publishReq, bundles [][]byte) *hash32 {
	h := sha256.New()
	frame := func(chunks ...[]byte) {
		for _, b := range chunks {
			h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(b)))) //nolint:gosec // G115: a chunk's length came from 4 bytes
			h.Write(b)
		}
	}
	frame(r.policy.preimage, r.policy.message, r.keyList.preimage, r.keyList.message)
	frame(bundles...)
	for _, m := range r.hostKeys {
		frame(m.preimage, m.message)
	}
	var out hash32
	copy(out[:], h.Sum(nil))
	return &out
}
