package signertest

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const (
	FaultNoBatch            = "no-batch"
	FaultDecline            = "decline"
	FaultPairOnly           = "pair-only"
	FaultDeclineExtras      = "decline-extras"
	FaultRefuseEntries      = "refuse-entries"
	FaultDeclineThenUnknown = "decline-then-unknown"
	FaultBadFraming         = "bad-framing"
	FaultExtraSignature     = "extra-signature"
	FaultOtherDigest        = "other-digest"
	// FaultCRLF makes the batch subcommands end each signature line with a carriage return and a line feed, which the
	// base64 decoder would skip.
	FaultCRLF = "crlf"
)

const (
	hostCertsMaxTTL    = 2 * time.Minute
	approvedPublishTTL = 120 * time.Second
	// notApproved is what stderr starts with when a sign-publish comes while a publish is approved and is not that one. It
	// is neither decline prefix of the protocol, so a caller reads it as a plain failure and asks nothing again.
	notApproved    = "refusing a publish that is not the one approved"
	publishRefused = "refusing to sign this publish as a pair"
	publishCmd     = "sign-publish"

	approvalsFile = "approvals"
	approvedFile  = "approved"
)

// state is the directory of StateEnv, which holds what the helper keeps between calls. The zero value has no directory
// and keeps nothing.
type state string

func stateFromEnv() state { return state(os.Getenv(StateEnv)) }

func (s state) recordPath() string { return filepath.Join(string(s), approvedFile) }

type record struct {
	sum [sha256.Size]byte
	at  time.Time
}

func (s state) logApproval(sub string) {
	if s == "" {
		return
	}
	f, err := os.OpenFile(filepath.Join(string(s), approvalsFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = fmt.Fprintln(f, sub)
	_ = f.Close()
}

func (s state) writeRecord(r record) error {
	return s.write(approvedFile, fmt.Sprintf("%x %d\n", r.sum, r.at.Unix()))
}

func readRecord(path string) (record, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: the path is the test's own state directory
	if err != nil {
		return record{}, err
	}
	f := strings.Fields(string(b))
	if len(f) != 2 {
		return record{}, errors.New("the approved publish is not a hash and a time")
	}
	sum, err := hex.DecodeString(f[0])
	if err != nil || len(sum) != sha256.Size {
		return record{}, errors.New("the approved publish has no SHA-256")
	}
	unix, err := strconv.ParseInt(f[1], 10, 64)
	if err != nil {
		return record{}, errors.New("the approved publish has no time")
	}
	r := record{at: time.Unix(unix, 0)}
	copy(r.sum[:], sum)
	return r, nil
}

// claim spends the approved publish: it renames the record to a name of its own, so that of 2 concurrent callers only 1
// gets it. fresh is false when there was no record or it is older than [approvedPublishTTL], and an error is
// fail-closed.
func (s state) claim() (r record, fresh bool, err error) {
	if s == "" {
		return record{}, false, nil
	}
	own := filepath.Join(string(s), "claimed-"+rand.Text())
	if err := os.Rename(s.recordPath(), own); errors.Is(err, os.ErrNotExist) {
		return record{}, false, nil
	} else if err != nil {
		return record{}, false, err
	}
	defer func() { _ = os.Remove(own) }()
	if r, err = readRecord(own); err != nil {
		return record{}, false, err
	}
	return r, time.Since(r.at) <= approvedPublishTTL, nil
}

// framed is chunks as stdin frames them, lengths included, which is what the record hashes: 2 different lists of
// chunks never frame to the same bytes.
func framed(chunks [][]byte) []byte {
	var out []byte
	for _, c := range chunks {
		out = binary.BigEndian.AppendUint32(out, uint32(len(c))) //nolint:gosec // G115: a chunk of a test is a few dozen bytes
		out = append(out, c...)
	}
	return out
}

// covers is nil when the chunks of a sign-publish are the publish that r approved, with only the certificates of its bundles
// added. An odd count, which ends in a login certificate, and any document that was not approved are refused.
func (r record) covers(chunks [][]byte) error {
	if len(chunks)%2 == 1 {
		return errors.New("it carries a login certificate")
	}
	var recorded [][]byte
	for i := 0; i+1 < len(chunks); i += 2 {
		if ns, _ := sshsig.PreimageNamespace(chunks[i]); ns != bundle.NamespaceGrants {
			recorded = append(recorded, chunks[i], chunks[i+1])
			continue
		}
		cut, err := cutHostCert(chunks[i+1])
		if err != nil {
			return fmt.Errorf("a bundle does not decode: %w", err)
		}
		recorded = append(recorded, cut)
	}
	if sha256.Sum256(framed(recorded)) != r.sum {
		return errors.New("its policy, key list, bundles or host key documents are not the approved ones")
	}
	return nil
}

// cutHostCert is the canonical bytes of the bundle msg with its `host_cert` left out and everything else as it was,
// `host_cert_keep` included. It decodes and encodes again, which is safe because canonical form gives 1 spelling.
func cutHostCert(msg []byte) ([]byte, error) {
	draft, err := bundle.ParseDraft(bundle.KindGrants, msg)
	if err != nil {
		return nil, err
	}
	g, _ := draft.DraftGrants()
	g.HostCert = ""
	_, cut, err := bundle.NewGrantsDraft(g)
	return cut, err
}

func unframe(in []byte) ([][]byte, error) {
	var chunks [][]byte
	for len(in) > 0 {
		if len(in) < 4 {
			return nil, errors.New("short chunk length")
		}
		n := int64(binary.BigEndian.Uint32(in))
		if n > int64(len(in)-4) {
			return nil, errors.New("a chunk is longer than the input")
		}
		chunks, in = append(chunks, in[4:4+n]), in[4+n:]
	}
	return chunks, nil
}

func batch(sub, fault string, in io.Reader, out, errw io.Writer) int {
	switch {
	case fault == FaultFail:
		return failAfterPrompt(errw)
	case fault == FaultBadFraming:
		_, _ = fmt.Fprintf(errw, "bad %s framing\n", sub)
		return 1
	case sub == "sign-host-certs":
		return signHostCerts(fault, in, out, errw)
	case sub == recoveryCmd:
		return signRecoveryPublish(fault, in, out, errw)
	case sub == recordCmd:
		return signRecord(fault, in, out, errw)
	}
	return signBatch(sub, fault, in, out, errw)
}

// signBatch is sign-first-publish and sign-publish, and every preimage is checked against its message before anything is
// signed. With a state directory, the first sign-publish spends the approved publish before it compares anything. A
// request that it does not cover is refused with [notApproved] and nothing is signed.
func signBatch(sub, fault string, in io.Reader, out, errw io.Writer) int {
	st := stateFromEnv()
	var approved record
	var covered bool
	if sub == publishCmd {
		var err error
		if approved, covered, err = st.claim(); err != nil {
			_, _ = fmt.Fprintln(errw, "reading the approved publish:", err)
			return 1
		}
	}
	data, err := io.ReadAll(in)
	if err != nil {
		_, _ = fmt.Fprintln(errw, "reading stdin:", err)
		return 1
	}
	chunks, err := unframe(data)
	if err != nil || len(chunks) < 4 || (sub == firstPublishCmd && len(chunks) != 4) || (fault == FaultPairOnly && len(chunks) != 4) {
		_, _ = fmt.Fprintf(errw, "bad %s framing\n", sub)
		return 1
	}
	if sub == firstPublishCmd {
		release, err := st.startFirstPublish()
		if err != nil {
			return answer(errw, firstPublishRefused+": "+err.Error(), 1)
		}
		defer release()
	}
	if fault == FaultDeclineThenUnknown && len(chunks) == 4 {
		_, _ = fmt.Fprintf(errw, "unknown command %s\n", sub)
		return 1
	}
	if fault == FaultDecline || ((fault == FaultDeclineExtras || fault == FaultDeclineThenUnknown) && len(chunks) > 4) {
		what := publishRefused
		if sub == firstPublishCmd {
			what = firstPublishRefused
		}
		_, _ = fmt.Fprintln(errw, what+": the fault asked for it")
		return 1
	}
	held, hasBaseline, err := st.heldBaseline()
	if err != nil {
		return answer(errw, "reading the baseline: "+err.Error(), 1)
	}
	if sub == publishCmd && hasBaseline {
		if err := st.pairFollows(held, chunks[1]); err != nil {
			return answer(errw, publishRefused+": "+err.Error(), 1)
		}
	}
	var toSign [][]byte
	last := 0
	for i := range len(chunks) / 2 {
		first, second := chunks[2*i], chunks[2*i+1]
		entry := i >= 2 && !bytes.HasPrefix(first, []byte("SSHSIG"))
		if entry {
			if fault == FaultRefuseEntries {
				return answer(errw, publishRefused+": the fault refuses every entry", 1)
			}
			if _, err := unframe(second); err != nil {
				_, _ = fmt.Fprintf(errw, "bad %s framing: the signatures of an entry: %v\n", sub, err)
				return 1
			}
		} else if err := checkMessage(first, second); err != nil {
			_, _ = fmt.Fprintf(errw, "bad %s framing: %v\n", sub, err)
			return 1
		}
		place := unitPlace(first, entry, last)
		if place < last {
			_, _ = fmt.Fprintln(errw, publishRefused+": the chunks are not in the order of bundles, host key documents, entries and record pairs")
			return 1
		}
		last = place
		if !entry {
			toSign = append(toSign, first)
		}
	}
	if covered {
		if err := approved.covers(chunks); err != nil {
			_, _ = fmt.Fprintf(errw, "%s: %v\n", notApproved, err)
			return 1
		}
	} else {
		st.logApproval(sub)
		if err := st.showCrossed(); err != nil {
			return answer(errw, "showing the crossed versions: "+err.Error(), 1)
		}
	}
	switch {
	case sub == firstPublishCmd:
		if err := st.storeSignedBaseline(chunks[1]); err != nil {
			return answer(errw, firstPublishRefused+": "+err.Error(), 1)
		}
	case hasBaseline:
		if err := st.signedPair(held, chunks[1]); err != nil {
			return answer(errw, "storing the baseline: "+err.Error(), 1)
		}
	}
	if len(chunks)%2 == 1 {
		toSign = append(toSign, chunks[len(chunks)-1])
	}
	if fault == FaultExtraSignature {
		toSign = append(toSign, []byte("a third document"))
	}
	return printSignatures(toSign, fault, out, errw)
}

// unitPlace is the place of a pair or an entry of sign-publish: the bundles, then the host key pairs, then the entries,
// then the record pairs. A unit of an earlier place after one of a later place is refused as a pair.
func unitPlace(preimage []byte, entry bool, last int) int {
	if entry {
		return 3
	}
	switch ns, _ := sshsig.PreimageNamespace(preimage); ns {
	case bundle.NamespaceGrants:
		return 1
	case hostreport.NamespaceHostKey:
		return 2
	case bundle.NamespaceRevokeOwner:
		return 4
	}
	return last
}

func printSignatures(docs [][]byte, fault string, out, errw io.Writer) int {
	end, key := "\n", fixedKey
	if fault == FaultCRLF {
		end = "\r\n"
	}
	if fault == FaultOtherKey {
		key = otherKey
	}
	for _, d := range docs {
		line, err := signLine(key, d)
		if err != nil {
			_, _ = fmt.Fprintln(errw, err)
			return 1
		}
		_, _ = fmt.Fprint(out, line+end)
	}
	return 0
}

// signHostCerts is sign-host-certs: the request, then the publish that comes next, then 1 chunk for each certificate. The
// request is 1 approval of the publish and the certificates, and with a state directory the helper records the publish
// before it signs anything. A version other than 3 is `unknown command`.
func signHostCerts(fault string, in io.Reader, out, errw io.Writer) int {
	data, err := io.ReadAll(in)
	if err != nil {
		_, _ = fmt.Fprintln(errw, "reading stdin:", err)
		return 1
	}
	chunks, err := unframe(data)
	if err != nil || len(chunks) < 1 {
		_, _ = fmt.Fprintln(errw, "bad sign-host-certs framing")
		return 1
	}
	req, err := parseHostCertRequest(string(chunks[0]))
	switch {
	case errors.Is(err, errUnknownVersion):
		_, _ = fmt.Fprintln(errw, "unknown command sign-host-certs")
		return 2
	case errors.Is(err, errBadForm):
		_, _ = fmt.Fprintf(errw, "bad sign-host-certs framing: %v\n", err)
		return 1
	case err != nil:
		_, _ = fmt.Fprintln(errw, "refusing to sign:", err)
		return 1
	}
	publish, certs, ok := req.split(chunks[1:])
	if !ok {
		_, _ = fmt.Fprintln(errw, "bad sign-host-certs framing")
		return 1
	}
	if err := req.check(publish); err != nil {
		_, _ = fmt.Fprintf(errw, "%v\n", err)
		return 1
	}
	st := stateFromEnv()
	held, ok, err := st.heldBaseline()
	if err == nil && ok {
		err = st.pairFollows(held, publish[1])
	}
	if err != nil {
		return answer(errw, "refusing to sign: "+err.Error(), 1)
	}
	st.logApproval("sign-host-certs")
	if err := st.showCrossed(); err != nil {
		return answer(errw, "showing the crossed versions: "+err.Error(), 1)
	}
	if err := st.writeRecord(record{sum: sha256.Sum256(framed(publish)), at: time.Now()}); err != nil {
		_, _ = fmt.Fprintln(errw, "keeping the approved publish:", err)
		return 1
	}
	digest := hostCertDigest(certs)
	if fault == FaultOtherDigest {
		digest = hostCertDigest(certs[1:])
	}
	_, _ = fmt.Fprintln(out, "digest "+digest)
	return printSignatures(certs, fault, out, errw)
}

type hostCertRequest struct{ n, k int }

// split divides the chunks after the request into the publish, 4 + n + 2k of them, and at least 1 certificate. n and k
// are the request's own, so they are held against the chunk count before they index anything.
func (r hostCertRequest) split(rest [][]byte) (publish, certs [][]byte, ok bool) {
	if r.n > len(rest) || r.k > len(rest) || pairChunks+r.n+2*r.k >= len(rest) {
		return nil, nil, false
	}
	end := pairChunks + r.n + 2*r.k
	return rest[:end], rest[end:], true
}

// check is nil when each pair of the publish holds the SHA-512 of its message and each bundle decodes and carries no
// `host_cert`.
func (r hostCertRequest) check(publish [][]byte) error {
	pairs := slices.Concat(publish[:pairChunks], publish[pairChunks+r.n:])
	for i := 0; i < len(pairs); i += 2 {
		if err := checkMessage(pairs[i], pairs[i+1]); err != nil {
			return fmt.Errorf("bad sign-host-certs framing: %w", err)
		}
	}
	for _, b := range publish[pairChunks : pairChunks+r.n] {
		draft, err := bundle.ParseDraft(bundle.KindGrants, b)
		if err != nil {
			return fmt.Errorf("refusing to sign: a bundle does not decode: %w", err)
		}
		if g, _ := draft.DraftGrants(); g.HostCert != "" {
			return fmt.Errorf("refusing to sign: the bundle for %q has a host_cert", g.Server)
		}
	}
	return nil
}

const pairChunks = 4

var (
	// errUnknownVersion is a request of a version that the helper does not implement, which is `unknown command`.
	errUnknownVersion = errors.New("a version that this helper does not implement")
	// errBadForm is a request line that breaks the form of the protocol, which is `bad sign-host-certs framing`.
	errBadForm = errors.New("not a host certificate request")
)

func decimal(s string) (int, bool) {
	n, err := strconv.Atoi(s)
	return n, err == nil && n >= 0 && strconv.Itoa(n) == s
}

func parseHostCertRequest(req string) (hostCertRequest, error) {
	f := strings.Split(req, " ")
	if len(f) < 2 || f[0] != "tlmaccess-host-certs" {
		return hostCertRequest{}, errBadForm
	}
	if v, ok := decimal(f[1]); !ok {
		return hostCertRequest{}, errBadForm
	} else if v != 3 {
		return hostCertRequest{}, errUnknownVersion
	}
	if len(f) != 6 {
		return hostCertRequest{}, errBadForm
	}
	n, okN := decimal(f[4])
	k, okK := decimal(f[5])
	if !okN || !okK {
		return hostCertRequest{}, fmt.Errorf("%w: a count is not a decimal number", errBadForm)
	}
	if nonce, err := hex.DecodeString(f[2]); err != nil || len(nonce) != 32 {
		return hostCertRequest{}, errors.New("the nonce is not 32 bytes of hex")
	}
	expiry, err := strconv.ParseInt(f[3], 10, 64)
	if err != nil || time.Until(time.Unix(expiry, 0)) <= 0 || time.Until(time.Unix(expiry, 0)) > hostCertsMaxTTL {
		return hostCertRequest{}, errors.New("the request has expired or is good for too long")
	}
	return hostCertRequest{n: n, k: k}, nil
}

// hostCertDigest is the SHA-256 of the sorted SHA-256s of the certificates' bytes, in hex. It is written again here on
// purpose, so a mistake in the caller's digest is a refusal and not a pair that agree with each other.
func hostCertDigest(certs [][]byte) string {
	sums := make([][]byte, len(certs))
	for i, c := range certs {
		h := sha256.Sum256(c)
		sums[i] = h[:]
	}
	slices.SortFunc(sums, bytes.Compare)
	h := sha256.Sum256(bytes.Join(sums, nil))
	return hex.EncodeToString(h[:])
}
