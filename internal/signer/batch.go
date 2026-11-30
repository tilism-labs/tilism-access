package signer

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/signer/bundletie"
)

// A batch is signed only by the signer that [Load] returned for an exec key, and a wrapper around the signer hides it.
// So a caller that wants a gate in front of the batch gates the documents before it calls.

var (
	// ErrShape is a batch whose documents are not what its operation signs, such as a document in the wrong namespace, a
	// key list that is not the policy's, or a bundle not tied to the policy ([CheckBundleTie]). The helper was not run.
	ErrShape = bundletie.ErrShape
	// ErrBatchUnsupported is a batch that cannot go in 1 request, and nothing was signed or shown, so the caller may sign
	// each document on its own. It is never the answer to a request that a helper declined.
	ErrBatchUnsupported = errors.New("signer: the signer does not sign this batch in 1 request")
	// ErrFramingRefused is a publish that a helper answered with `bad sign-first-publish framing`, `bad
	// sign-recovery-publish framing`, or `bad sign-publish framing` when the request carried more than the pair, before any
	// prompt, so nothing was signed. The caller signs nothing on its own and stops, because the answer does not say which
	// chunk the helper could not read.
	ErrFramingRefused = errors.New("signer: the helper could not read this batch")
	// ErrDeclined is a helper that refused the request as a whole before it asked the owner anything, and the error
	// carries its reason. Nothing was signed, and the caller signs none of the documents on its own, because the
	// helper's checks of the documents are what a single signature skips.
	ErrDeclined = errors.New("signer: the helper declined the request")
	// ErrExtrasDeclined is a publish whose pair the helper signed and whose bundles, host key documents or certificate it
	// declined, and only the pair's signatures, and the records' from `sign-record`, are returned. The helper's baseline is
	// now the pair's version, so the caller publishes the pair and the refused documents go with the next publish. A
	// request that carried record pairs never ends in this error.
	ErrExtrasDeclined = errors.New("signer: the helper signed the pair of a publish and declined what comes with it")
)

const (
	firstPublishCmd = "sign-first-publish"
	publishCmd      = "sign-publish"
	hostCertsCmd    = "sign-host-certs"
	// What a helper's stderr starts with when it declines a request as a whole, which is [ErrDeclined]. A helper that
	// words it otherwise fails the call with [ErrHelper] just the same.
	firstPublishDeclined = "refusing to sign the first publish"
	publishDeclined      = "refusing to sign this publish as a pair"
	// hostCertRequestTTL is how long a sign-host-certs request is good for. A helper refuses one good for more than 2
	// minutes, and one it has seen.
	hostCertRequestTTL = 90 * time.Second
	// hostCertClockHint is added to a refusal of sign-host-certs, because a helper on another machine whose clock is more
	// than 30 seconds behind or 90 seconds ahead refuses every request, and its reason names the expiry and not the
	// clocks.
	hostCertClockHint = "if the helper's reason is the expiry, its clock and this machine's differ by too much"
)

// Publish is what 1 owner approval covers in a publish after the first: the policy and its key list, the bundles
// compiled from it, the host key documents it registers, the dropped keys' records, and optionally the owner's login
// certificate. Nothing but these documents is ever signed.
type Publish struct {
	Policy, KeyList Document
	// Bundles are for distinct servers of the policy, in the order the signatures come back in.
	Bundles []Document
	// HostKeys are host key documents ([hostreport.KeyDoc]) for distinct servers of the policy, in the order the
	// signatures come back in. They go to the helper after the bundles.
	HostKeys []Document
	// Entries are the dropped keys' records as the coordination service served them, which the helper reads and never
	// signs. Records are the owner records in [bundle.NamespaceRevokeOwner] that sign again what the owner keeps of them,
	// in the order the signatures come back in.
	Entries []Entry
	Records []Document
	// RecordsAlone is that the helper is sent none of the dropped keys' records, because it answered `follow` with `unknown
	// command`, so [SignPublish] has each record signed through `sign-record` before it asks for the rest.
	RecordsAlone bool
	// LoginCert is the to-be-signed bytes of a certificate, which are not an SSHSIG preimage. Empty means none.
	LoginCert []byte
}

// Signatures are what a helper signed for a batch, 1 for each document that was asked, none for any other. The
// signatures are not verified here, and Records come from the batch or from `sign-record`.
type Signatures struct {
	Policy, KeyList *ssh.Signature
	Bundles         []*ssh.Signature
	HostKeys        []*ssh.Signature
	Records         []*ssh.Signature
	LoginCert       *ssh.Signature
}

// SignFirstPublish has the helper sign the policy of version 1 and its key list under 1 approval, and refuses anything
// else with [ErrShape]. [ErrBatchUnsupported] means nothing was signed and the pair is signed 1 document at a time,
// [ErrFramingRefused] that nothing is signed, and [ErrDeclined] that the pair is not signed 1 document at a time either.
func SignFirstPublish(s ssh.Signer, policy, keyList Document) (Signatures, error) {
	p := Publish{Policy: policy, KeyList: keyList}
	if err := checkPublish(p, true); err != nil {
		return Signatures{}, err
	}
	return signPublish(s, firstPublishCmd, p)
}

// SignPublish has the helper sign, under 1 approval, the policy, its key list, each bundle, each host key document, each
// record and the certificate of a publish after the first. [ErrExtrasDeclined] returns the pair's signatures, which the
// caller publishes; with [ErrDeclined] or [ErrFramingRefused] nothing is signed, and with [ErrBatchUnsupported] each
// document is signed on its own.
func SignPublish(s ssh.Signer, p Publish) (Signatures, error) {
	if err := checkPublish(p, false); err != nil {
		return Signatures{}, err
	}
	return signPublish(s, publishCmd, p)
}

// signPublish returns the pair with [ErrExtrasDeclined] and does not drop it, because the helper's baseline has moved
// to its version by then and the version could never be signed again. A request that carried record pairs stops at the
// decline instead, because a pair published alone lets lapse what the owner kept.
func signPublish(s ssh.Signer, sub string, p Publish) (Signatures, error) {
	e, err := execOf(s, ErrBatchUnsupported, "signs a batch")
	if err != nil {
		return Signatures{}, err
	}
	sent, alone, sigs, err := e.askCarrying(sub, p)
	if !errors.Is(err, ErrDeclined) || !sent.hasExtras() {
		return sigs, err
	}
	if len(sent.Records) > 0 {
		return Signatures{}, fmt.Errorf("%w. The request carried the revocations that this change signs again, and the policy alone would let them lapse, so it was not asked for alone. Fix what the signer names and run it again, or answer n to keeping the revocations, which publishes with all of them dropped and lets them lapse", err)
	}
	pair, pairErr := e.askPublish(sub, Publish{Policy: p.Policy, KeyList: p.KeyList})
	switch {
	case errors.Is(pairErr, ErrBatchUnsupported):
		// A helper that declined the publish and then has no such command contradicts itself, and the caller must not
		// sign singly what the helper declined.
		return Signatures{}, fmt.Errorf("%w; it then answered the pair alone with: %s", err, pairErr) //nolint:errorlint // the second answer is text, so that it cannot be [ErrBatchUnsupported]
	case pairErr != nil:
		return Signatures{}, pairErr
	}
	pair.Records = alone
	return pair, fmt.Errorf("%w: %s", ErrExtrasDeclined, err) //nolint:errorlint // the reason is text here: the pair was signed, so the error must not be [ErrDeclined]
}

func (p Publish) hasExtras() bool {
	return len(p.Bundles) > 0 || len(p.HostKeys) > 0 || p.carries() || len(p.LoginCert) > 0
}

// carries reports whether p carries the dropped keys' records, which is 1 kind of chunk however many entries and record
// pairs it holds.
func (p Publish) carries() bool { return len(p.Entries) > 0 || len(p.Records) > 0 }

func (p Publish) withoutCarry() Publish {
	p.Entries, p.Records = nil, nil
	return p
}

func (p Publish) chunks() [][]byte {
	chunks := [][]byte{p.Policy.Data, p.Policy.Msg, p.KeyList.Data, p.KeyList.Msg}
	for _, d := range slices.Concat(p.Bundles, p.HostKeys) {
		chunks = append(chunks, d.Data, d.Msg)
	}
	for _, e := range p.Entries {
		chunks = append(chunks, e.Doc, frameChunks(e.Sigs))
	}
	for _, r := range p.Records {
		chunks = append(chunks, r.Data, r.Msg)
	}
	if len(p.LoginCert) > 0 {
		chunks = append(chunks, p.LoginCert)
	}
	return chunks
}

// Stdin is the stdin that [SignFirstPublish] and [SignPublish] write to the helper for p: each chunk as its length in 4
// bytes big-endian and then its bytes, the policy's pair first and the login certificate last. A caller that builds a
// helper's stdin by hand, for a test vector, uses it to write what the helper client writes.
func (p Publish) Stdin() []byte { return frameChunks(p.chunks()) }

// HostCertsStdin is the stdin that [SignHostCerts] writes to the helper for p and the certificates' to-be-signed bytes
// tbs, under the request's nonce, which is 32 bytes because a helper refuses any other length, and its expiry in Unix
// seconds. p's login certificate is not part of it.
func (p Publish) HostCertsStdin(nonce []byte, expiry int64, tbs [][]byte) []byte {
	line := fmt.Sprintf("tlmaccess-host-certs 3 %x %d %d %d", nonce, expiry, len(p.Bundles), len(p.HostKeys))
	return frameChunks(slices.Concat([][]byte{[]byte(line)}, p.hostCertChunks(), tbs))
}

// askCarrying has each record signed through `sign-record` before it asks without the records, because a record that
// fails then leaves the pair unsigned, and a pair that a baseline helper signed can't be signed again.
func (s *execSigner) askCarrying(sub string, p Publish) (sent Publish, alone []*ssh.Signature, sigs Signatures, err error) {
	if !p.carries() || (!p.RecordsAlone && afterPair(p.chunks()) <= MaxAfterPair) {
		sigs, err = s.askPublish(sub, p)
		return p, nil, sigs, err
	}
	if alone, err = signEachRecord(s, p); err != nil {
		return Publish{}, nil, Signatures{}, err
	}
	sent = p.withoutCarry()
	sigs, err = s.askPublish(sub, sent)
	sigs.Records = alone
	return sent, alone, sigs, err
}

// signEachRecord has each record pair of p signed through [SignRecord], with the entries that its retires name as its
// named records ([NamedRecords]). The error names the record by its place.
func signEachRecord(s ssh.Signer, p Publish) ([]*ssh.Signature, error) {
	sigs := make([]*ssh.Signature, len(p.Records))
	for i, r := range p.Records {
		var err error
		if sigs[i], err = SignRecord(s, r, NamedRecords(r.Msg, p.Entries)); err != nil {
			return nil, fmt.Errorf("record %d: %w", i, err)
		}
	}
	return sigs, nil
}

func (s *execSigner) askPublish(sub string, p Publish) (Signatures, error) {
	want := 2 + len(p.Bundles) + len(p.HostKeys) + len(p.Records)
	if len(p.LoginCert) > 0 {
		want++
	}
	declined := publishDeclined
	if sub == firstPublishCmd {
		declined = firstPublishDeclined
	}
	out, err := s.ask(sub, declined, afterPair(p.chunks()), p.Stdin())
	if err != nil {
		return Signatures{}, err
	}
	sigs, err := parseSignatures(out, want)
	if err != nil {
		return Signatures{}, err
	}
	firstHostKey := 2 + len(p.Bundles)
	firstRecord := firstHostKey + len(p.HostKeys)
	r := Signatures{
		Policy: sigs[0], KeyList: sigs[1],
		Bundles:  sigs[2:firstHostKey],
		HostKeys: sigs[firstHostKey:firstRecord],
		Records:  sigs[firstRecord : firstRecord+len(p.Records)],
	}
	if len(p.LoginCert) > 0 {
		r.LoginCert = sigs[want-1]
	}
	return r, nil
}

// hostCertChunks is the publish that the helper records for `sign-host-certs`, with each bundle as its canonical bytes
// alone. The helper hashes these chunks, as [frameChunks] frames them, into its record.
func (p Publish) hostCertChunks() [][]byte {
	chunks := [][]byte{p.Policy.Data, p.Policy.Msg, p.KeyList.Data, p.KeyList.Msg}
	for _, b := range p.Bundles {
		chunks = append(chunks, b.Msg)
	}
	for _, k := range p.HostKeys {
		chunks = append(chunks, k.Data, k.Msg)
	}
	return chunks
}

// MaxAfterPair is how many bytes of chunks a helper takes after the pair of a `sign-publish` or a `sign-host-certs`
// request, counting each chunk with its 4-byte length.
const MaxAfterPair = 16_777_216

const pairChunks = 4

func afterPair(chunks [][]byte) int {
	n := 0
	for _, c := range chunks[pairChunks:] {
		n += 4 + len(c)
	}
	return n
}

const (
	// maxCertSignature is what an ecdsa-sha2-nistp256 signature adds to a certificate's to-be-signed bytes in its wire
	// form: 4 + 23 + 78 = 105. It holds for every signature that [Load]'s exec signer returns, because [parseSignature]
	// makes each 1 of that format.
	maxCertSignature = 4 + (4 + len(ssh.KeyAlgoECDSA256)) + (4 + 2*(4+33))
	// longestCertType is the longest key type that a host certificate has: the certificate form of
	// sk-ecdsa-sha2-nistp256.
	longestCertType = len(ssh.CertAlgoSKECDSA256v01)
	// hostCertFraming is what a `host_cert` member adds to a bundle besides its line. The line is a type, 1 space and
	// base64, so it holds no character that the canonical encoder escapes.
	hostCertFraming = len(`,"host_cert":""`)
)

// HostCertMember is an upper bound of the bytes that a certificate whose wire form is certLen bytes long, its signature
// included, adds to the bundle of its server.
func HostCertMember(certLen int) int {
	return hostCertFraming + longestCertType + 1 + (certLen+2)/3*4
}

// followOnBytes is an upper bound of the bytes after the pair in the `sign-publish` that follows a request of p and tbs,
// before any certificate is signed. It is above the request's own size, so it is the 1 number that [SignHostCerts]
// checks against [MaxAfterPair].
func followOnBytes(p Publish, tbs [][]byte) int {
	n := afterPair(p.hostCertChunks())
	for _, b := range p.Bundles {
		n += 4 + len(b.Data)
	}
	for _, b := range tbs {
		n += HostCertMember(len(b) + maxCertSignature)
	}
	return n
}

// SignHostCerts has the helper sign every host certificate in tbs under 1 approval, which records p so that the
// `sign-publish` that comes within 2 minutes with only the certificates added needs no second prompt. An answer whose
// digest is not [HostCertDigest] of tbs is [ErrHelperOutput]. [ErrBatchUnsupported] means that nothing was signed or
// shown, and each certificate is signed on its own.
func SignHostCerts(s ssh.Signer, p Publish, tbs [][]byte) ([]*ssh.Signature, error) {
	if err := checkHostCerts(p, tbs); err != nil {
		return nil, err
	}
	e, err := execOf(s, ErrBatchUnsupported, "signs a batch")
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce) // crypto/rand ends the program rather than fail
	expiry := time.Now().Add(hostCertRequestTTL).Unix()
	if n := followOnBytes(p, tbs); n > MaxAfterPair {
		return nil, fmt.Errorf("%w: up to %d bytes follow the pair in the sign-publish, and a helper takes %d", ErrBatchUnsupported, n, MaxAfterPair)
	}
	out, err := e.ask(hostCertsCmd, "", 0, p.HostCertsStdin(nonce, expiry, tbs))
	if err != nil {
		var he *helperError
		if errors.As(err, &he) && !errors.Is(err, ErrBatchUnsupported) {
			err = fmt.Errorf("%w (%s)", err, hostCertClockHint)
		}
		return nil, err
	}
	first, rest, _ := strings.Cut(out, "\n")
	if strings.TrimSpace(first) != "digest "+HostCertDigest(tbs) {
		return nil, fmt.Errorf("%w: sign-host-certs committed to another set of certificates than was sent", ErrHelperOutput)
	}
	return parseSignatures(rest, len(tbs))
}

// checkHostCerts is every refusal of [SignHostCerts] that comes before a helper is reached: the shape of p and tbs.
func checkHostCerts(p Publish, tbs [][]byte) error {
	if len(tbs) == 0 {
		return fmt.Errorf("%w: no host certificate to sign", ErrShape)
	}
	for _, b := range tbs {
		if err := refusePlain(b); err != nil {
			return err
		}
	}
	if len(p.LoginCert) > 0 {
		return fmt.Errorf("%w: a host certificate request records no login certificate", ErrShape)
	}
	grants, err := checkPublishGrants(p, false)
	if err != nil {
		return err
	}
	for _, g := range grants {
		if g.HostCert != "" {
			return fmt.Errorf("%w: the bundle for %q has a host_cert, and a host certificate request carries each bundle without it", ErrShape, g.Server)
		}
	}
	return nil
}

// HostCertDigest is the SHA-256 of the sorted SHA-256s of each host certificate's bytes, in hex, which the helper's
// answer to sign-host-certs has to match. It binds the set and not the order or the signatures, so the code that builds
// a certificate verifies its signature.
func HostCertDigest(tbs [][]byte) string {
	sums := make([][]byte, len(tbs))
	for i, b := range tbs {
		h := sha256.Sum256(b)
		sums[i] = h[:]
	}
	slices.SortFunc(sums, bytes.Compare)
	h := sha256.Sum256(bytes.Join(sums, nil))
	return hex.EncodeToString(h[:])
}

// ask runs the batch subcommand sub with stdin and returns its answer. `bad <sub> framing` is [ErrFramingRefused] for
// sign-first-publish, for sign-recovery-publish and for a request with extras, and an ordinary helper error otherwise.
func (s *execSigner) ask(sub, declined string, extras int, stdin []byte) (string, error) {
	out, err := s.output(stdin, sub)
	if err == nil {
		return out, nil
	}
	framing := ""
	if sub == firstPublishCmd || sub == recoveryPublishCmd || extras > 0 {
		framing = "bad " + sub + " framing"
	}
	switch helperAnswer(err, unknownCommand, declined, framing) {
	case "": // first, because declined and framing are "" for a request that has no such answer
		return "", err
	case unknownCommand:
		return "", fmt.Errorf("%w: %w", ErrBatchUnsupported, err)
	case declined:
		return "", fmt.Errorf("%w: %w", ErrDeclined, err)
	case framing:
		// A recovery carries only the chunks that its call takes, so asking again with fewer kinds of chunk has nothing to
		// drop, and the recovery stops.
		if sub == recoveryPublishCmd {
			return "", fmt.Errorf("%w: nothing was signed or approved, and the recovery stops, because the request carries only the chunks that the call takes: %w",
				ErrFramingRefused, err)
		}
		return "", fmt.Errorf("%w: %sThe helper refused the framing of this request, so nothing was signed or approved, and the publish stops, because a helper must take every kind of chunk of the batch: %w",
			ErrFramingRefused, sizeNote(extras), err)
	}
	return "", err
}

// sizeNote says how far a request is over what a helper must take, for a helper that may have refused the size alone.
// It is empty for a request within the floor, and ends in a space otherwise.
func sizeNote(extras int) string {
	if extras <= MaxAfterPair {
		return ""
	}
	return fmt.Sprintf("the request carries %s bytes after the pair and a helper must take %s, so the size may be the reason. ",
		WithCommas(extras), WithCommas(MaxAfterPair))
}

// WithCommas is n, which is not negative, in digits with a comma before each group of 3: 1,200.
func WithCommas(n int) string {
	digits := strconv.Itoa(n)
	var out []byte
	for i := range len(digits) {
		if i > 0 && (len(digits)-i)%3 == 0 {
			out = append(out, ',')
		}
		out = append(out, digits[i])
	}
	return string(out)
}

// frameChunks is stdin for a batch: each chunk as its length in 4 bytes big-endian, then the bytes.
func frameChunks(chunks [][]byte) []byte {
	var out []byte
	for _, c := range chunks {
		out = binary.BigEndian.AppendUint32(out, uint32(len(c))) //nolint:gosec // G115: a chunk is a document that the shape check parsed under its cap, or certificate bytes, and a wrapped length makes a frame that the helper refuses
		out = append(out, c...)
	}
	return out
}

// parseSignatures reads exactly 1 line of 1 signature for each document that was asked, so a helper that signs a third
// document under the approval of a pair is refused here.
func parseSignatures(out string, want int) ([]*ssh.Signature, error) {
	lines := strings.Split(out, "\n")
	if len(lines) != want {
		return nil, fmt.Errorf("%w: answered %d signatures, and %d were asked", ErrHelperOutput, len(lines), want)
	}
	sigs := make([]*ssh.Signature, len(lines))
	for i, l := range lines {
		sig, err := parseSignature(l)
		if err != nil {
			return nil, err
		}
		sigs[i] = sig
	}
	return sigs, nil
}
