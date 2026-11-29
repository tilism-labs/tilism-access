package signer

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/crypto/ssh"
)

const (
	// stdoutCap is how much of a helper's standard output is read. A signature is a few hundred bytes, so more than
	// this is a helper that is not following the protocol.
	stdoutCap         = 64 << 10
	stderrCap         = 4 << 10
	sshsigMagic       = "SSHSIG"
	ownerDeniedAnswer = "denied by the owner"
	unknownCommand    = "unknown command"
)

// execSigner signs with a P-256 key held by a helper, and keeps the context of the command it was loaded for, because
// [ssh.Signer] has no place to pass one. Only via differs between a helper command and the host program's callback: the
// framing and each check of an answer are the signer's.
type execSigner struct {
	ctx      context.Context
	via      transport
	presence bool
	pub      ssh.PublicKey
	storage  string
}

// loadExec runs the helper's `pub`, whose answer is the key and, after 1 space, the storage the helper declares. A
// helper that declares none is taken for [StorageSoftware], so it never passes for hardware.
func loadExec(ctx context.Context, c Config) (*execSigner, error) {
	via, err := transportFor(ctx, c)
	if err != nil {
		return nil, err
	}
	s := &execSigner{ctx: ctx, via: via, presence: c.Presence, storage: StorageSoftware}
	line, err := s.run(nil, "pub")
	if err != nil {
		return nil, err
	}
	key, declared, hasDeclared := strings.Cut(line, " ")
	got, err := parsePin(key)
	if err != nil {
		return nil, fmt.Errorf("%w: pub: %w", ErrHelperOutput, err)
	}
	if hasDeclared {
		if !validStorage(declared) {
			return nil, fmt.Errorf("%w: pub declares the storage %s, which is not %s, %s or %s", ErrHelperOutput, strconv.Quote(declared), StorageSoftware, StorageSK, StorageSE)
		}
		s.storage = declared
	}
	if c.Pub != "" {
		want, err := parsePin(c.Pub)
		if err != nil {
			return nil, fmt.Errorf("signer: the pinned key is malformed: %w", err)
		}
		if !bytes.Equal(want.Marshal(), got.Marshal()) {
			return nil, fmt.Errorf("%w: pinned %s, helper answered %s", ErrPinMismatch, ssh.FingerprintSHA256(want), ssh.FingerprintSHA256(got))
		}
	}
	s.pub = got
	return s, nil
}

// Pin returns the form of pk that Config.Pub holds: the standard base64 of the uncompressed P-256 point.
func Pin(pk ssh.PublicKey) (string, error) {
	cpk, ok := pk.(ssh.CryptoPublicKey)
	if !ok {
		return "", fmt.Errorf("signer: a %s key cannot be pinned", pk.Type())
	}
	ec, ok := cpk.CryptoPublicKey().(*ecdsa.PublicKey)
	if !ok || ec.Curve != elliptic.P256() {
		return "", fmt.Errorf("signer: a %s key cannot be pinned, only ECDSA P-256", pk.Type())
	}
	b, err := ec.Bytes()
	if err != nil {
		return "", fmt.Errorf("signer: %w", err)
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

func parsePin(b64 string) (ssh.PublicKey, error) {
	raw, err := base64.StdEncoding.Strict().DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("public key is not base64: %w", err)
	}
	ec, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
	if err != nil {
		return nil, fmt.Errorf("public key is not an uncompressed P-256 point: %w", err)
	}
	pk, err := ssh.NewPublicKey(ec)
	if err != nil {
		return nil, fmt.Errorf("public key: %w", err)
	}
	return pk, nil
}

func (s *execSigner) PublicKey() ssh.PublicKey { return s.pub }

// Sign signs data, which must not be an SSHSIG preimage, and does not verify the signature: the owner of the format
// verifies what it builds from it. A helper that exits non-zero with `denied by the owner` is [ErrOwnerDenied],
// whatever its status, and only this call reads that answer.
func (s *execSigner) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	if err := refusePlain(data); err != nil {
		return nil, err
	}
	sig, err := s.sign(data)
	if helperAnswer(err, ownerDeniedAnswer) == ownerDeniedAnswer {
		return nil, fmt.Errorf("%w: %w", ErrOwnerDenied, err)
	}
	return sig, err
}

// refusePlain refuses an SSHSIG preimage among bytes that go to a helper with no message beside them. Checking here
// means no SSHSIG reaches a helper without its message, even one that does not refuse it.
func refusePlain(data []byte) error {
	if bytes.HasPrefix(data, []byte(sshsigMagic)) {
		return ErrPlainSSHSIG
	}
	return nil
}

// SignMessage signs an SSHSIG preimage and hands the helper the message behind it, so the helper can check the binding
// and show the message. [sshsig.Assemble], which [sshsig.Sign] calls next, verifies the signature, so a helper that
// signs with another key is refused there.
func (s *execSigner) SignMessage(data, msg []byte) (*ssh.Signature, error) {
	return s.sign(MessageStdin(data, msg), "--message-stdin")
}

// MessageStdin is the stdin that [execSigner.SignMessage] writes for `sign --message-stdin`: data's length as 4 bytes
// big-endian, data, which is the SSHSIG preimage, then msg to the end of input with no length of its own.
func MessageStdin(data, msg []byte) []byte {
	out := binary.BigEndian.AppendUint32(make([]byte, 0, 4+len(data)+len(msg)), uint32(len(data))) //nolint:gosec // G115: a preimage is a few dozen bytes, and a wrapped length makes a frame that the helper's own check refuses
	return append(append(out, data...), msg...)
}

func (s *execSigner) sign(stdin []byte, extra ...string) (*ssh.Signature, error) {
	out, err := s.run(stdin, "sign", extra...)
	if err != nil {
		return nil, err
	}
	return parseSignature(out)
}

// parseSignature reads 1 line of a helper's answer, the standard base64 of an ASN.1 DER ECDSA-Sig-Value. The line holds
// no white space, because the base64 decoder skips a carriage return and the signature would have a second spelling.
func parseSignature(line string) (*ssh.Signature, error) {
	if strings.ContainsFunc(line, unicode.IsSpace) {
		return nil, fmt.Errorf("%w: a signature line holds white space", ErrHelperOutput)
	}
	der, err := base64.StdEncoding.Strict().DecodeString(line)
	if err != nil {
		return nil, fmt.Errorf("%w: signature is not base64: %w", ErrHelperOutput, err)
	}
	var rs struct{ R, S *big.Int }
	if rest, err := asn1.Unmarshal(der, &rs); err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("%w: signature is not an ECDSA-Sig-Value", ErrHelperOutput)
	}
	return &ssh.Signature{Format: ssh.KeyAlgoECDSA256, Blob: ssh.Marshal(rs)}, nil
}

func (s *execSigner) run(stdin []byte, sub string, extra ...string) (string, error) {
	line, err := s.line(&capture{limit: stdoutCap}, stdin, sub, extra...)
	return string(line), err
}

// line calls the helper with its standard output in stdout and returns the 1 line it wrote, trimmed, as a slice of
// stdout's bytes, so that a caller whose answer is a secret clears it where it lies ([OpenSeal]).
func (s *execSigner) line(stdout *capture, stdin []byte, sub string, extra ...string) ([]byte, error) {
	if err := s.call(stdout, stdin, sub, extra...); err != nil {
		return nil, err
	}
	line := bytes.TrimSpace(stdout.b)
	if bytes.ContainsAny(line, "\r\n") {
		return nil, fmt.Errorf("%w: %s wrote more than one line", ErrHelperOutput, sub)
	}
	return line, nil
}

// helperError is a helper that ran and exited non-zero. It keeps what the helper said, so that a caller can read the
// protocol's named answers from where they start and not from anywhere in a message.
type helperError struct {
	sub    string
	err    error
	stderr *capture
}

func (e *helperError) Error() string {
	return fmt.Sprintf("%v: %s: %v: %s", ErrHelper, e.sub, e.err, e.stderr.quoted())
}

func (e *helperError) Unwrap() []error { return []error{ErrHelper, e.err} }

// helperAnswer returns the first of answers that the stderr of a helper that exited non-zero starts with, or "" when
// err is no such exit or its stderr starts with none of them. An empty answer never matches, so a caller can pass ""
// for an answer that its subcommand does not have.
func helperAnswer(err error, answers ...string) string {
	var he *helperError
	if !errors.As(err, &he) {
		return ""
	}
	said := he.stderr.text()
	for _, a := range answers {
		if a != "" && strings.HasPrefix(said, a) {
			return a
		}
	}
	return ""
}

func IsExecHelper(s ssh.Signer) bool {
	_, ok := s.(*execSigner)
	return ok
}

// execOf is the helper behind s, or unsupported for a signer that has none, which is a key file or an sk key.
func execOf(s ssh.Signer, unsupported error, does string) (*execSigner, error) {
	e, ok := s.(*execSigner)
	if !ok {
		return nil, fmt.Errorf("%w: only an exec helper %s", unsupported, does)
	}
	return e, nil
}

func (s *execSigner) output(stdin []byte, sub string, extra ...string) (string, error) {
	stdout := &capture{limit: stdoutCap}
	if err := s.call(stdout, stdin, sub, extra...); err != nil {
		return "", err
	}
	return strings.TrimSpace(string(stdout.b)), nil
}

func (s *execSigner) call(stdout *capture, stdin []byte, sub string, extra ...string) error {
	args := []string{sub}
	if s.presence {
		args = append(args, "--presence")
	}
	args = append(args, extra...)
	stderr := &capture{limit: stderrCap}
	err := s.via.run(s.ctx, args, stdin, stdout, stderr)
	switch {
	case s.ctx.Err() != nil:
		return fmt.Errorf("%w: %s: %w", ErrHelper, sub, s.ctx.Err())
	case stdout.over:
		return fmt.Errorf("%w: %s wrote more than %d bytes", ErrHelperOutput, sub, stdoutCap)
	case err != nil:
		return &helperError{sub: sub, err: err, stderr: stderr}
	}
	return nil
}

// capture keeps the first limit bytes written to it, sets over when there was more, and never fails a write, so that a
// chatty process is neither stopped nor allowed to fill memory.
type capture struct {
	limit int
	b     []byte
	over  bool
}

func (c *capture) Write(p []byte) (int, error) {
	room := c.limit - len(c.b)
	c.over = c.over || len(p) > room
	c.b = append(c.b, p[:min(max(room, 0), len(p))]...)
	return len(p), nil
}

// secretCapture is a capture for an answer that is a secret, whose bytes take all of [stdoutCap] at once so that no write
// moves them to a larger array and leaves a copy behind. The caller clears it with [capture.wipe].
func secretCapture() *capture { return &capture{limit: stdoutCap, b: make([]byte, 0, stdoutCap)} }

// wipe clears every byte that c has held, which is c's array and no other copy: os/exec's own copy buffer is out of its
// reach.
func (c *capture) wipe() { clear(c.b[:cap(c.b)]) }

func (c *capture) text() string { return strings.TrimSpace(string(c.b)) }

// quoted is text quoted so that a control character in it cannot reach a terminal or a log.
func (c *capture) quoted() string { return strconv.Quote(c.text()) }
