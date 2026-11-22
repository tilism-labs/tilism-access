package sshsig

import (
	"bytes"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

type onlySigner struct{ s ssh.Signer }

func (o onlySigner) PublicKey() ssh.PublicKey { return o.s.PublicKey() }
func (o onlySigner) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	return o.s.Sign(r, data)
}

type messageSigner struct {
	ssh.Signer
	data, msg []byte
}

func (m *messageSigner) SignMessage(data, msg []byte) (*ssh.Signature, error) {
	m.data, m.msg = data, msg
	return m.Sign(rand.Reader, data)
}

func forgedData(ns, reserved, alg string, digest []byte) []byte {
	out := []byte("SSHSIG")
	for _, f := range [][]byte{[]byte(ns), []byte(reserved), []byte(alg), digest} {
		out = append(out, lenPrefixed(f)...)
	}
	return out
}

func TestVerifyAcceptsEveryLegalLayoutOfTheSameBlockWithTheSameSignedID(t *testing.T) {
	s := ed25519Signer(t)
	msg := []byte("m")
	good := mustSign(t, s, msg)
	b64 := base64.StdEncoding.EncodeToString(rawBlob(t, good))
	wrap := func(width int) string {
		var out strings.Builder
		out.WriteString(armorBegin + "\n")
		for i := 0; i < len(b64); i += width {
			out.WriteString(b64[i:min(i+width, len(b64))] + "\n")
		}
		out.WriteString(armorEnd)
		return out.String()
	}
	keys := []ssh.PublicKey{s.PublicKey()}
	want, err := Verify(keys, testNamespace, msg, good)
	if err != nil {
		t.Fatal(err)
	}
	for name, layout := range map[string]string{
		"lines of 76 characters":      wrap(76) + "\n",
		"lines of 64 characters":      wrap(64) + "\n",
		"one long line":               wrap(len(b64)) + "\n",
		"no newline after the footer": wrap(70),
	} {
		if bytes.Equal([]byte(layout), good) {
			t.Fatalf("%s is the original, so it shows nothing", name)
		}
		got, err := Verify(keys, testNamespace, msg, []byte(layout))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if SignedID(got, testNamespace, msg) != SignedID(want, testNamespace, msg) {
			t.Errorf("%s: SignedID changed with the layout", name)
		}
	}
}

func TestVerifyAcceptsAFIDOSignatureWhateverOtherFlagBitsItSets(t *testing.T) {
	msg := []byte("a message")
	for _, typ := range skTypes {
		for _, flags := range []byte{0x05, 0x45} {
			t.Run(fmt.Sprintf("%s with the flags %#02x", typ, flags), func(t *testing.T) {
				s := newSKSigner(t, typ, flags)
				if _, err := Verify([]ssh.PublicKey{s.PublicKey()}, testNamespace, msg, mustSign(t, s, msg)); err != nil {
					t.Errorf("Verify = %v", err)
				}
			})
		}
	}
}

func TestVerifyRefusesAnyOneCharacterChangedInTheBase64(t *testing.T) {
	s := ed25519Signer(t)
	msg := []byte("m")
	good := mustSign(t, s, msg)
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	start, end := len(armorBegin)+1, bytes.LastIndex(good, []byte(armorEnd))
	lastData := bytes.LastIndexByte(good[:end], '=')
	for i := start; i < end; i++ {
		if good[i] == '\n' {
			continue
		}
		replacements := alphabet[:1]
		if good[i] == 'A' {
			replacements = alphabet[1:2]
		}
		if i >= lastData-2 && good[i] != '=' {
			replacements = alphabet
		}
		for _, r := range []byte(replacements) {
			if r == good[i] {
				continue
			}
			changed := bytes.Clone(good)
			changed[i] = r
			if err := verifyWith(s, testNamespace, msg, changed); err == nil {
				t.Fatalf("a signature with byte %d changed from %q to %q verified", i, good[i], r)
			}
		}
	}
}

func TestSignAndAssembleRefuse(t *testing.T) {
	ed, rsaKey := ed25519Signer(t), keyKinds[4].generate(t)
	msg := []byte("m")
	sha1RSA := mustSignature(t, rsaKey, Preimage(testNamespace, msg))
	for _, row := range []struct {
		name string
		call func() error
		want error
	}{
		{"Sign with a namespace an allowed_signers file cannot hold, before the signer is asked", func() error {
			m := &messageSigner{Signer: ed}
			_, err := Sign(m, "a b", msg)
			if m.data != nil {
				return errors.New("the signer was asked to sign")
			}
			return err
		}, ErrNamespace},
		{"Assemble with an empty namespace", func() error {
			_, err := Assemble(ed.PublicKey(), "", msg, mustSignature(t, ed, Preimage("", msg)))
			return err
		}, ErrNamespace},
		{"Sign with an RSA signer that cannot choose the algorithm", func() error { _, err := Sign(onlySigner{rsaKey}, testNamespace, msg); return err }, ErrSignatureAlgorithm},
		{"Assemble with a signature over another message", func() error {
			_, err := Assemble(ed.PublicKey(), testNamespace, msg, mustSignature(t, ed, Preimage(testNamespace, []byte("other"))))
			return err
		}, ErrBadSignature},
		{"Assemble with a signature over another namespace", func() error {
			_, err := Assemble(ed.PublicKey(), testNamespace, msg, mustSignature(t, ed, Preimage("tlmaccess-other", msg)))
			return err
		}, ErrBadSignature},
		{"Assemble with an RSA signature made with SHA-1", func() error { _, err := Assemble(rsaKey.PublicKey(), testNamespace, msg, sha1RSA); return err }, ErrSignatureAlgorithm},
		{"Assemble with no key", func() error { _, err := Assemble(nil, testNamespace, msg, sha1RSA); return err }, ErrBadSignature},
	} {
		t.Run(row.name, func(t *testing.T) {
			if err := row.call(); !errors.Is(err, row.want) {
				t.Errorf("got %v, want %v", err, row.want)
			}
		})
	}
}

func TestSignHandsAMessageSignerTheMessageAndItsPreimage(t *testing.T) {
	m := &messageSigner{Signer: ed25519Signer(t)}
	msg := []byte("what the owner is asked to approve")
	sig, err := Sign(m, testNamespace, msg)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(m.msg, msg) || !bytes.Equal(m.data, Preimage(testNamespace, msg)) {
		t.Error("the message signer did not receive the message with its preimage")
	}
	if err := verifyWith(m, testNamespace, msg, sig); err != nil {
		t.Error(err)
	}
}

func TestNamespaceAgreesWithVerify(t *testing.T) {
	const ns = "tlmaccess-grants"
	msg := []byte("agreement")
	for _, kk := range keyKinds {
		t.Run(kk.name, func(t *testing.T) {
			s := kk.generate(t)
			sig, err := Sign(s, ns, msg)
			if err != nil {
				t.Fatal(err)
			}
			got, err := Namespace(sig)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Verify([]ssh.PublicKey{s.PublicKey()}, got, msg, sig); err != nil {
				t.Errorf("Verify in the namespace %q that Namespace read: %v", got, err)
			}
		})
	}
}

func TestSigner(t *testing.T) {
	msg := []byte("signer")
	ed := ed25519Signer(t)
	unparsable := stubSigner{stubKey{ssh.KeyAlgoED25519}, &ssh.Signature{Format: ssh.KeyAlgoED25519, Blob: []byte{1}}}
	type row struct {
		name    string
		sig     []byte
		wantKey ssh.PublicKey
		wantErr error
	}
	var rows []row
	for _, kk := range keyKinds {
		s := kk.generate(t)
		rows = append(rows, row{name: "the key Verify returns, " + kk.name, sig: mustSign(t, s, msg), wantKey: s.PublicKey()})
	}
	rows = append(rows,
		row{name: "text that is not armor", sig: []byte("not a signature"), wantErr: ErrArmor},
		row{name: "a blob of version 2", sig: forge(t, ed, msg, forgery{Version: ptr(uint32(2))}), wantErr: ErrFormat},
		row{name: "a key that does not parse", sig: forge(t, unparsable, msg, forgery{}), wantErr: ErrFormat},
	)
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			got, err := Signer(r.sig)
			if !errors.Is(err, r.wantErr) || (r.wantErr != nil) != (got == nil) {
				t.Fatalf("Signer = %v, %v, want error %v", got, err, r.wantErr)
			}
			if r.wantKey == nil {
				return
			}
			verified, err := Verify([]ssh.PublicKey{r.wantKey}, testNamespace, msg, r.sig)
			if err != nil || !bytes.Equal(got.Marshal(), verified.Marshal()) {
				t.Errorf("Signer gave %x, and Verify gave %x with error %v", got.Marshal(), verified.Marshal(), err)
			}
		})
	}
}

func TestPreimageNamespace(t *testing.T) {
	good := Preimage(testNamespace, []byte("m"))
	if ns, ok := PreimageNamespace(good); !ok || ns != testNamespace {
		t.Fatalf("PreimageNamespace(Preimage) = %q, %v", ns, ok)
	}
	sha256Form := forgedData(testNamespace, "", "sha256", bytes.Repeat([]byte{1}, 32))
	if ns, ok := PreimageNamespace(sha256Form); !ok || ns != testNamespace {
		t.Errorf("a sha256 preimage: %q, %v", ns, ok)
	}
	for name, in := range map[string][]byte{
		"empty":                         nil,
		"magic only":                    []byte("SSHSIG"),
		"cut by a byte":                 good[:len(good)-1],
		"a byte after the digest":       append(bytes.Clone(good), 0),
		"another magic":                 append([]byte("SSHSIX"), good[6:]...),
		"namespace outside the grammar": forgedData("a b", "", "sha512", bytes.Repeat([]byte{1}, 64)),
		"non-empty reserved":            forgedData(testNamespace, "x", "sha512", bytes.Repeat([]byte{1}, 64)),
		"digest of the wrong length":    forgedData(testNamespace, "", "sha512", bytes.Repeat([]byte{1}, 32)),
		"namespace length past the end": append([]byte("SSHSIG"), 0xff, 0xff, 0xff, 0xff, 'a'),
	} {
		if ns, ok := PreimageNamespace(in); ok {
			t.Errorf("%s: accepted as namespace %q", name, ns)
		}
	}
	t.Run("takes the same hashes as Verify", func(t *testing.T) {
		for _, alg := range []string{"sha256", "sha512", "sha1", "sha384", "SHA256", "md5", ""} {
			digest, hashErr := hashMessage(alg, []byte("m"))
			if hashErr != nil && !errors.Is(hashErr, ErrHashAlgorithm) {
				t.Errorf("%q: %v is not ErrHashAlgorithm", alg, hashErr)
			}
			for _, size := range []int{20, 28, 32, 48, 64} {
				_, ok := PreimageNamespace(forgedData(testNamespace, "", alg, make([]byte, size)))
				if want := hashErr == nil && size == len(digest); ok != want {
					t.Errorf("%q with a %d-byte digest: PreimageNamespace accepts %v, but hashMessage accepts %v and makes %d bytes",
						alg, size, ok, hashErr == nil, len(digest))
				}
			}
		}
	})
}

func TestSignedID(t *testing.T) {
	a, b := ed25519Signer(t).PublicKey(), ed25519Signer(t).PublicKey()
	base := SignedID(a, "ns", []byte("m"))
	for name, id := range map[string]string{
		"another key":       SignedID(b, "ns", []byte("m")),
		"another namespace": SignedID(a, "ns2", []byte("m")),
		"another message":   SignedID(a, "ns", []byte("n")),
	} {
		if id == base {
			t.Errorf("%s: same ID as the original", name)
		}
	}
	// An ECDSA signature (r, s) and its twin (r, n-s) both verify, so an ID made from signature bytes would let a
	// replay through by flipping s. A replay ledger keys on the ID of what Verify accepted.
	t.Run("is the same for an ECDSA signature and its twin", func(t *testing.T) {
		s := keyKinds[1].generate(t)
		msg := []byte("m")
		original := mustSignature(t, s, Preimage(testNamespace, msg))
		var rs struct{ R, S *big.Int }
		if err := ssh.Unmarshal(original.Blob, &rs); err != nil {
			t.Fatal(err)
		}
		twinS := new(big.Int).Sub(elliptic.P256().Params().N, rs.S)
		twin := &ssh.Signature{Format: ssh.KeyAlgoECDSA256, Blob: ssh.Marshal(struct{ R, S *big.Int }{rs.R, twinS})}
		keys := []ssh.PublicKey{s.PublicKey()}
		var ids [2]string
		var armored [2][]byte
		for i, sig := range []*ssh.Signature{original, twin} {
			var err error
			if armored[i], err = Assemble(s.PublicKey(), testNamespace, msg, sig); err != nil {
				t.Fatalf("Assemble refused signature %d: %v", i, err)
			}
			pk, err := Verify(keys, testNamespace, msg, armored[i])
			if err != nil {
				t.Fatalf("Verify refused signature %d: %v", i, err)
			}
			ids[i] = SignedID(pk, testNamespace, msg)
		}
		if bytes.Equal(armored[0], armored[1]) {
			t.Fatal("the twin armors to the same bytes, so this test shows nothing")
		}
		if ids[0] != ids[1] {
			t.Error("the twin signature has another SignedID, so a replay would pass by flipping s")
		}
	})
}

func TestSecretIDIsOnePerSecretWhateverItsEncoding(t *testing.T) {
	ed, other := ed25519Signer(t).PublicKey(), ed25519Signer(t).PublicKey()
	ec := keyKinds[1].generate(t).PublicKey()
	for _, c := range []struct {
		name string
		a, b ssh.PublicKey
		same bool
	}{
		{"an Ed25519 key and its FIDO twin", ed, skTwinOf(t, ed), true},
		{"an ECDSA key and its FIDO twin", ec, skTwinOf(t, ec), true},
		{"2 Ed25519 keys", ed, other, false},
		{"an Ed25519 key and an ECDSA key", ed, ec, false},
	} {
		if got := SecretID(c.a) == SecretID(c.b); got != c.same {
			t.Errorf("%s: same SecretID is %v, want %v", c.name, got, c.same)
		}
	}
}

func TestParseKeys(t *testing.T) {
	plain := string(bytes.TrimSpace(ssh.MarshalAuthorizedKey(ed25519Signer(t).PublicKey())))
	keys, err := ParseKeys([]string{plain, plain + " alice@example.com", " " + plain + "\n"})
	if err != nil || len(keys) != 3 {
		t.Fatalf("plain lines: %d keys, %v", len(keys), err)
	}
	cert := &ssh.Certificate{Key: ed25519Signer(t).PublicKey(), CertType: ssh.UserCert, ValidPrincipals: []string{"alice"}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, ed25519Signer(t)); err != nil {
		t.Fatal(err)
	}
	dss := ssh.Marshal(struct {
		Name       string
		P, Q, G, Y *big.Int
	}{"ssh-dss", big.NewInt(23), big.NewInt(11), big.NewInt(4), big.NewInt(9)})
	for name, line := range map[string]string{
		"an option":                     "no-touch-required " + plain,
		"a command option":              `command="/bin/true" ` + plain,
		"a second key on the next line": plain + "\n" + plain,
		"a comment line before the key": "# a comment\n" + plain,
		"a carriage return":             plain + "\r" + plain,
		"an empty line":                 "",
		"a comment line":                "# only a comment",
		"not a key":                     "ssh-ed25519 notbase64!",
		"a certificate":                 string(bytes.TrimSpace(ssh.MarshalAuthorizedKey(cert))),
		"an ssh-dss key":                "ssh-dss " + base64.StdEncoding.EncodeToString(dss),
		"a bell in the comment":         plain + " alice\x07@example.com",
		"an escape sequence in comment": plain + " \x1b[2Jalice",
		"a tab in the comment":          plain + " alice\tbob",
	} {
		if _, err := ParseKeys([]string{plain, line}); !errors.Is(err, ErrKeyLine) {
			t.Errorf("%s: got %v, want ErrKeyLine", name, err)
		}
	}
}
